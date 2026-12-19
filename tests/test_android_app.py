"""The Android app as the main app: phone sign-in, numbers you protect, Firebase push alerts, witty warnings."""
import asyncio
import base64
import json

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient

import accounts
import config
import server
from conftest import make_verdict

fcm = server.fcm
web = server.web
client = TestClient(server.app, base_url="https://testserver")
ME = "+919876543210"
PAPA = "+919812345678"


@pytest.fixture
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def firebase(tmp_path, monkeypatch, rsa_key):
    """A fake service account plus fake Google endpoints. Returns the list of FCM messages sent."""
    pem = rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    sa = tmp_path / "sa.json"
    sa.write_text(json.dumps({"project_id": "fraudpakad-test", "client_email": "push@fraudpakad-test.iam",
                              "private_key": pem, "token_uri": "https://oauth2.googleapis.com/token"}))
    monkeypatch.setattr(config, "FCM_SERVICE_ACCOUNT_FILE", str(sa))
    monkeypatch.setattr(fcm, "_SA", None)
    monkeypatch.setattr(fcm, "_TOKEN", ("", 0.0))
    monkeypatch.setattr(config, "BOLNA_API_KEY", "bn-test")
    monkeypatch.setattr(config, "BOLNA_OTP_AGENT_ID", "otp-agent")
    web.OTPS.clear(); web.OTP_CALLS.clear(); web.OTP_CALLS_ALL.clear()

    class Log(list):
        token_requests = 0
        bolna_calls: list = []
        dead: set = set()

    sent = Log()
    sent.bolna_calls = []
    sent.dead = set()

    async def fake_post(url, json=None, data=None, headers=None, **kw):
        if url.startswith("https://oauth2.googleapis.com"):
            sent.token_requests += 1
            return httpx.Response(200, json={"access_token": "ya29.test", "expires_in": 3600})
        if url.startswith("https://fcm.googleapis.com"):
            assert headers["Authorization"] == "Bearer ya29.test"
            msg = json["message"]
            if msg["token"] in sent.dead:
                return httpx.Response(404, json={"error": {"status": "NOT_FOUND", "details": [{"errorCode": "UNREGISTERED"}]}})
            sent.append(msg)
            return httpx.Response(200, json={"name": "projects/x/messages/1"})
        sent.bolna_calls.append(json)  # Bolna /call
        return httpx.Response(200, json={"status": "queued", "execution_id": "e1"})

    monkeypatch.setattr(accounts.http, "post", fake_post)
    return sent


def sign_in(firebase, phone=ME, name="") -> dict:
    assert client.post("/auth/otp/start", json={"phone": phone}).status_code == 200
    code = firebase.bolna_calls[-1]["user_data"]["otp_spoken"].replace(" ", "")
    r = client.post("/api/app/login", json={"phone": phone, "code": code, "name": name})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


# ---------------------------------------------------------------- firebase


def test_jwt_is_signed_with_the_service_account_key(firebase, rsa_key):
    jwt = fcm.signed_jwt(fcm.service_account(), 1_700_000_000)
    head, claims, sig = jwt.split(".")
    pad = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    body = json.loads(pad(claims))
    assert body["iss"] == "push@fraudpakad-test.iam" and body["scope"].endswith("firebase.messaging")
    assert body["exp"] - body["iat"] == 3600
    rsa_key.public_key().verify(pad(sig), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())


def test_push_is_off_without_a_service_account(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "FCM_SERVICE_ACCOUNT_FILE", str(tmp_path / "missing.json"))
    monkeypatch.setattr(fcm, "_SA", None)
    assert not fcm.enabled()
    assert asyncio.run(fcm.push_to(5, "t", "b")) == 0


def test_alerts_reach_every_phone_and_dead_tokens_are_dropped(firebase):
    fcm.save_token(5, "token-phone-a" * 3, "dev-a")
    fcm.save_token(5, "token-phone-b" * 3, "dev-b")
    firebase.dead.add("token-phone-b" * 3)
    assert asyncio.run(fcm.push_to(5, "🚨 FRAUDPAKAD ALERT", "Papa is on a scam call", "alert")) == 1
    assert firebase[0]["data"] == {"title": "🚨 FRAUDPAKAD ALERT", "body": "Papa is on a scam call", "kind": "alert"}
    assert firebase[0]["android"]["priority"] == "HIGH"
    with accounts.db() as c:
        assert [r[0] for r in c.execute("SELECT token FROM fcm_tokens")] == ["token-phone-a" * 3]
    asyncio.run(fcm.push_to(5, "again", "x"))
    assert firebase.token_requests == 1  # the OAuth token is cached


def test_a_new_token_replaces_the_old_one_for_the_same_phone(firebase):
    fcm.save_token(5, "old-token-xxxxxxxxxxxxxxx", "dev-a")
    fcm.save_token(5, "new-token-xxxxxxxxxxxxxxx", "dev-a")
    with accounts.db() as c:
        assert [r[0] for r in c.execute("SELECT token FROM fcm_tokens")] == ["new-token-xxxxxxxxxxxxxxx"]


# ---------------------------------------------------------------- app sign-in and account


def test_app_signs_in_with_the_voice_code(firebase):
    h = sign_in(firebase, name="Ramesh")
    me = client.get("/api/app/me", headers=h).json()
    assert me["phone"] == ME and me["name"] == "Ramesh" and me["watches"] == [] and me["push_ready"] is True


def test_app_sign_in_rejects_a_wrong_code(firebase):
    client.post("/auth/otp/start", json={"phone": ME})
    real = firebase.bolna_calls[-1]["user_data"]["otp_spoken"].replace(" ", "")
    wrong = "000000" if real != "000000" else "111111"
    r = client.post("/api/app/login", json={"phone": ME, "code": wrong})
    assert r.status_code == 400 and "Wrong code" in r.json()["error"] and "token" not in r.json()


def test_app_manages_the_numbers_you_protect(firebase):
    h = sign_in(firebase)
    r = client.post("/api/app/watch", json={"phone": "98123 45678", "label": "Papa"}, headers=h)
    assert r.json()["watches"] == [{"phone": PAPA, "label": "Papa"}]
    assert client.post("/api/app/watch", json={"phone": "12", "label": "x"}, headers=h).status_code == 400
    r = client.post("/api/app/watch/remove", json={"phone": PAPA}, headers=h)
    assert r.json()["watches"] == []
    assert client.post("/api/app/watch", json={"phone": PAPA}).status_code == 401


def test_push_token_registration_and_sign_out(firebase):
    h = sign_in(firebase)
    assert client.post("/api/app/push-token", json={"token": "short"}, headers=h).status_code == 400
    assert client.post("/api/app/push-token", json={"token": "fcm-token-" + "x" * 30}, headers=h).json()["ok"]
    assert client.post("/api/app/test-alert", headers=h).json() == {"ok": True, "devices": 1}
    assert firebase[-1]["data"]["kind"] == "info"
    client.post("/api/app/logout", headers=h)
    assert client.get("/api/app/me", headers=h).status_code == 401
    with accounts.db() as c:
        assert c.execute("SELECT COUNT(*) FROM fcm_tokens").fetchone()[0] == 0


def test_family_gets_a_scam_alert_on_their_phone(firebase):
    papa = sign_in(firebase, phone=PAPA, name="Papa")
    child = sign_in(firebase, phone=ME, name="Asha")
    client.post("/api/app/watch", json={"phone": PAPA, "label": "Papa"}, headers=child)
    client.post("/api/app/push-token", json={"token": "child-phone-" + "x" * 20}, headers=child)
    client.post("/api/app/push-token", json={"token": "papa-phone-" + "x" * 20}, headers=papa)

    call = server.Call(sid="CA1", caller=PAPA)
    server.CALLS["CA1"] = call
    asyncio.run(server.apply_verdict(call, make_verdict("scam")))
    by_token = {m["token"][:5]: m["data"] for m in firebase}
    assert by_token["child"]["kind"] == "alert" and "FRAUDPAKAD ALERT" in by_token["child"]["title"]
    assert "Papa" in by_token["child"]["body"]
    assert by_token["papa-"]["kind"] == "alert"  # Papa's own advice


# ---------------------------------------------------------------- the agent's witty warning


def test_scam_reply_has_warning_then_roast_then_limited_comebacks():
    call = server.Call(sid="CA2", caller=ME)
    call.verdict = make_verdict("scam", roast="CBI WhatsApp pe? Bhai, script update kar le.")
    text = server.instruction_for(call, 1)
    assert text.index("FraudPakad warning") < text.index("CBI WhatsApp pe?")
    assert "at most 3" in text and "never swear" in text.lower()
    call.verdict = make_verdict("scam", roast="")
    assert "FraudPakad sab sun raha hai" in server.instruction_for(call, 0)


def test_suspicious_stays_silent():
    call = server.Call(sid="CA3", caller=ME)
    call.verdict = make_verdict("suspicious")
    text = server.instruction_for(call, 1)
    assert "Say nothing" in text and "comeback" not in text
