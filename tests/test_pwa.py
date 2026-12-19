"""PWA: phone sign-in by voice code, Web Push alerts, PWA files, Android pairing from the dashboard."""
import asyncio
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

import accounts
import config
import server

web = server.web
ME = "+919876543210"


def new_client() -> TestClient:
    return TestClient(server.app, base_url="https://testserver")


@pytest.fixture(autouse=True)
def pwa_state(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "VAPID_KEY_FILE", str(tmp_path / "vapid.pem"))
    monkeypatch.setattr(web, "_VAPID", None)
    web.OTPS.clear()
    web.OTP_CALLS.clear()
    web.OTP_CALLS_ALL.clear()
    web.init_db()


@pytest.fixture
def bolna(monkeypatch):
    """Fake Bolna /call: records every call placed, so tests can 'hear' the code."""
    calls = []

    async def fake_post(url, json=None, headers=None, **kw):
        calls.append(json)
        return httpx.Response(200, json={"status": "queued", "execution_id": "e1"})

    monkeypatch.setattr(config, "BOLNA_API_KEY", "bn-test")
    monkeypatch.setattr(config, "BOLNA_OTP_AGENT_ID", "otp-agent")
    monkeypatch.setattr(accounts.http, "post", fake_post)
    return calls


@pytest.fixture
def pushed(monkeypatch):
    """Fake push service. Set .gone to an endpoint to make it answer 410 for that endpoint."""
    class Sent(list):
        fake = None

    sent = Sent()

    def fake_send(sub, payload):
        sent.append((sub["endpoint"], json.loads(payload)))
        return 410 if sub["endpoint"] == getattr(fake_send, "gone", None) else None

    monkeypatch.setattr(web, "_send_push", fake_send)
    sent.fake = fake_send
    return sent


def heard_code(bolna) -> str:
    return bolna[-1]["user_data"]["otp_spoken"].replace(" ", "")


def sign_in(c: TestClient, bolna, phone="98765 43210", name="Asha") -> None:
    assert c.post("/auth/otp/start", json={"phone": phone}).status_code == 200
    r = c.post("/auth/otp/verify", json={"phone": accounts.normalize_phone(phone), "code": heard_code(bolna),
                                          "name": name})
    assert r.status_code == 200 and r.json()["redirect"] == "/me"


# ---------------------------------------------------------------- sign-in


def test_code_call_goes_to_the_otp_agent_with_spoken_digits(bolna):
    r = new_client().post("/auth/otp/start", json={"phone": "98765 43210"})
    assert r.status_code == 200 and r.json()["phone"] == ME
    call = bolna[-1]
    assert call["agent_id"] == "otp-agent" and call["recipient_phone_number"] == ME
    spoken = call["user_data"]["otp_spoken"]
    assert len(spoken) == 11 and spoken.replace(" ", "").isdigit()  # "4 8 2 9 1 3"


def test_sign_in_verifies_the_number_and_opens_the_dashboard(bolna):
    c = new_client()
    sign_in(c, bolna)
    page = c.get("/me").text
    assert "Namaste Asha" in page and f"{ME} · verified" in page
    assert accounts.get_user_by_phone(ME)["chat_id"] == -919876543210


def test_existing_telegram_account_with_that_number_is_reused(bolna):
    accounts.upsert_user(777, "Old", None)
    accounts.set_own_phone(777, ME)
    accounts.add_watch(777, "+919000000001", "Papa")
    c = new_client()
    sign_in(c, bolna, name="")
    assert "Papa" in c.get("/me").text


def test_wrong_code_five_times_kills_the_code(bolna):
    c = new_client()
    c.post("/auth/otp/start", json={"phone": ME})
    good = heard_code(bolna)
    bad = "000000" if good != "000000" else "111111"
    for _ in range(4):
        assert "Wrong code" in c.post("/auth/otp/verify", json={"phone": ME, "code": bad}).json()["error"]
    assert "Too many" in c.post("/auth/otp/verify", json={"phone": ME, "code": bad}).json()["error"]
    assert c.post("/auth/otp/verify", json={"phone": ME, "code": good}).status_code == 400


def test_expired_code_is_refused(bolna):
    c = new_client()
    c.post("/auth/otp/start", json={"phone": ME})
    web.OTPS[ME]["exp"] = time.time() - 1
    assert "expired" in c.post("/auth/otp/verify", json={"phone": ME, "code": heard_code(bolna)}).json()["error"]


def test_code_calls_are_rate_limited_per_number_and_overall(bolna, monkeypatch):
    c = new_client()
    assert c.post("/auth/otp/start", json={"phone": ME}).status_code == 200
    assert c.post("/auth/otp/start", json={"phone": ME}).status_code == 429  # 45 s gap
    web.OTP_CALLS[ME] = [time.time() - 100] * 3
    assert "Too many" in c.post("/auth/otp/start", json={"phone": ME}).json()["error"]
    monkeypatch.setattr(config, "OTP_CALLS_PER_HOUR_TOTAL", 1)
    assert c.post("/auth/otp/start", json={"phone": "+919000000002"}).status_code == 429
    assert len(bolna) == 1


def test_bad_number_and_unconfigured_server(monkeypatch):
    c = new_client()
    assert c.post("/auth/otp/start", json={"phone": "12"}).status_code == 400
    monkeypatch.setattr(config, "BOLNA_OTP_AGENT_ID", "")
    assert c.post("/auth/otp/start", json={"phone": ME}).status_code == 503
    assert not web.OTP_CALLS.get(ME)  # a failed call doesn't count against the limit


def test_admin_login_fallback():
    c = new_client()
    assert c.get("/auth/admin-login", params={"token": "nope", "phone": ME}).status_code == 403
    r = c.get("/auth/admin-login", params={"token": "admin-secret", "phone": ME}, follow_redirects=False)
    assert r.status_code == 303 and accounts.COOKIE in r.headers["set-cookie"]


def test_shield_only_rings_your_own_verified_number(bolna, monkeypatch):
    rung = []

    async def fake_call(to):
        rung.append(to)
        return True, ""

    c = new_client()
    sign_in(c, bolna)
    monkeypatch.setattr(accounts, "bolna_call", fake_call)
    chat_id = accounts.get_user_by_phone(ME)["chat_id"]
    accounts.add_watch(chat_id, "+919000000001", "Stranger?")
    assert "only call your own number" in asyncio.run(accounts.call_me(chat_id, "+919000000001"))
    assert "is calling +919876543210" in asyncio.run(accounts.call_me(chat_id))
    assert rung == [ME]


# ---------------------------------------------------------------- push


SUB = {"endpoint": "https://push.example/abc", "keys": {"p256dh": "BPk", "auth": "xyz"}}


def test_push_key_is_a_raw_p256_public_key():
    key = new_client().get("/push/key").json()["key"]
    import base64
    raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    assert len(raw) == 65 and raw[0] == 4


def test_subscribe_needs_sign_in_and_a_valid_subscription(bolna):
    c = new_client()
    assert c.post("/push/subscribe", json={"subscription": SUB}).status_code == 401
    sign_in(c, bolna)
    assert c.post("/push/subscribe", json={"subscription": {"endpoint": "http://x"}}).status_code == 400
    assert c.post("/push/subscribe", json={"subscription": SUB}).json() == {"ok": True}


def test_alerts_reach_the_familys_devices_as_push(bolna, pushed):
    child = new_client()
    sign_in(child, bolna, phone="+919111111111", name="Child")
    child.post("/push/subscribe", json={"subscription": SUB})
    child_id = accounts.get_user_by_phone("+919111111111")["chat_id"]
    accounts.add_watch(child_id, ME, "Papa")

    from conftest import make_verdict
    call = server.Call(sid="C1", caller=ME)
    server.CALLS["C1"] = call
    asyncio.run(server.apply_verdict(call, make_verdict("scam")))
    endpoint, payload = pushed[-1]
    assert endpoint == SUB["endpoint"]
    assert payload["title"] == "🚨 FRAUDPAKAD ALERT" and "Papa (+919876543210)" in payload["body"]


def test_dead_subscriptions_are_removed(bolna, pushed):
    c = new_client()
    sign_in(c, bolna)
    c.post("/push/subscribe", json={"subscription": SUB})
    pushed.fake.gone = SUB["endpoint"]
    assert c.post("/push/test").json() == {"ok": False, "devices": 0}
    with accounts.db() as conn:
        assert conn.execute("SELECT COUNT(*) FROM push_subs").fetchone()[0] == 0


# ---------------------------------------------------------------- pwa files + pairing


def test_pwa_files():
    c = new_client()
    m = c.get("/manifest.webmanifest")
    assert m.headers["content-type"].startswith("application/manifest+json")
    assert {i["sizes"] for i in m.json()["icons"]} == {"192x192", "512x512"}
    assert "showNotification" in c.get("/sw.js").text
    assert c.get("/static/icon-192.png").headers["content-type"] == "image/png"
    assert c.get("/static/..%2Fconfig.py").status_code == 404
    assert c.get("/static/nope.png").status_code == 404
    landing = c.get("/").text
    assert 'rel="manifest"' in landing and "serviceWorker" in landing


def test_dashboard_code_pairs_the_android_app(bolna):
    c = new_client()
    assert c.post("/me/app-code").status_code == 401
    sign_in(c, bolna)
    d = c.post("/me/app-code").json()
    assert d["server"] == "https://fraud.example" and len(d["code"]) == 6
    r = new_client().post("/api/app/pair", json={"code": d["code"]})
    assert r.status_code == 200 and r.json()["phone"] == ME


# ---------------------------------------------------------------- telegram switched off


def test_telegram_off_sends_nothing_and_ignores_the_webhook(monkeypatch, sent):
    monkeypatch.setattr(config, "TELEGRAM_ENABLED", False)
    asyncio.run(accounts.tg_send(5, "hello"))
    upd = {"message": {"chat": {"id": 1, "type": "private"}, "from": {"id": 1}, "text": "/start"}}
    r = new_client().post("/tg/webhook", json=upd, headers={"x-telegram-bot-api-secret-token": "hook-secret"})
    assert r.json() == {"ok": False} and sent == []
