"""HTTP routes: Bolna tool + webhook, Telegram webhook, login, and who can see which calls."""
import hashlib
import hmac
import time

import pytest
from fastapi.testclient import TestClient

import accounts
import config
import server

# No `with` block: skips the lifespan, so nothing tries to reach Telegram at startup.
client = TestClient(server.app, base_url="https://testserver")
AUTH = {"Authorization": "Bearer bolna-secret"}
PAPA = "+919876543210"
BOLNA_NUMBER = "+918035739222"


def login_as(chat_id) -> TestClient:
    c = TestClient(server.app, base_url="https://testserver")
    c.cookies.set(accounts.COOKIE, accounts.make_session(chat_id))
    return c


def report(risk="scam", **extra):
    """The body Bolna sends for a report_scam_risk tool call (all params arrive as strings)."""
    return {
        "risk": risk, "scam_type": "Digital arrest (fake CBI)", "red_flags": "claims CBI ; demands money ; secrecy",
        "relative_summary": "Caller says he is CBI and wants Rs 50,000.", "victim_advice_hi": "फ़ोन काटें।",
        "victim_advice_en": "Hang up.", "scammer_roast": "CBI on UPI? Update the script.",
        "from_number": PAPA, "to_number": BOLNA_NUMBER, "call_sid": "CALL1", **extra,
    }


@pytest.fixture
def papa_watched():
    accounts.upsert_user(2, "Child", None)
    accounts.add_watch(2, PAPA, "Papa")


# ---------------------------------------------------------------- bolna tool


def test_tool_rejects_missing_or_wrong_secret():
    assert client.post("/bolna/tool/report", json=report()).status_code == 401
    r = client.post("/bolna/tool/report", json=report(), headers={"Authorization": "Bearer nope"})
    assert r.status_code == 401 and not server.CALLS


def test_tool_accepts_x_api_secret_header_too(papa_watched):
    r = client.post("/bolna/tool/report", json=report(), headers={"X-Api-Secret": "bolna-secret"})
    assert r.status_code == 200


def test_tool_scam_report_alerts_family_and_tells_agent_to_warn(papa_watched, sent):
    r = client.post("/bolna/tool/report", json=report(), headers=AUTH)
    out = r.json()
    assert r.status_code == 200 and out["risk"] == "scam" and out["family_alerted"] == 1
    assert "speak this warning out loud" in out["instruction"]
    assert server.CALLS["CALL1"].caller == PAPA
    alert = [p["text"] for m, p in sent if m == "sendMessage" and p["chat_id"] == "2"][-1]
    assert "FRAUDPAKAD ALERT" in alert and "• demands money" in alert


def test_tool_works_as_form_post_and_get(papa_watched):
    assert client.post("/bolna/tool/report", data=report("suspicious"), headers=AUTH).json()["risk"] == "suspicious"
    q = client.get("/bolna/tool/report", params=report("scam"), headers=AUTH)
    assert q.json()["risk"] == "scam"
    assert len(server.CALLS) == 1  # same call_sid -> same call


def test_tool_rejects_bad_risk(papa_watched):
    r = client.post("/bolna/tool/report", json=report("maybe"), headers=AUTH)
    assert r.status_code == 400 and not server.CALLS


def test_tool_callme_direction_protects_the_person_we_rang(papa_watched):
    body = report(from_number="+918000000000", to_number="9876543210", call_sid="CALL2")
    client.post("/bolna/tool/report", json=body, headers=AUTH)
    assert server.CALLS["CALL2"].caller == PAPA


# ---------------------------------------------------------------- bolna webhook


def execution(status, **extra):
    return {"id": "exec-1", "status": status, "user_number": PAPA, "agent_number": BOLNA_NUMBER,
            "telephony_data": {"provider_call_id": "CALL1", "from_number": PAPA, "to_number": BOLNA_NUMBER},
            **extra}


def test_webhook_rejects_wrong_secret():
    assert client.post("/bolna/webhook/nope", json=execution("in-progress")).json() == {"ok": False}
    assert not server.CALLS


def test_webhook_lifecycle_start_report_end_summary(papa_watched, sent):
    accounts.upsert_user(1, "Papa", None)
    accounts.set_own_phone(1, PAPA)
    client.post("/bolna/webhook/bolna-secret", json=execution("in-progress"))
    assert server.CALLS["CALL1"].status == "live"
    assert any("listening" in p["text"] for m, p in sent if m == "sendMessage" and p["chat_id"] == "1")

    client.post("/bolna/tool/report", json=report(), headers=AUTH)
    assert len(server.CALLS) == 1

    transcript = "assistant: FraudPakad is listening.\nuser: main CBI se bol raha hoon\nuser: paise bhejo"
    client.post("/bolna/webhook/bolna-secret", json=execution("call-disconnected", transcript=transcript))
    client.post("/bolna/webhook/bolna-secret", json=execution("completed", transcript=transcript))
    call = server.CALLS["CALL1"]
    assert call.status == "ended" and call.segments[-1] == "user: paise bhejo"
    summaries = [p["text"] for m, p in sent if m == "sendMessage" and "call ended" in p["text"]]
    assert len(summaries) == 1  # several terminal webhooks, one summary


def test_webhook_matches_report_by_caller_when_ids_differ(papa_watched):
    client.post("/bolna/tool/report", json=report(call_sid=""), headers=AUTH)
    client.post("/bolna/webhook/bolna-secret", json=execution("completed"))
    assert [c.status for c in server.CALLS.values()] == ["ended"]


def test_webhook_for_unknown_finished_call_is_ignored(sent):
    client.post("/bolna/webhook/bolna-secret", json=execution("no-answer"))
    assert not server.CALLS and not sent


def test_caller_lookup_for_bolna_prompt(papa_watched):
    accounts.upsert_user(1, "Ramesh", None)
    accounts.set_own_phone(1, PAPA)
    assert client.get("/bolna/caller", params={"contact_number": PAPA}).json() == {}
    r = client.get("/bolna/caller", params={"contact_number": "9876543210"}, headers=AUTH)
    assert r.json() == {"protected_person": "Ramesh", "family_watchers": 1}


# ---------------------------------------------------------------- telegram webhook


def test_tg_webhook_requires_secret(sent):
    upd = {"message": {"chat": {"id": 1, "type": "private"}, "from": {"id": 1}, "text": "/start"}}
    assert client.post("/tg/webhook", json=upd).json() == {"ok": False}
    r = client.post("/tg/webhook", json=upd, headers={"x-telegram-bot-api-secret-token": "hook-secret"})
    assert r.json() == {"ok": True}
    assert accounts.get_user(1) is not None  # background task ran


# ---------------------------------------------------------------- login


def test_session_cookie_roundtrip_and_tamper():
    good = accounts.make_session(99)
    c = TestClient(server.app, base_url="https://testserver")
    c.cookies.set(accounts.COOKIE, good)
    assert c.get("/me", follow_redirects=False).status_code == 200

    chat_id, exp, sig = good.split(".")
    for bad in [f"100.{exp}.{sig}", f"{chat_id}.{int(exp) + 1}.{sig}", "garbage", ""]:
        c.cookies.set(accounts.COOKIE, bad)
        assert c.get("/me", follow_redirects=False).status_code in (302, 303, 307)


def test_telegram_login_widget_hash_is_verified():
    data = {"id": "555", "first_name": "Asha", "auth_date": str(int(time.time()))}
    check = "\n".join(f"{k}={v}" for k, v in sorted(data.items()))
    secret = hashlib.sha256(config.TELEGRAM_BOT_TOKEN.encode()).digest()
    good = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()

    r = client.get("/auth/telegram", params={**data, "hash": good}, follow_redirects=False)
    assert r.status_code == 303 and accounts.COOKIE in r.headers["set-cookie"]
    assert client.get("/auth/telegram", params={**data, "hash": "0" * 64}).status_code == 400
    stale = {**data, "auth_date": str(int(time.time()) - 2 * 86400)}
    assert client.get("/auth/telegram", params={**stale, "hash": good}).status_code == 400


def test_login_link_works_once():
    tok = accounts.login_link(31).split("t=")[1]
    assert client.get(f"/auth/link?t={tok}", follow_redirects=False).status_code == 303
    assert client.get(f"/auth/link?t={tok}", follow_redirects=False).status_code == 400


def test_dashboard_add_and_remove_number():
    accounts.upsert_user(12, "Me", None)
    c = login_as(12)
    c.post("/me/add", data={"phone": "90000 00012", "label": "Dadi"}, follow_redirects=False)
    assert accounts.numbers_of(12) == {"+919000000012"}
    assert "Dadi" in c.get("/me").text
    c.post("/me/remove", data={"phone": "+919000000012"}, follow_redirects=False)
    assert accounts.numbers_of(12) == set()


# ---------------------------------------------------------------- privacy of calls


def test_calls_are_only_visible_to_the_people_protecting_that_number():
    accounts.upsert_user(20, "Child", None)
    accounts.add_watch(20, "+919876543210", "Papa")
    server.CALLS["CA_PAPA"] = server.Call(sid="CA_PAPA", caller="+919876543210")
    server.CALLS["CA_OTHER"] = server.Call(sid="CA_OTHER", caller="+919111111111")

    assert client.get("/api/calls").json() == []  # anonymous
    assert [c["sid"] for c in login_as(20).get("/api/calls").json()] == ["CA_PAPA"]
    assert {c["sid"] for c in client.get("/api/calls?admin=admin-secret").json()} == {"CA_PAPA", "CA_OTHER"}


def test_simulate_needs_permission_and_runs_the_tool_path(sent):
    body = {**report(), "caller": PAPA, "transcript": "Main CBI officer hoon\nAbhi paise bhejo"}
    assert client.post("/api/simulate", json=body).status_code == 403

    accounts.upsert_user(21, "Child", None)
    accounts.add_watch(21, PAPA, "Papa")
    r = login_as(21).post("/api/simulate", json=body)
    assert r.status_code == 200 and r.json()["risk"] == "scam"
    assert any("FRAUDPAKAD ALERT" in p["text"] for m, p in sent if m == "sendMessage")
    assert any("call ended" in p["text"] for m, p in sent if m == "sendMessage")


def test_landing_page_renders():
    r = client.get("/")
    assert r.status_code == 200 and config.FRAUD_SHIELD_NUMBER in r.text
