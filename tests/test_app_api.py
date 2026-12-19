"""Android Caller ID app API: pairing, lookup, shield, report, and the shared scam-number list."""
import asyncio

import pytest
from fastapi.testclient import TestClient

import accounts
import server
from conftest import make_verdict, messages

app_api = server.app_api
client = TestClient(server.app, base_url="https://testserver")
ME = "+919876543210"
SCAMMER = "+919999988888"


@pytest.fixture
def paired(monkeypatch):
    """Chat 5 (number ME) paired a phone; chat 6 watches ME. Returns auth headers."""
    accounts.upsert_user(5, "Ramesh", None)
    accounts.set_own_phone(5, ME)
    accounts.upsert_user(6, "Child", None)
    accounts.add_watch(6, ME, "Papa")
    code = app_api.pair_code(5)
    token = client.post("/api/app/pair", json={"code": code}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def test_pairing_code_from_bot_works_once(sent):
    accounts.upsert_user(5, "Ramesh", None)
    asyncio.run(accounts.handle_update({"message": {"chat": {"id": 5, "type": "private"}, "from": {"id": 5, "first_name": "Ramesh"},
                                                    "text": "/app"}}))
    text = messages(sent, 5)[-1]
    code = text.split("\n\n")[1]
    assert code.isdigit() and len(code) == 6 and "https://fraud.example" in text
    r = client.post("/api/app/pair", json={"code": code})
    assert r.status_code == 200 and r.json()["name"] == "Ramesh" and len(r.json()["token"]) > 30
    assert client.post("/api/app/pair", json={"code": code}).status_code == 400


def test_tokens_are_stored_hashed(paired):
    token = paired["Authorization"].split()[1]
    with accounts.db() as c:
        stored = [r[0] for r in c.execute("SELECT token_hash FROM devices")]
    assert token not in stored and len(stored[0]) == 64


def test_app_endpoints_need_a_device_token():
    assert client.get("/api/app/lookup", params={"number": SCAMMER}).status_code == 401
    assert client.post("/api/app/shield", json={}, headers={"Authorization": "Bearer nope"}).status_code == 401
    assert client.post("/api/app/report", json={"number": SCAMMER}).status_code == 401


def test_unknown_number_is_not_a_scam(paired):
    r = client.get("/api/app/lookup", params={"number": "99999 88888"}, headers=paired)
    assert r.json() == {"number": SCAMMER, "known_scam": False, "agent_confirmed": 0, "user_reports": 0,
                        "scam_type": ""}


def test_one_user_report_is_not_enough_two_are(paired):
    client.post("/api/app/report", json={"number": SCAMMER}, headers=paired)
    assert client.get("/api/app/lookup", params={"number": SCAMMER}, headers=paired).json()["known_scam"] is False
    client.post("/api/app/report", json={"number": SCAMMER}, headers=paired)
    assert client.get("/api/app/lookup", params={"number": SCAMMER}, headers=paired).json()["known_scam"] is True


def test_shield_then_agent_confirms_scam_flags_the_scammer_for_everyone(paired, sent, monkeypatch):
    rung = []

    async def fake_call(to):
        rung.append(to)
        return True, ""

    monkeypatch.setattr(accounts, "bolna_call", fake_call)
    r = client.post("/api/app/shield", json={"caller_number": "99999 88888"}, headers=paired)
    assert r.status_code == 200 and r.json()["ok"] and rung == [ME]

    # The Bolna agent (on the merged call, which only knows ME) reports a scam
    call = server.Call(sid="C1", caller=ME)
    server.CALLS["C1"] = call
    asyncio.run(server.apply_verdict(call, make_verdict("scam")))

    info = client.get("/api/app/lookup", params={"number": SCAMMER}, headers=paired).json()
    assert info["known_scam"] and info["agent_confirmed"] == 1 and info["scam_type"] == "digital arrest"
    assert f"Scammer's number {SCAMMER} is now flagged" in messages(sent, 6)[-1]


def test_suspicious_verdict_does_not_flag_the_number(paired, monkeypatch):
    async def fake_call(to):
        return True, ""

    monkeypatch.setattr(accounts, "bolna_call", fake_call)
    client.post("/api/app/shield", json={"caller_number": SCAMMER}, headers=paired)
    call = server.Call(sid="C2", caller=ME)
    server.CALLS["C2"] = call
    asyncio.run(server.apply_verdict(call, make_verdict("suspicious")))
    assert client.get("/api/app/lookup", params={"number": SCAMMER}, headers=paired).json()["known_scam"] is False


def test_shield_reports_failure_when_call_me_fails(paired):
    r = client.post("/api/app/shield", json={"caller_number": SCAMMER}, headers=paired)  # no Bolna key in tests
    assert r.status_code == 409 and "Add call" in r.json()["message"]
