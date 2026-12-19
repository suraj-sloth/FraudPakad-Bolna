"""Verdict state machine and alerts: escalation, never downgrading, one alert per level, what the agent is told."""
import asyncio
import time

import pytest

import accounts
import server
from conftest import make_verdict, messages

PAPA = "+919876543210"


@pytest.fixture
def family():
    """Papa (chat 1) protects himself; his child (chat 2) watches Papa."""
    accounts.upsert_user(1, "Papa", None)
    accounts.set_own_phone(1, PAPA)
    accounts.upsert_user(2, "Child", None)
    accounts.add_watch(2, PAPA, "Papa")


def run(coro):
    return asyncio.run(coro)


def new_call():
    call = server.Call(sid="CA_TEST", caller=PAPA)
    server.CALLS[call.sid] = call
    return call


def test_escalation_heads_up_then_alert_once_each(family, sent):
    call = new_call()
    run(server.apply_verdict(call, make_verdict("suspicious")))
    assert [m.split("\n")[0] for m in messages(sent, 2)] == ["🟡 FraudPakad heads-up"]
    assert messages(sent, 1)[0].startswith("🟡")

    run(server.apply_verdict(call, make_verdict("scam")))
    child = messages(sent, 2)
    assert child[-1].startswith("🚨 FRAUDPAKAD ALERT") and "Roast:" in child[-1]
    assert "warning Papa on the call" in child[-1]
    assert "🔥" in messages(sent, 1)[-1]  # the victim sees the roast only at scam level

    before = len(sent)
    run(server.apply_verdict(call, make_verdict("scam")))  # the agent reports scam again: no repeat
    assert len(sent) == before


def test_verdict_never_downgrades(family, sent):
    call = new_call()
    run(server.apply_verdict(call, make_verdict("scam")))
    run(server.apply_verdict(call, make_verdict("suspicious")))
    run(server.apply_verdict(call, make_verdict("safe")))
    assert call.verdict.risk == "scam"


def test_safe_report_sends_nothing(family, sent):
    run(server.apply_verdict(new_call(), make_verdict("safe")))
    assert messages(sent) == []


def test_instruction_tells_agent_to_speak_only_at_scam(family):
    call = new_call()
    call.verdict = make_verdict("suspicious")
    assert "Say nothing" in server.instruction_for(call, 1)
    call.verdict = make_verdict("scam")
    say = server.instruction_for(call, 1)
    assert "speak this warning out loud ONCE" in say
    assert "पैसे न दें" in say and "Call 1930" in say
    assert "1 family member" in say
    call.verdict = None
    assert "Stay silent" in server.instruction_for(call, 0)


def test_instruction_has_a_default_warning_when_advice_is_missing():
    call = new_call()
    call.verdict = server.Verdict(risk="scam")
    assert "Hang up now" in server.instruction_for(call, 0)


def test_tool_params_arrive_as_strings():
    v = server.Verdict.model_validate({"risk": " SCAM ", "red_flags": "claims CBI ; asks money;  ; OTP\n- AnyDesk"})
    assert v.risk == "scam"
    assert v.red_flags == ["claims CBI", "asks money", "OTP", "AnyDesk"]


def test_protected_number_skips_our_own_numbers_and_templates(family):
    assert server.protected_number("+918035739222", PAPA) == PAPA  # inbound: Papa dialled our number
    assert server.protected_number("918000000000", "9876543210") == PAPA  # call-me: we rang Papa
    assert server.protected_number("{{from_number}}", "%(to_number)s", PAPA) == PAPA
    assert server.protected_number("+918035739222") == "unknown"


def test_protected_number_prefers_a_subscriber(family):
    assert server.protected_number("+919111111111", PAPA) == PAPA


def test_end_call_sends_summary_after_a_scam_once(family, sent):
    call = new_call()
    run(server.apply_verdict(call, make_verdict("scam")))
    run(server.end_call(call))
    assert call.status == "ended"
    assert "call ended" in messages(sent, 2)[-1] and "1930" in messages(sent, 2)[-1]
    before = len(sent)
    run(server.end_call(call))
    assert len(sent) == before


def test_no_summary_for_a_call_that_never_turned_into_a_scam(family, sent):
    call = new_call()
    run(server.apply_verdict(call, make_verdict("suspicious")))
    before = len(sent)
    run(server.end_call(call))
    assert len(sent) == before


def test_prune_calls_ends_stale_live_calls_and_caps_memory(monkeypatch):
    now = time.time()
    stale = server.Call(sid="STALE", caller=PAPA, started=now - 2 * 3600)
    fresh = server.Call(sid="FRESH", caller=PAPA, started=now - 60)
    old = server.Call(sid="OLD", caller=PAPA, started=now - 2 * 3600, status="ended")
    server.CALLS.update({c.sid: c for c in (stale, fresh, old)})
    server.prune_calls(now)
    assert set(server.CALLS) == {"FRESH"}

    monkeypatch.setattr(server, "MAX_CALLS", 5)
    for i in range(10):
        server.CALLS[f"E{i}"] = server.Call(sid=f"E{i}", caller=PAPA, started=now - 100 + i, status="ended")
    server.prune_calls(now)
    assert len(server.CALLS) == 5 and "FRESH" in server.CALLS and "E9" in server.CALLS
