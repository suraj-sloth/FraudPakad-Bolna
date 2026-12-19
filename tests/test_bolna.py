"""What we send to Bolna: the call-me request and the agent we create."""
import asyncio
import json
import sys
from pathlib import Path

import httpx
import pytest

import accounts
import config

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import bolna_setup  # noqa: E402


def test_callme_asks_bolna_to_ring_with_the_agent_and_the_persons_name(monkeypatch):
    seen = {}

    async def fake_post(url, json=None, headers=None, **kw):
        seen.update(url=url, json=json, headers=headers)
        return httpx.Response(200, json={"message": "done", "status": "queued", "execution_id": "e1"})

    monkeypatch.setattr(config, "BOLNA_API_KEY", "bn-test")
    monkeypatch.setattr(config, "BOLNA_AGENT_ID", "agent-1")
    monkeypatch.setattr(accounts.http, "post", fake_post)
    accounts.upsert_user(1, "Ramesh", None)
    accounts.set_own_phone(1, "+919876543210")

    ok, err = asyncio.run(accounts.bolna_call("+919876543210"))
    assert ok and not err
    assert seen["url"] == "https://api.bolna.ai/call"
    assert seen["headers"] == {"Authorization": "Bearer bn-test"}
    assert seen["json"] == {"agent_id": "agent-1", "recipient_phone_number": "+919876543210",
                            "from_phone_number": "+918000000000",
                            "user_data": {"protected_person": "Ramesh"}}


def test_callme_reports_bolna_errors(monkeypatch):
    async def fake_post(url, **kw):
        return httpx.Response(400, json={"message": "insufficient balance"})

    monkeypatch.setattr(config, "BOLNA_API_KEY", "bn-test")
    monkeypatch.setattr(config, "BOLNA_AGENT_ID", "agent-1")
    monkeypatch.setattr(accounts.http, "post", fake_post)
    ok, err = asyncio.run(accounts.bolna_call("+919876543210"))
    assert not ok and "insufficient balance" in err


@pytest.fixture
def setup_env(monkeypatch):
    monkeypatch.setattr(bolna_setup, "HOST", "fraud.example")
    monkeypatch.setattr(bolna_setup, "SECRET", "s3cret-value")


def test_agent_body_wires_tool_webhook_and_quiet_settings(setup_env):
    body = bolna_setup.agent_body()
    cfg = body["agent_config"]
    assert cfg["webhook_url"] == "https://fraud.example/bolna/webhook/s3cret-value"
    task = cfg["tasks"][0]
    tools = task["tools_config"]["api_tools"]
    assert [t["name"] for t in tools["tools"]] == ["report_scam_risk"]
    assert "value" not in tools["tools"][0]
    params = tools["tools_params"]["report_scam_risk"]
    assert params["url"] == "https://fraud.example/bolna/tool/report"
    assert params["api_token"] == "Bearer s3cret-value"
    assert task["task_config"]["check_if_user_online"] is False
    assert "{{from_number}}" in body["agent_prompts"]["task_1"]["system_prompt"]


def test_tool_params_cover_every_property():
    tool = json.loads((Path(bolna_setup.ROOT) / "bolna/report_scam_risk.json").read_text())
    props = tool["parameters"]["properties"]
    assert set(tool["value"]["param"]) == set(props)
    assert all(v == f"%({k})s" for k, v in tool["value"]["param"].items())
    assert tool["key"] == "custom_task"


def test_dry_run_never_prints_the_secret(setup_env, capsys):
    bolna_setup.main(["create", "--dry-run"])
    out = capsys.readouterr().out
    assert "s3cret-value" not in out and "<BOLNA_SECRET>" in out


def test_otp_agent_reads_the_code_and_has_no_tools_or_webhook(setup_env):
    body = bolna_setup.otp_agent_body()
    cfg = body["agent_config"]
    assert cfg["agent_welcome_message"].count("{otp_spoken}") == 4
    assert "webhook_url" not in cfg
    task = cfg["tasks"][0]
    assert "api_tools" not in task["tools_config"]
    assert task["task_config"]["call_terminate"] <= 60
    assert "s3cret-value" not in json.dumps(body)
