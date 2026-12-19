"""Create and wire up the FraudPakad Bolna agent from bolna/agent_prompt.md and bolna/report_scam_risk.json.

Reads .env (BOLNA_API_KEY, PUBLIC_HOST, BOLNA_SECRET). Never prints the key or the secret.

  python scripts/bolna_setup.py check                 # key works? wallet, concurrency
  python scripts/bolna_setup.py numbers               # your Bolna phone numbers and their ids
  python scripts/bolna_setup.py create [--dry-run]    # create the agent, print BOLNA_AGENT_ID
  python scripts/bolna_setup.py link PHONE_NUMBER_ID  # answer that number with the agent (inbound)
  python scripts/bolna_setup.py update                # push bolna/agent_prompt.md + settings to the existing agent
  python scripts/bolna_setup.py create-otp            # the small agent that reads sign-in codes, print BOLNA_OTP_AGENT_ID
  python scripts/bolna_setup.py tool-json             # the custom function JSON to paste in the dashboard

Every provider choice below can be overridden with an env var, because Bolna validates model/voice pairs.
"""
import json
import os
import sys
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

API = os.getenv("BOLNA_API", "https://api.bolna.ai")
KEY = os.getenv("BOLNA_API_KEY", "")
HOST = os.getenv("PUBLIC_HOST", "")
SECRET = os.getenv("BOLNA_SECRET", "")
AGENT_ID = os.getenv("BOLNA_AGENT_ID", "")

WELCOME = os.getenv(
    "BOLNA_WELCOME",
    "FraudPakad सुन रहा है। FraudPakad is listening. Please continue your call.",
)


def tool_json(secret: str = "") -> dict:
    tool = json.loads((ROOT / "bolna/report_scam_risk.json").read_text())
    tool["value"]["url"] = f"https://{HOST}/bolna/tool/report"
    tool["value"]["api_token"] = f"Bearer {secret or SECRET}"
    return tool


def agent_body(secret: str = "") -> dict:
    tool = tool_json(secret)
    params = tool.pop("value")
    return {
        "agent_config": {
            "agent_name": os.getenv("BOLNA_AGENT_NAME", "FraudPakad Guardian"),
            "agent_welcome_message": WELCOME,
            "webhook_url": f"https://{HOST}/bolna/webhook/{secret or SECRET}",
            "tasks": [{
                "task_type": "conversation",
                "toolchain": {"execution": "sequential", "pipelines": [["transcriber", "llm", "synthesizer"]]},
                "tools_config": {
                    "llm_agent": {
                        "agent_type": "simple_llm_agent",
                        "agent_flow_type": "streaming",
                        "llm_config": {
                            "provider": os.getenv("BOLNA_LLM_PROVIDER", "openai"),
                            "model": os.getenv("BOLNA_LLM_MODEL", "gpt-4.1-mini"),
                            "max_tokens": 300,
                            "temperature": 0.1,
                        },
                    },
                    "synthesizer": {
                        "provider": os.getenv("BOLNA_TTS_PROVIDER", "elevenlabs"),
                        "provider_config": {
                            "voice": os.getenv("BOLNA_TTS_VOICE", "Angelica"),
                            "voice_id": os.getenv("BOLNA_TTS_VOICE_ID", "IkSv4tkouLJ6kYsQA7XD"),
                            "model": os.getenv("BOLNA_TTS_MODEL", "eleven_v4_turbo"),
                        },
                        "stream": True, "buffer_size": 250, "audio_format": "wav",
                    },
                    "transcriber": {
                        "provider": os.getenv("BOLNA_STT_PROVIDER", "sarvam"),
                        "model": os.getenv("BOLNA_STT_MODEL", "saaras:v4"),
                        "language": os.getenv("BOLNA_STT_LANGUAGE", "hi"),
                        "stream": True, "endpointing": 400,
                    },
                    "input": {"provider": os.getenv("BOLNA_TELEPHONY", "plivo"), "format": "wav"},
                    "output": {"provider": os.getenv("BOLNA_TELEPHONY", "plivo"), "format": "wav"},
                    "api_tools": {"tools": [tool], "tools_params": {tool["name"]: params}},
                },
                "task_config": {
                    "call_terminate": 1800,  # a digital-arrest call can run long
                    "hangup_after_silence": 60,
                    "check_if_user_online": False,  # never ask "are you still there?" into someone's call
                    "backchanneling": False,
                    "number_of_words_for_interruption": 25,  # the scammer can't talk over the warning
                },
            }],
        },
        "agent_prompts": {"task_1": {"system_prompt": (ROOT / "bolna/agent_prompt.md").read_text()}},
    }


OTP_WELCOME = (
    "नमस्ते, यह FraudPakad ऐप से साइन-इन की पुष्टि है। ऐप में यह नंबर डालें: {otp_spoken}. फिर से: {otp_spoken}. "
    "This is FraudPakad confirming your sign-in. Type this number into the app: {otp_spoken}. Again: {otp_spoken}. "
    "If you didn't ask for this, please ignore this call. Goodbye."
)
OTP_PROMPT = (
    "You are FraudPakad's sign-in confirmation call. The person just asked to sign in to the FraudPakad app with "
    "this phone number, and you have read them the 6-digit number to type into the app: {otp_spoken}. "
    "If they ask, repeat it slowly, digit by digit. You never ask for any information. "
    "If they did not request it, tell them to ignore this call. Then say goodbye."
)


def otp_agent_body() -> dict:
    """A tiny agent: reads the code from user_data.otp_spoken, then the call ends on its own."""
    body = agent_body()
    cfg = body["agent_config"]
    cfg["agent_name"] = os.getenv("BOLNA_OTP_AGENT_NAME", "FraudPakad Sign-in Code")
    cfg["agent_welcome_message"] = OTP_WELCOME
    cfg.pop("webhook_url", None)
    task = cfg["tasks"][0]
    task["tools_config"].pop("api_tools", None)
    task["tools_config"]["llm_agent"]["llm_config"]["max_tokens"] = 80
    task["task_config"] = {
        "call_terminate": 45,  # a code call never needs longer
        "hangup_after_silence": 6,
        "check_if_user_online": False,
        "backchanneling": False,
        "number_of_words_for_interruption": 25,  # the code is read out in full
    }
    body["agent_prompts"] = {"task_1": {"system_prompt": OTP_PROMPT}}
    return body


def masked(obj):
    """The body with secrets blanked, safe to print."""
    return json.loads(json.dumps(obj).replace(SECRET, "<BOLNA_SECRET>")) if SECRET else obj


def call(method: str, path: str, **kw) -> httpx.Response:
    r = httpx.request(method, f"{API}{path}", headers={"Authorization": f"Bearer {KEY}"}, timeout=30, **kw)
    if r.status_code >= 300:
        print(f"HTTP {r.status_code}: {r.text[:1500]}", file=sys.stderr)
        sys.exit(1)
    return r


def need(*names):
    missing = [n for n in names if not os.getenv(n)]
    if missing:
        sys.exit(f"Set {', '.join(missing)} in .env first")


def main(argv: list[str]) -> None:
    cmd = argv[0] if argv else "help"
    if cmd == "check":
        need("BOLNA_API_KEY")
        me = call("GET", "/user/me").json()
        print(f"OK: {me.get('name')} · wallet {me.get('wallet')} · concurrency {me.get('concurrency')}")
    elif cmd == "numbers":
        need("BOLNA_API_KEY")
        for n in call("GET", "/phone-numbers/all").json():
            print(n.get("phone_number"), n.get("id"), n.get("telephony_provider"), "agent:", n.get("agent_id"))
    elif cmd == "create":
        need("PUBLIC_HOST", "BOLNA_SECRET")
        body = agent_body()
        if "--dry-run" in argv:
            print(json.dumps(masked(body), indent=2, ensure_ascii=False))
            return
        need("BOLNA_API_KEY")
        out = call("POST", "/v2/agent", json=body).json()
        print(f"Created. Add to .env:  BOLNA_AGENT_ID={out.get('agent_id')}")
    elif cmd == "update":
        need("BOLNA_API_KEY", "BOLNA_AGENT_ID", "PUBLIC_HOST", "BOLNA_SECRET")
        call("PUT", f"/v2/agent/{AGENT_ID}", json=agent_body())
        print("Updated the agent's prompt, tool and settings from this repo.")
    elif cmd == "update-otp":
        need("BOLNA_API_KEY", "BOLNA_OTP_AGENT_ID")
        call("PUT", f"/v2/agent/{os.environ['BOLNA_OTP_AGENT_ID']}", json=otp_agent_body())
        print("Updated the sign-in agent from this repo.")
    elif cmd == "create-otp":
        body = otp_agent_body()
        if "--dry-run" in argv:
            print(json.dumps(masked(body), indent=2, ensure_ascii=False))
            return
        need("BOLNA_API_KEY")
        out = call("POST", "/v2/agent", json=body).json()
        print(f"Created. Add to .env:  BOLNA_OTP_AGENT_ID={out.get('agent_id')}")
    elif cmd == "link":
        need("BOLNA_API_KEY", "BOLNA_AGENT_ID")
        if len(argv) < 2:
            sys.exit("usage: link PHONE_NUMBER_ID   (ids from: numbers)")
        out = call("POST", "/inbound/setup", json={"agent_id": AGENT_ID, "phone_number_id": argv[1]}).json()
        print(f"Linked {out.get('phone_number')} → agent. Set FRAUD_SHIELD_NUMBER={out.get('phone_number')}")
    elif cmd == "tool-json":
        need("PUBLIC_HOST")
        print(json.dumps(tool_json("<BOLNA_SECRET from .env>"), indent=2, ensure_ascii=False))
    else:
        print(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
