"""FraudPakad on Bolna: merge a voice agent into a suspicious call, alert the family on Telegram.

Flow:
  The user merges the FraudPakad (Bolna) number into a suspicious call, or taps "Call me now" and we ring them.
  -> a Bolna voice agent joins: Bolna's speech-to-text transcribes, Bolna's LLM judges the scam intent
  -> on "suspicious" / "scam" the agent calls our tool POST /bolna/tool/report
       -> alerts (Web Push to the PWA; Telegram if enabled): 🟡 heads-up / 🚨 alert to the family, advice to the person
       -> the tool's reply tells the agent to speak the warning out loud on the call (scam only)
  -> Bolna's execution webhook POST /bolna/webhook/{secret} tells us when the call starts and ends
       -> end-of-call summary to the family
  -> PWA: phone sign-in by voice code, push alerts (web.py), numbers + Shield (accounts.py); live view at /live

Run:  uvicorn server:app --host 127.0.0.1 --port 8001
"""
import asyncio
import hmac
import logging
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Literal

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, field_validator

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("fraudpakad")
logging.getLogger("httpx").setLevel(logging.WARNING)  # its request log would print the bot token

import accounts  # noqa: E402
import app_api  # noqa: E402
import config  # noqa: E402
import fcm  # noqa: E402
import web  # noqa: E402
from web import notify  # noqa: E402


@asynccontextmanager
async def lifespan(app: FastAPI):
    accounts.init_db()
    app_api.init_db()
    web.init_db()
    fcm.init_db()
    await accounts.setup_telegram()
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(accounts.router)
app.include_router(app_api.router)
app.include_router(web.router)

RISK_RANK = {"none": 0, "safe": 0, "suspicious": 1, "scam": 2}
TERMINAL = {"completed", "call-disconnected", "no-answer", "busy", "failed", "canceled", "stopped", "error",
            "balance-low"}


# ---------------------------------------------------------------- state

class Verdict(BaseModel):
    """What the Bolna agent reports through the report_scam_risk tool."""
    risk: Literal["safe", "suspicious", "scam"]
    scam_type: str = ""
    red_flags: list[str] = []
    victim_advice_en: str = ""
    victim_advice_hi: str = ""
    relative_summary: str = ""
    scammer_roast: str = ""

    @field_validator("risk", mode="before")
    @classmethod
    def _risk(cls, v):
        return str(v or "").strip().lower()

    @field_validator("red_flags", mode="before")
    @classmethod
    def _flags(cls, v):
        # Tool params arrive as one string: "flag one ; flag two"
        if isinstance(v, str):
            v = [p for p in (s.strip(" -•\t") for s in v.replace("\n", ";").split(";")) if p]
        return list(v or [])[:5]


@dataclass
class Call:
    sid: str  # Bolna's {call_sid} (the telephony provider's call id)
    caller: str  # the protected person's number
    started: float = field(default_factory=time.time)
    segments: list[str] = field(default_factory=list)  # transcript lines (from Bolna's webhook)
    verdict: Verdict | None = None
    alerted: str = "none"  # highest risk level already alerted on
    status: str = "live"
    execution_id: str = ""


CALLS: dict[str, Call] = {}
KEEP_ENDED_SEC = 3600  # ended calls stay visible on /live for an hour
MAX_LIVE_SEC = 30 * 60  # a call we never heard end is treated as over after this
MAX_CALLS = 200  # hard cap so memory stays flat on a small box


def prune_calls(now: float | None = None) -> None:
    """Forget old ended calls; keeps memory bounded however long the server runs."""
    now = now or time.time()
    for c in CALLS.values():
        if c.status == "live" and now - c.started > MAX_LIVE_SEC:
            c.status = "ended"
    for sid in [s for s, c in CALLS.items() if c.status == "ended" and now - c.started > KEEP_ENDED_SEC]:
        del CALLS[sid]
    if len(CALLS) > MAX_CALLS:
        ended = sorted((c for c in CALLS.values() if c.status == "ended"), key=lambda c: c.started)
        for c in ended[: len(CALLS) - MAX_CALLS]:
            del CALLS[c.sid]


def own_numbers() -> set[str]:
    return {n for n in (accounts.normalize_phone(config.FRAUD_SHIELD_NUMBER),
                        accounts.normalize_phone(config.BOLNA_FROM_NUMBER)) if n}


def protected_number(*candidates: str) -> str:
    """Pick the protected person's number out of the call's numbers: not ours, preferably a subscriber's."""
    nums = []
    for raw in candidates:
        raw = str(raw or "")
        if "{" in raw or "%(" in raw:  # an un-substituted template variable
            continue
        n = accounts.normalize_phone(raw)
        if n and n not in own_numbers() and n not in nums:
            nums.append(n)
    for n in nums:
        victims, watchers = accounts.recipients(n)
        if victims or watchers:
            return n
    return nums[0] if nums else "unknown"


def find_call(sid: str, execution_id: str = "", caller: str = "") -> Call | None:
    if sid and sid in CALLS:
        return CALLS[sid]
    for c in CALLS.values():
        if execution_id and c.execution_id == execution_id:
            return c
    # Tool calls and webhooks can disagree on ids; fall back to this person's live call
    live = [c for c in CALLS.values() if c.status == "live" and caller != "unknown" and c.caller == caller]
    return max(live, key=lambda c: c.started) if live else None


def start_call(sid: str, caller: str, execution_id: str = "") -> Call:
    call = find_call(sid, execution_id, caller)
    if call is None:
        prune_calls()
        call = Call(sid=sid or execution_id or f"call-{time.time_ns()}", caller=caller, execution_id=execution_id)
        CALLS[call.sid] = call
        asyncio.create_task(notify_listening(call))
    if execution_id and not call.execution_id:
        call.execution_id = execution_id
    if call.caller == "unknown" and caller != "unknown":
        call.caller = caller
    return call


# ---------------------------------------------------------------- verdicts + telegram

async def apply_verdict(call: Call, verdict: Verdict) -> None:
    if call.verdict is None or RISK_RANK[verdict.risk] >= RISK_RANK[call.verdict.risk]:
        call.verdict = verdict  # never downgrade: calm later lines don't undo earlier red flags
    log.info("[%s] verdict %s: %s", call.sid[-6:], call.verdict.risk, call.verdict.scam_type)
    await maybe_alert(call)


def instruction_for(call: Call, family: int) -> str:
    """The tool's reply. Bolna feeds it to the agent's LLM, which acts on it."""
    v = call.verdict
    if v is None or v.risk == "safe":
        return "Nothing to do. Stay silent and keep listening."
    told = f"{family} family member(s) were alerted on their phones." if family else "No family member is subscribed."
    if v.risk == "suspicious":
        return f"Recorded as suspicious. {told} Say nothing. Stay silent and keep listening."
    hi = v.victim_advice_hi or "यह फ्रॉड कॉल लग रही है। पैसे या OTP न दें, फ़ोन काट दें।"
    en = v.victim_advice_en or "This looks like a scam. Do not pay or share any OTP. Hang up now."
    roast = v.scammer_roast or "Sir, yeh trick pehchaan li gayi hai. FraudPakad sun raha hai. Dhanyavaad."
    return (f"Scam confirmed. {told} Now, ONCE: first say this warning to the person you protect, slowly and calmly: "
            f"\"FraudPakad warning. {hi} {en}\" Then say this to the caller: \"{roast}\" "
            f"After that, stay silent. Only if the caller keeps pushing the scam, you may answer with one short witty "
            f"Hinglish line (under 15 words, at most 3 in the whole call) making clear the trick has been recognised. "
            f"Stay polite: never threaten, never swear, and never reveal anything about the person you protect.")


async def maybe_alert(call: Call) -> int:
    """Send Telegram alerts for a risk level we haven't alerted on yet. Returns the number of family watchers."""
    v = call.verdict
    victims, watchers = accounts.recipients(call.caller)
    if v is None or RISK_RANK[v.risk] <= RISK_RANK[call.alerted]:
        return len(watchers)
    call.alerted = v.risk
    scammer = app_api.on_agent_verdict(call.caller, v.risk, v.scam_type)
    if scammer:
        log.info("[%s] scammer number added to the shared list", call.sid[-6:])
    flags = "\n".join(f"• {f}" for f in v.red_flags[:5])
    jobs = []
    if v.risk == "suspicious":
        for chat_id, label in watchers:
            jobs.append(notify(chat_id, (
                f"🟡 FraudPakad heads-up\n\n"
                f"{label} ({call.caller}) is on a call with some warning signs.\n"
                f"{v.relative_summary}\n\n"
                f"Red flags:\n{flags or '• (still listening)'}\n\n"
                + (f"🔥 {v.scammer_roast}\n\n" if v.scammer_roast else "")
                + f"We're still listening and will alert you if it turns into a scam. "
                f"You may want to call {label} now."
            )))
    if v.risk == "scam":
        for chat_id, label in watchers:
            jobs.append(notify(chat_id, (
                f"🚨 FRAUDPAKAD ALERT\n\n"
                f"{label} ({call.caller}) is on a likely SCAM call RIGHT NOW.\n"
                f"Type: {v.scam_type}\n\n{v.relative_summary}\n\n"
                f"Red flags:\n{flags}\n\n"
                + (f"📵 Scammer's number {scammer} is now flagged for every FraudPakad user.\n\n" if scammer else "")
                + (f"🔥 Roast: {v.scammer_roast}\n\n" if v.scammer_roast else "")
                + f"🗣️ FraudPakad is warning {label} on the call right now.\n"
                f"👉 Call {label} on {call.caller} and ask them to hang up. Do not let them pay or share OTP.\n"
                f"Report: 1930 / cybercrime.gov.in"
            )))
    icon = "🔴" if v.risk == "scam" else "🟡"
    for chat_id in victims:
        roast = f"\n\n🔥 {v.scammer_roast}" if v.scammer_roast and v.risk == "scam" else ""
        jobs.append(notify(chat_id, f"{icon} {v.victim_advice_hi}\n\n{v.victim_advice_en}{roast}"))
    log.info("[%s] alerting %d victim(s), %d watcher(s)", call.sid[-6:], len(victims), len(watchers))
    await asyncio.gather(*jobs)
    return len(watchers)


async def notify_listening(call: Call) -> None:
    victims, _ = accounts.recipients(call.caller)
    await asyncio.gather(*(
        notify(cid, "🛡️ FraudPakad is listening to your call. Keep talking normally. "
                     "Don't share OTP or send money.\nFraudPakad आपकी कॉल सुन रहा है। OTP या पैसे न दें।")
        for cid in victims
    ))


async def send_call_summary(call: Call) -> None:
    if RISK_RANK[call.alerted] < RISK_RANK["scam"] or call.verdict is None:
        return
    _, watchers = accounts.recipients(call.caller)
    mins = (time.time() - call.started) / 60
    await asyncio.gather(*(
        notify(chat_id, (
            f"ℹ️ FraudPakad: {label}'s call ended after {mins:.1f} min.\n"
            f"Final verdict: {call.verdict.risk.upper()}: {call.verdict.scam_type}.\n"
            f"Please check on them. If money was sent, call 1930 immediately (the first hour matters)."
        ))
        for chat_id, label in watchers
    ))


async def end_call(call: Call) -> None:
    if call.status == "ended":
        return
    call.status = "ended"
    await send_call_summary(call)
    log.info("call %s ended", call.sid)


# ---------------------------------------------------------------- bolna

def secret_ok(given: str | None) -> bool:
    return bool(config.BOLNA_SECRET) and hmac.compare_digest(given or "", config.BOLNA_SECRET)


async def read_body(request: Request) -> dict:
    if request.method == "GET":
        return dict(request.query_params)
    if "json" in request.headers.get("content-type", ""):
        try:
            data = await request.json()
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}
    return dict(await request.form())


async def report(data: dict) -> tuple[dict, Call | None]:
    """Shared by the Bolna tool and /api/simulate."""
    try:
        if data.get("witty_line") and not data.get("scammer_roast"):
            data = {**data, "scammer_roast": data["witty_line"]}  # the tool's parameter name for it
        verdict = Verdict.model_validate({k: data.get(k) for k in Verdict.model_fields if data.get(k) is not None})
    except ValueError as e:
        return {"ok": False, "error": f"bad report: {e}"}, None
    caller = data.get("caller") or protected_number(data.get("from_number"), data.get("to_number"))
    call = start_call(str(data.get("call_sid") or ""), caller, str(data.get("execution_id") or ""))
    await apply_verdict(call, verdict)
    _, watchers = accounts.recipients(call.caller)
    return {"ok": True, "risk": call.verdict.risk, "family_alerted": len(watchers),
            "instruction": instruction_for(call, len(watchers))}, call


@app.api_route("/bolna/tool/report", methods=["GET", "POST"])
async def bolna_tool_report(request: Request) -> Response:
    """The agent's report_scam_risk custom function."""
    given = request.headers.get("x-api-secret") or request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not secret_ok(given):
        return JSONResponse({"ok": False, "error": "unauthorised"}, 401)
    out, _ = await report(await read_body(request))
    return JSONResponse(out, 200 if out["ok"] else 400)


@app.post("/bolna/webhook/{secret}")
async def bolna_webhook(secret: str, request: Request) -> dict:
    """Bolna execution webhook: several POSTs per call as its status changes."""
    if not secret_ok(secret):
        return {"ok": False}
    ex = await read_body(request)
    status = str(ex.get("status", ""))
    tel = ex.get("telephony_data") or {}
    sid = str(tel.get("provider_call_id") or "")
    execution_id = str(ex.get("id") or ex.get("execution_id") or "")
    caller = protected_number(ex.get("user_number"), tel.get("to_number"), tel.get("from_number"))
    log.info("bolna webhook %s: %s (%s)", execution_id[-6:], status, caller)
    if status in TERMINAL:
        call = find_call(sid, execution_id, caller)
        if call is None:  # ended before anything was reported: nothing to tell anyone
            return {"ok": True}
        if ex.get("transcript"):
            call.segments = [ln for ln in str(ex["transcript"]).splitlines() if ln.strip()][-200:]
        await end_call(call)
    elif status in ("in-progress", "ringing", "initiated", "queued"):
        if status == "in-progress":
            start_call(sid, caller, execution_id)
    return {"ok": True}


@app.get("/bolna/caller")
async def bolna_caller(request: Request, contact_number: str = "") -> dict:
    """Inbound 'internal API' data source: Bolna injects the result into the agent's prompt."""
    if not secret_ok(request.headers.get("authorization", "").removeprefix("Bearer ").strip()):
        return {}
    phone = accounts.normalize_phone(contact_number) or ""
    u = accounts.get_user_by_phone(phone) if phone else None
    _, watchers = accounts.recipients(phone) if phone else ([], [])
    name = (u["name"] if u else "") or (watchers[0][1] if watchers else "")
    return {"protected_person": name or "the person who added you", "family_watchers": len(watchers)}


# ---------------------------------------------------------------- testing + live view


def visible_numbers(request: Request) -> set[str] | None:
    """None = admin (sees everything); otherwise the numbers this logged-in user may see."""
    if config.ADMIN_TOKEN and request.query_params.get("admin") == config.ADMIN_TOKEN:
        return None
    chat_id = accounts.session_user(request)
    return accounts.numbers_of(chat_id) if chat_id else set()


@app.post("/api/simulate")
async def simulate(request: Request) -> Response:
    """Fire the same path as the Bolna tool, without a phone.
    POST {"caller": "+91...", "risk": "scam", "scam_type": "...", ...}
    (admin token, or logged in and caller is one of your numbers)"""
    body = await read_body(request)
    allowed = visible_numbers(request)
    caller = accounts.normalize_phone(str(body.get("caller", ""))) or ""
    if not caller or (allowed is not None and caller not in allowed):
        return JSONResponse({"error": "log in, and use one of your own or watched numbers as caller"}, 403)
    body = {**body, "caller": caller, "call_sid": body.get("call_sid") or f"SIM{time.time_ns()}"}
    out, call = await report(body)
    if call is not None:
        if body.get("transcript"):
            call.segments = [ln for ln in str(body["transcript"]).splitlines() if ln.strip()]
        await end_call(call)
    return JSONResponse(out, 200 if out["ok"] else 400)


@app.get("/api/calls")
async def api_calls(request: Request) -> list[dict]:
    allowed = visible_numbers(request)
    out = []
    for c in sorted(CALLS.values(), key=lambda c: c.started, reverse=True):
        if allowed is not None and c.caller not in allowed:
            continue
        out.append({
            "sid": c.sid, "caller": c.caller, "status": c.status,
            "seconds": int(time.time() - c.started),
            "verdict": c.verdict.model_dump() if c.verdict else None,
            "alerted": c.alerted, "transcript": c.segments[-15:],
        })
        if len(out) >= 10:
            break
    return out


LIVE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><link rel="icon" href="/static/favicon.svg" type="image/svg+xml">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">
<title>FraudPakad · Live calls</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#e8e8e8;margin:0;padding:24px}
h1{margin:0;font-size:22px}h2{font-size:17px;margin:12px 0 4px}header{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin-bottom:16px}
.card{background:#191c22;border-radius:14px;padding:18px;margin-bottom:16px}
.risk{display:inline-block;padding:6px 14px;border-radius:999px;font-weight:700;font-size:20px;color:#fff}
.safe{background:#1f7a3f}.suspicious{background:#e0a82e;color:#1a1300}.scam{background:#c0262d}.pending{background:#444}
.meta{color:#aab3bf;font-size:14px;margin:8px 0}.flags li{margin:4px 0}
a{color:#7cc4ff;text-decoration:underline;display:inline-block;padding:10px 4px}
:focus-visible{outline:3px solid #ffd166;outline-offset:3px;border-radius:6px}
.tx{font-family:ui-monospace,monospace;font-size:13px;color:#bbb;white-space:pre-wrap;margin-top:10px}
.advice{font-size:18px;margin-top:10px}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
</style></head><body>
<header><h1><img src="/static/logo.svg" alt="" width="28" height="28" style="vertical-align:-6px"> FraudPakad · live calls</h1><nav aria-label="Account"><a href="/me">My numbers</a></nav></header>
<main id="calls" aria-busy="false"><p>Waiting for calls…</p></main>
<div id="announce" class="sr" role="status" aria-live="polite"></div>
<script>
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let last='', risks={};
async function tick(){
  let calls;
  try{calls=await (await fetch('/api/calls'+location.search)).json();}catch(e){return;}
  if(!calls.length) return;
  // Re-render only when something other than the seconds counter changed, so screen readers aren't flooded
  const key=JSON.stringify(calls.map(c=>[c.sid,c.status,c.verdict,c.alerted,c.transcript]));
  const news=[];
  for(const c of calls){const r=c.verdict?c.verdict.risk:'pending';
    if(risks[c.sid]&&risks[c.sid]!==r) news.push(`Call from ${c.caller} is now ${r}`); risks[c.sid]=r;}
  if(news.length) document.getElementById('announce').textContent=news.join('. ');
  if(key===last){
    calls.forEach(c=>{const el=document.getElementById('t-'+c.sid); if(el) el.textContent=c.seconds+'s';});
    return;
  }
  last=key;
  document.getElementById('calls').innerHTML=calls.map(c=>{
    const v=c.verdict, r=v?v.risk:'pending';
    return `<article class="card" aria-labelledby="h-${esc(c.sid)}"><h2 id="h-${esc(c.sid)}">Call from ${esc(c.caller)}</h2>
      <span class="risk ${r}">${r.toUpperCase()}</span>
      <div class="meta">${esc(c.status)} · <span id="t-${esc(c.sid)}">${c.seconds}s</span> · alerted: ${esc(c.alerted)}</div>
      ${v?`<div><b>${esc(v.scam_type)}</b></div><ul class="flags" aria-label="Red flags">${v.red_flags.map(f=>`<li>${esc(f)}</li>`).join('')}</ul>
      <div class="advice"><span lang="hi">${esc(v.victim_advice_hi)}</span><br>${esc(v.victim_advice_en)}</div>
      ${v.scammer_roast?`<div class="advice"><span aria-hidden="true">🔥</span> ${esc(v.scammer_roast)}</div>`:''}`:''}
      <details open><summary>Transcript</summary><div class="tx">${c.transcript.map(esc).join('\\n')}</div></details></article>`}).join('');
}
setInterval(tick,1000);tick();
</script></body></html>"""


@app.get("/live", response_class=HTMLResponse)
async def live(request: Request) -> Response:
    if visible_numbers(request) == set():
        return RedirectResponse("/", status_code=303)
    return HTMLResponse(LIVE)
