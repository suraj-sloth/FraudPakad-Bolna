"""API for the FraudPakad Caller ID Android app.

The app screens incoming calls (Android's call-screening role, like Truecaller). It can't hear calls (Android
reserves call audio for system apps), so it does three things around the Bolna agent:
  - lookup: is this incoming number a known scam?  (scam_numbers, filled by the Bolna agent's verdicts)
  - shield: ring me with the Bolna agent now, and remember who is calling me
  - report: I think this number is a scammer
When the Bolna agent confirms a scam on a shielded call, the caller's number is added to the shared list,
so every other user's phone flags it from then on.

Pairing: the user taps "Get a code for the app" on the PWA dashboard (or /app in Telegram) and types the
6-digit code into the app; the app gets a device token.
"""
import hashlib
import secrets
import time
from contextlib import closing

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import accounts
import config

router = APIRouter()
PAIR_CODES: dict[str, tuple[int, float]] = {}  # code -> (chat_id, expires)
PENDING_SHIELDS: dict[str, tuple[str, float]] = {}  # protected phone -> (incoming caller number, when)
SHIELD_WINDOW_SEC = 30 * 60
PAIR_TTL_SEC = 600


def init_db() -> None:
    with closing(accounts.db()) as c, c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS devices (token_hash TEXT PRIMARY KEY, chat_id INTEGER, created REAL);
            CREATE TABLE IF NOT EXISTS scam_numbers (
                phone TEXT PRIMARY KEY, scam_type TEXT, agent_confirmed INTEGER DEFAULT 0,
                user_reports INTEGER DEFAULT 0, first_seen REAL, last_seen REAL);
            """
        )


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def pair_code(chat_id: int) -> str:
    now = time.time()
    for code in [c for c, (_, exp) in PAIR_CODES.items() if exp < now]:
        del PAIR_CODES[code]
    code = f"{secrets.randbelow(10**6):06d}"
    while code in PAIR_CODES:
        code = f"{secrets.randbelow(10**6):06d}"
    PAIR_CODES[code] = (chat_id, now + PAIR_TTL_SEC)
    return code


def device_user(request: Request) -> int | None:
    token = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    if not token:
        return None
    with closing(accounts.db()) as c:
        row = c.execute("SELECT chat_id FROM devices WHERE token_hash=?", (_hash(token),)).fetchone()
    return row["chat_id"] if row else None


def scam_info(phone: str) -> dict:
    with closing(accounts.db()) as c:
        row = c.execute("SELECT * FROM scam_numbers WHERE phone=?", (phone,)).fetchone()
    if not row:
        return {"known_scam": False, "agent_confirmed": 0, "user_reports": 0, "scam_type": ""}
    return {"known_scam": row["agent_confirmed"] > 0 or row["user_reports"] >= 2,
            "agent_confirmed": row["agent_confirmed"], "user_reports": row["user_reports"],
            "scam_type": row["scam_type"] or ""}


def record_scam_number(phone: str, scam_type: str, confirmed_by_agent: bool) -> None:
    now = time.time()
    col = "agent_confirmed" if confirmed_by_agent else "user_reports"
    with closing(accounts.db()) as c, c:
        c.execute(
            f"INSERT INTO scam_numbers(phone, scam_type, {col}, first_seen, last_seen) VALUES (?,?,1,?,?) "
            f"ON CONFLICT(phone) DO UPDATE SET {col}={col}+1, last_seen=excluded.last_seen, "
            f"scam_type=CASE WHEN excluded.scam_type<>'' THEN excluded.scam_type ELSE scam_numbers.scam_type END",
            (phone, scam_type or "", now, now),
        )


def on_agent_verdict(protected_phone: str, risk: str, scam_type: str) -> str | None:
    """Called by server.py when the Bolna agent reports a scam. Returns the scammer's number if we knew it."""
    pending = PENDING_SHIELDS.get(protected_phone)
    if risk != "scam" or not pending or time.time() - pending[1] > SHIELD_WINDOW_SEC:
        return None
    del PENDING_SHIELDS[protected_phone]
    record_scam_number(pending[0], scam_type, confirmed_by_agent=True)
    return pending[0]


def _unauthorised() -> JSONResponse:
    return JSONResponse({"error": "link the app first: get a code on your FraudPakad dashboard"}, 401)


async def _body(request: Request) -> dict:
    try:
        data = await request.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


@router.post("/api/app/pair")
async def pair(request: Request) -> JSONResponse:
    code = str((await _body(request)).get("code", "")).strip()
    entry = PAIR_CODES.pop(code, None)
    if not entry or entry[1] < time.time():
        return JSONResponse({"error": "code expired or wrong; get a new one on your FraudPakad dashboard"}, 400)
    token = secrets.token_urlsafe(32)
    with closing(accounts.db()) as c, c:
        c.execute("INSERT INTO devices(token_hash, chat_id, created) VALUES (?,?,?)", (_hash(token), entry[0], time.time()))
    u = accounts.get_user(entry[0])
    return JSONResponse({"token": token, "name": (u["name"] if u else "") or "",
                         "phone": (u["phone"] if u else "") or ""})


@router.get("/api/app/lookup")
async def lookup(request: Request, number: str = "") -> JSONResponse:
    if device_user(request) is None:
        return _unauthorised()
    phone = accounts.normalize_phone(number)
    if not phone:
        return JSONResponse({"known_scam": False, "agent_confirmed": 0, "user_reports": 0, "scam_type": ""})
    return JSONResponse({"number": phone, **scam_info(phone)})


@router.post("/api/app/shield")
async def shield(request: Request) -> JSONResponse:
    chat_id = device_user(request)
    if chat_id is None:
        return _unauthorised()
    caller = accounts.normalize_phone(str((await _body(request)).get("caller_number", "")))
    u = accounts.get_user(chat_id)
    msg = await accounts.call_me(chat_id)
    if caller and u and u["phone"]:
        PENDING_SHIELDS[u["phone"]] = (caller, time.time())
    ok = msg.startswith("📞")
    return JSONResponse({"ok": ok, "message": msg, "fraudpakad_number": config.FRAUD_SHIELD_NUMBER}, 200 if ok else 409)


@router.post("/api/app/report")
async def report(request: Request) -> JSONResponse:
    if device_user(request) is None:
        return _unauthorised()
    phone = accounts.normalize_phone(str((await _body(request)).get("number", "")))
    if not phone:
        return JSONResponse({"error": "bad number"}, 400)
    record_scam_number(phone, "", confirmed_by_agent=False)
    return JSONResponse({"ok": True, **scam_info(phone)})
