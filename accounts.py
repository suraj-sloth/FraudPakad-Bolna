"""Subscribers: Telegram bot sign-up, website login, and who gets alerted for which number.

A user (identified by their Telegram chat id) can:
  - register their OWN number  -> they get calm advice during their own scam calls
  - watch other numbers (parents) -> they get the family alert when that number is on a scam call
Calls are matched by the person's number on the Bolna call (inbound: who dialled us; call-me: who we rang).
"""
import asyncio
import hashlib
import hmac
import html
import logging
import re
import secrets
import sqlite3
import time
from contextlib import closing

import httpx
from fastapi import APIRouter, BackgroundTasks, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

import config

log = logging.getLogger("fraud-shield.accounts")
router = APIRouter()
http = httpx.AsyncClient(timeout=10)
TG_API = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}"
BOT = {"username": ""}  # filled at startup by getMe

# ---------------------------------------------------------------- storage


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(db()) as c, c:
        c.execute("PRAGMA journal_mode=WAL")  # readers don't block the writer
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                chat_id INTEGER PRIMARY KEY, name TEXT, username TEXT, phone TEXT, created REAL);
            CREATE TABLE IF NOT EXISTS watches (
                chat_id INTEGER, phone TEXT, label TEXT, created REAL, PRIMARY KEY (chat_id, phone));
            CREATE INDEX IF NOT EXISTS users_phone ON users(phone);
            CREATE INDEX IF NOT EXISTS watches_phone ON watches(phone);
            """
        )


def normalize_phone(raw: str) -> str | None:
    """Best-effort E.164, defaulting to India (+91)."""
    digits = re.sub(r"\D", "", raw or "")
    if raw and raw.strip().startswith("+"):
        return "+" + digits if 8 <= len(digits) <= 15 else None
    if len(digits) == 10:
        return "+91" + digits
    if len(digits) == 11 and digits.startswith("0"):
        return "+91" + digits[1:]
    if len(digits) == 12 and digits.startswith("91"):
        return "+" + digits
    if 8 <= len(digits) <= 15:
        return "+" + digits
    return None


def upsert_user(chat_id: int, name: str, username: str | None) -> None:
    with closing(db()) as c, c:
        c.execute(
            "INSERT INTO users(chat_id, name, username, created) VALUES (?,?,?,?) "
            "ON CONFLICT(chat_id) DO UPDATE SET name=excluded.name, username=excluded.username",
            (chat_id, name, username, time.time()),
        )


def set_own_phone(chat_id: int, phone: str) -> None:
    with closing(db()) as c, c:
        c.execute("UPDATE users SET phone=? WHERE chat_id=?", (phone, chat_id))


def add_watch(chat_id: int, phone: str, label: str) -> None:
    with closing(db()) as c, c:
        c.execute(
            "INSERT INTO watches(chat_id, phone, label, created) VALUES (?,?,?,?) "
            "ON CONFLICT(chat_id, phone) DO UPDATE SET label=excluded.label",
            (chat_id, phone, label or "Family", time.time()),
        )


def remove_watch(chat_id: int, phone: str) -> bool:
    with closing(db()) as c, c:
        return c.execute("DELETE FROM watches WHERE chat_id=? AND phone=?", (chat_id, phone)).rowcount > 0


def get_user(chat_id: int) -> sqlite3.Row | None:
    with closing(db()) as c:
        return c.execute("SELECT * FROM users WHERE chat_id=?", (chat_id,)).fetchone()


def get_user_by_phone(phone: str) -> sqlite3.Row | None:
    with closing(db()) as c:
        return c.execute("SELECT * FROM users WHERE phone=?", (phone,)).fetchone()


def _watches_of_phone(phone: str) -> list[sqlite3.Row]:
    with closing(db()) as c:
        return c.execute("SELECT * FROM watches WHERE phone=?", (phone,)).fetchall()


def list_watches(chat_id: int) -> list[sqlite3.Row]:
    with closing(db()) as c:
        return c.execute("SELECT * FROM watches WHERE chat_id=? ORDER BY created", (chat_id,)).fetchall()


def numbers_of(chat_id: int) -> set[str]:
    """Numbers whose calls this user may see: their own + the ones they watch (one query)."""
    with closing(db()) as c:
        rows = c.execute(
            "SELECT phone FROM users WHERE chat_id=? AND phone IS NOT NULL "
            "UNION SELECT phone FROM watches WHERE chat_id=?",
            (chat_id, chat_id),
        )
        return {r["phone"] for r in rows}


def recipients(caller: str) -> tuple[list[str], list[tuple[str, str]]]:
    """For a caller number: (victim chat ids, [(watcher chat id, label)])."""
    phone = normalize_phone(caller) or caller
    with closing(db()) as c:
        victims = [str(r["chat_id"]) for r in c.execute("SELECT chat_id FROM users WHERE phone=?", (phone,))]
        watchers = [
            (str(r["chat_id"]), r["label"])
            for r in c.execute("SELECT chat_id, label FROM watches WHERE phone=?", (phone,))
            if str(r["chat_id"]) not in victims
        ]
    if config.VICTIM_CHAT_ID and config.VICTIM_CHAT_ID not in victims:
        victims.append(config.VICTIM_CHAT_ID)
    for cid in config.RELATIVE_CHAT_IDS:
        if cid not in {w for w, _ in watchers}:
            watchers.append((cid, "Family"))
    return victims, watchers


# ---------------------------------------------------------------- telegram


async def tg(method: str, **payload) -> dict:
    try:
        r = await http.post(f"{TG_API}/{method}", json=payload)
        data = r.json()
        if not data.get("ok"):
            log.error("telegram %s failed: %s", method, data)
        return data
    except (httpx.HTTPError, ValueError) as e:
        log.error("telegram %s error: %s", method, e)
        return {}


async def tg_send(chat_id: str | int, text: str, **extra) -> None:
    if not config.TELEGRAM_ENABLED or int(chat_id) < 0:  # negative ids are phone (PWA) accounts
        return
    await tg("sendMessage", chat_id=chat_id, text=text, disable_web_page_preview=True, **extra)


async def setup_telegram() -> None:
    if not config.TELEGRAM_ENABLED:
        log.info("telegram disabled (ENABLE_TELEGRAM=false or no token)")
        return
    me = await tg("getMe")
    BOT["username"] = me.get("result", {}).get("username", "")
    if not config.PUBLIC_HOST:
        log.warning("PUBLIC_HOST not set; Telegram webhook not registered")
        return
    await tg(
        "setWebhook",
        url=f"https://{config.PUBLIC_HOST}/tg/webhook",
        secret_token=config.TELEGRAM_WEBHOOK_SECRET or None,
        allowed_updates=["message", "callback_query"],
        drop_pending_updates=True,
    )
    await tg(
        "setMyCommands",
        commands=[
            {"command": "start", "description": "Set up FraudPakad"},
            {"command": "add", "description": "Protect a parent: /add +91XXXXXXXXXX Papa"},
            {"command": "list", "description": "Numbers you protect"},
            {"command": "remove", "description": "Stop protecting a number"},
            {"command": "callme", "description": "FraudPakad calls you, merge it into the suspicious call"},
            {"command": "login", "description": "Get a link to the website"},
            {"command": "app", "description": "Pair the FraudPakad Caller ID Android app"},
            {"command": "help", "description": "How it works"},
        ],
    )
    log.info("telegram bot @%s ready, webhook set", BOT["username"])


SHARE_KEYBOARD = {
    "keyboard": [[{"text": "📱 Share my number / मेरा नंबर दें", "request_contact": True}]],
    "resize_keyboard": True,
    "one_time_keyboard": True,
}


def how_to_use() -> str:
    num = config.FRAUD_SHIELD_NUMBER or "the FraudPakad number"
    return (
        "When a call feels suspicious (police/CBI, bank, courier, 'digital arrest', money/OTP request):\n"
        f"1️⃣ Tap “Add call” and dial {num}\n"
        "2️⃣ Tap “Merge”, then keep talking normally\n"
        "3️⃣ We listen quietly. If it's a scam, FraudPakad warns you on the call and your family gets a message here instantly.\n"
        "Or send /callme and we'll call YOU. Just answer and tap “Merge”.\n\n"
        "जब कॉल पर शक हो: “Add call” दबाएँ, FraudPakad नंबर मिलाएँ, फिर “Merge” दबाएँ। "
        "अगर फ्रॉड है तो आपको और आपके परिवार को तुरंत मैसेज मिलेगा।"
    )


HELP = (
    "🛡️ FraudPakad commands\n"
    "• Share your number with the button below, so we can warn YOU\n"
    "• /add +91XXXXXXXXXX Papa: protect a parent (you get the alert)\n"
    "• Or send a parent's contact card (📎 → Contact)\n"
    "• /list: numbers you protect\n"
    "• /remove +91XXXXXXXXXX\n"
    "• /callme: we call you, you merge us into the suspicious call\n"
    "• /login: open your dashboard on the website\n"
    "• /app: pair the FraudPakad Caller ID Android app"
)

LOGIN_TOKENS: dict[str, tuple[int, float]] = {}
LAST_CALLME: dict[int, float] = {}
CALLME_COOLDOWN = 90  # seconds
CALLME_BUTTON = {"inline_keyboard": [[{"text": "📞 Call me now / मुझे कॉल करो", "callback_data": "callme"}]]}


async def bolna_call(to: str) -> tuple[bool, str]:
    """Ask Bolna to ring `to` with the FraudPakad agent; the user then merges it into the suspicious call."""
    if not (config.BOLNA_API_KEY and config.BOLNA_AGENT_ID):
        log.error("call-me requested but BOLNA_API_KEY / BOLNA_AGENT_ID missing")
        return False, (
            f"Call-me isn't available right now. Add us yourself instead:\n"
            f"Add call → dial {config.FRAUD_SHIELD_NUMBER or 'the FraudPakad number'} → Merge.\n"
            f"“Add call” दबाएँ → FraudPakad नंबर मिलाएँ → “Merge”।"
        )
    u = get_user_by_phone(to)
    label = next((w["label"] for w in _watches_of_phone(to)), "")
    body = {"agent_id": config.BOLNA_AGENT_ID, "recipient_phone_number": to,
            "user_data": {"protected_person": (u["name"] if u else "") or label or "the person who added you"}}
    if config.BOLNA_FROM_NUMBER:
        body["from_phone_number"] = config.BOLNA_FROM_NUMBER
    try:
        r = await http.post(f"{config.BOLNA_API}/call", json=body,
                            headers={"Authorization": f"Bearer {config.BOLNA_API_KEY}"})
    except httpx.HTTPError as e:
        log.error("bolna call error: %s", e)
        return False, "Couldn't reach Bolna. Try again."
    try:
        data = r.json()
    except ValueError:
        data = {}
    if r.status_code >= 300:
        log.error("bolna call %s: %s", r.status_code, r.text[:400])
        return False, f"Bolna refused the call: {data.get('message') or data.get('detail') or r.status_code}"
    log.info("call-me: ringing %s (execution %s)", to, data.get("execution_id"))
    return True, ""


async def call_me(chat_id: int, requested: str = "") -> str:
    """Ring the user's OWN number with the FraudPakad agent. Returns a message for the user.

    Only your own number: it was verified at sign-in (or shared from Telegram). Family numbers are typed in,
    so ringing them would let anyone use FraudPakad to call strangers."""
    u = get_user(chat_id)
    own = u["phone"] if u and u["phone"] else None
    if not own:
        return "Add your own number first: sign in with your phone on the FraudPakad website."
    if requested.strip() and normalize_phone(requested) != own:
        return f"For safety I only call your own number ({own})."
    wait = CALLME_COOLDOWN - (time.time() - LAST_CALLME.get(chat_id, 0))
    if wait > 0:
        return f"Already calling, try again in {int(wait)}s."
    LAST_CALLME[chat_id] = time.time()
    ok, err = await bolna_call(own)
    if not ok:
        LAST_CALLME.pop(chat_id, None)
        return "⚠️ " + err
    return (
        f"📞 FraudPakad is calling {own} now.\n"
        "Answer it (“Hold & Accept” if you're on a call), then tap “Merge”. We'll listen quietly.\n"
        "फ़ोन उठाएँ, फिर “Merge” दबाएँ।"
    )


def prune_tokens(now: float | None = None) -> None:
    """Drop expired login tokens and stale call-me cooldowns so these dicts can't grow forever."""
    now = now or time.time()
    for t in [t for t, (_, exp) in LOGIN_TOKENS.items() if exp < now]:
        del LOGIN_TOKENS[t]
    for cid in [c for c, ts in LAST_CALLME.items() if now - ts > CALLME_COOLDOWN]:
        del LAST_CALLME[cid]


def login_link(chat_id: int) -> str:
    prune_tokens()
    tok = secrets.token_urlsafe(16)
    LOGIN_TOKENS[tok] = (chat_id, time.time() + 600)
    return f"https://{config.PUBLIC_HOST}/auth/link?t={tok}"


async def handle_update(update: dict) -> None:
    cq = update.get("callback_query")
    if cq:
        await tg("answerCallbackQuery", callback_query_id=cq["id"])
        if cq.get("data") == "callme" and cq.get("message"):
            chat_id = cq["message"]["chat"]["id"]
            await tg_send(chat_id, await call_me(chat_id))
        return
    msg = update.get("message")
    if not msg or msg.get("chat", {}).get("type") != "private":
        return
    chat_id = msg["chat"]["id"]
    frm = msg.get("from", {})
    name = " ".join(filter(None, [frm.get("first_name"), frm.get("last_name")])) or "Friend"
    upsert_user(chat_id, name, frm.get("username"))
    text = (msg.get("text") or "").strip()

    if "contact" in msg:
        ct = msg["contact"]
        phone = normalize_phone(ct.get("phone_number", ""))
        if not phone:
            await tg_send(chat_id, "Sorry, I couldn't read that number.")
        elif ct.get("user_id") == frm.get("id"):
            set_own_phone(chat_id, phone)
            await tg_send(
                chat_id,
                f"✅ Your number {phone} is protected.\n\n{how_to_use()}",
                reply_markup={"remove_keyboard": True},
            )
            await tg_send(chat_id, "On a suspicious call right now? Tap below and we'll call you. Just merge us in.",
                          reply_markup=CALLME_BUTTON)
        else:
            label = " ".join(filter(None, [ct.get("first_name"), ct.get("last_name")])) or "Family"
            add_watch(chat_id, phone, label)
            await tg_send(chat_id, watch_added_text(label, phone))
        return

    cmd, _, arg = text.partition(" ")
    cmd = cmd.split("@")[0].lower()
    if cmd == "/start":
        u = get_user(chat_id)
        await tg_send(
            chat_id,
            f"🛡️ Namaste {name}! I'm FraudPakad.\n"
            "Scammers now pose as police, CBI, banks and even family, using AI voices. "
            "Add me to a suspicious call and I'll tell you, and your family, if it's a scam.\n\n"
            + ("Step 1: share your number with the button below 👇\n"
               "Step 2 (optional): protect a parent with /add +91XXXXXXXXXX Papa\n\n"
               if not (u and u["phone"]) else "")
            + how_to_use(),
            reply_markup=SHARE_KEYBOARD,
        )
        if u and u["phone"]:
            await tg_send(chat_id, "Suspicious call right now? Tap below. We call you, you merge us in.",
                          reply_markup=CALLME_BUTTON)
        if arg.strip() == "login" and config.PUBLIC_HOST:
            await tg_send(chat_id, f"🔐 Your login link (valid 10 min):\n{login_link(chat_id)}")
    elif cmd == "/add":
        m = re.match(r"\s*(\+?[\d][\d\s\-().]{6,}\d)\s*(.*)", arg)
        phone = normalize_phone(m.group(1)) if m else None
        if not phone:
            await tg_send(chat_id, "Usage: /add +91XXXXXXXXXX Papa")
            return
        label = m.group(2).strip()[:40] or "Family"
        add_watch(chat_id, phone, label)
        await tg_send(chat_id, watch_added_text(label, phone))
    elif cmd == "/remove":
        phone = normalize_phone(arg)
        ok = phone and remove_watch(chat_id, phone)
        await tg_send(chat_id, f"Removed {phone}." if ok else "Not found. See /list")
    elif cmd == "/list":
        u = get_user(chat_id)
        ws = list_watches(chat_id)
        lines = [f"📱 You: {u['phone'] if u and u['phone'] else 'not shared yet (/start)'}"]
        lines += [f"👪 {w['label']}: {w['phone']}" for w in ws] or ["No family numbers yet. /add +91XXXXXXXXXX Papa"]
        await tg_send(chat_id, "\n".join(lines))
    elif cmd == "/callme":
        await tg_send(chat_id, await call_me(chat_id, arg))
    elif cmd == "/login":
        if config.PUBLIC_HOST:
            await tg_send(chat_id, f"🔐 Your login link (valid 10 min):\n{login_link(chat_id)}")
    elif cmd == "/app":
        import app_api  # imported here: app_api imports this module
        await tg_send(chat_id, (
            f"📱 FraudPakad Caller ID: pairing code\n\n{app_api.pair_code(chat_id)}\n\n"
            f"Server: https://{config.PUBLIC_HOST}\nValid 10 minutes. Type both into the app."
        ))
    else:
        await tg_send(chat_id, HELP + "\n\n" + how_to_use())


def watch_added_text(label: str, phone: str) -> str:
    num = config.FRAUD_SHIELD_NUMBER or "the FraudPakad number"
    return (
        f"✅ You're now protecting {label} ({phone}).\n"
        f"If {label} adds {num} to a suspicious call, you'll get an alert here immediately.\n\n"
        f"👉 Save {num} in {label}'s phone as “FraudPakad” and show them: Add call → dial → Merge."
    )


@router.post("/tg/webhook")
async def tg_webhook(request: Request, background: BackgroundTasks) -> dict:
    if not config.TELEGRAM_ENABLED:
        return {"ok": False}
    if config.TELEGRAM_WEBHOOK_SECRET and request.headers.get(
        "x-telegram-bot-api-secret-token"
    ) != config.TELEGRAM_WEBHOOK_SECRET:
        return {"ok": False}
    background.add_task(handle_update, await request.json())
    return {"ok": True}


# ---------------------------------------------------------------- web sessions

SESSION_KEY = hashlib.sha256(b"session:" + config.SESSION_SECRET.encode()).digest()
COOKIE = "fs_session"


def make_session(chat_id: int) -> str:
    exp = int(time.time()) + 30 * 86400
    body = f"{chat_id}.{exp}"
    sig = hmac.new(SESSION_KEY, body.encode(), hashlib.sha256).hexdigest()[:32]
    return f"{body}.{sig}"


def session_user(request: Request) -> int | None:
    raw = request.cookies.get(COOKIE, "")
    try:
        chat_id, exp, sig = raw.split(".")
    except ValueError:
        return None
    good = hmac.new(SESSION_KEY, f"{chat_id}.{exp}".encode(), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(sig, good) or int(exp) < time.time():
        return None
    return int(chat_id)


def login_response(chat_id: int) -> Response:
    resp = RedirectResponse("/me", status_code=303)
    resp.set_cookie(COOKIE, make_session(chat_id), max_age=30 * 86400, httponly=True, secure=True, samesite="lax")
    return resp


@router.get("/auth/telegram")
async def auth_telegram(request: Request) -> Response:
    """Telegram Login Widget callback (needs BotFather /setdomain)."""
    data = dict(request.query_params)
    got = data.pop("hash", "")
    check = "\n".join(f"{k}={v}" for k, v in sorted(data.items()))
    secret = hashlib.sha256(config.TELEGRAM_BOT_TOKEN.encode()).digest()
    good = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not config.TELEGRAM_ENABLED or not got or not hmac.compare_digest(got, good) or time.time() - int(data.get("auth_date", 0)) > 86400:
        return HTMLResponse(page("Login failed", "<p>Telegram login could not be verified. Try again.</p>"), 400)
    chat_id = int(data["id"])
    name = " ".join(filter(None, [data.get("first_name"), data.get("last_name")]))
    upsert_user(chat_id, name, data.get("username"))
    return login_response(chat_id)


@router.get("/auth/link")
async def auth_link(t: str = "") -> Response:
    entry = LOGIN_TOKENS.pop(t, None)
    if not entry or entry[1] < time.time():
        return HTMLResponse(page("Link expired", "<p>This link expired. Send /login to the bot for a new one.</p>"), 400)
    return login_response(entry[0])


@router.get("/logout")
async def logout() -> Response:
    resp = RedirectResponse("/", status_code=303)
    resp.delete_cookie(COOKIE)
    return resp


# ---------------------------------------------------------------- web pages

CSS = """
*{box-sizing:border-box}body{font-family:system-ui,-apple-system,sans-serif;background:#0f1115;color:#eceff4;margin:0}
main{max-width:760px;margin:0 auto;padding:28px 20px 60px}a{color:#7cc4ff;text-decoration:underline;text-underline-offset:2px}
:focus-visible{outline:3px solid #ffd166;outline-offset:3px;border-radius:6px}main:focus{outline:none}
.sr{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;border:0}
.skip{position:absolute;left:-9999px;top:8px;background:#ffd166;color:#111;padding:10px 14px;border-radius:8px;z-index:9}.skip:focus{left:8px}
h3{font-size:18px;margin:0 0 6px}ol.steps{list-style:none;margin:14px 0}
.tap{display:inline-block;padding:10px 8px;min-height:44px}
h1{font-size:34px;margin:8px 0 6px}h2{font-size:22px;margin:28px 0 10px}.sub{color:#aab;font-size:18px;line-height:1.5}
.card{background:#191c22;border-radius:16px;padding:20px;margin:14px 0}
.steps{display:grid;gap:12px}.step{display:flex;gap:14px;align-items:flex-start;font-size:18px;line-height:1.45}
.n{flex:none;width:36px;height:36px;border-radius:50%;background:#2563eb;display:grid;place-items:center;font-weight:700}
.btn{display:inline-block;background:#176f9e;color:#fff;text-decoration:none;min-height:44px;padding:14px 22px;border-radius:12px;
font-size:18px;font-weight:600;border:0;cursor:pointer}.btn.red{background:#c0262d}.btn.gray{background:#333a45}
.row{display:flex;justify-content:space-between;align-items:center;padding:12px 0;border-bottom:1px solid #2a2f38}
label{display:grid;gap:6px;font-size:15px;color:#c5cbd6}input{background:#0f1115;color:#eee;border:1px solid #6b7380;border-radius:10px;padding:12px;font-size:17px;width:100%}
form.add{display:grid;grid-template-columns:2fr 1fr auto;gap:10px;margin-top:12px;align-items:end}@media(max-width:560px){form.add{grid-template-columns:1fr}}.muted{color:#8a93a3}
.big{font-size:28px;font-weight:700;letter-spacing:.5px}
.brand{font-size:20px;font-weight:800;letter-spacing:.3px}.ico{font-size:30px;margin-bottom:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}.grid .card{margin:0}
code{background:#0f1115;border:1px solid #333a45;border-radius:6px;padding:1px 6px;font-size:.92em}
.tg{background:#1e2c3a;border-radius:16px 16px 16px 4px;padding:14px 16px;line-height:1.5;font-size:15px}
.tg.red{background:#3a1e22}.tgh{font-weight:700;margin-bottom:6px;font-size:13px;color:#9fc3e6}.tg.red .tgh{color:#f0a3a8}
.chips{display:flex;flex-wrap:wrap;gap:8px}.chips li{background:#191c22;border:1px solid #2a2f38;border-radius:999px;padding:8px 12px;font-size:15px}
.soon{display:inline-block;background:#2563eb33;color:#8ab4ff;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:700;margin-bottom:8px}.help{background:#2a1416;border:1px solid #5c2328}
"""


PWA_HEAD = (
    '<link rel="manifest" href="/manifest.webmanifest"><meta name="theme-color" content="#0f1115">'
    '<link rel="icon" href="/static/favicon.svg" type="image/svg+xml"><link rel="icon" href="/static/favicon-32.png" sizes="32x32"><link rel="apple-touch-icon" href="/static/apple-touch-icon.png">'
)
PWA_JS = """<script>
if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js');
async function fpJSON(url, body) {
  const r = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'},
                              body: JSON.stringify(body || {})});
  let d = {}; try { d = await r.json(); } catch (_) {}
  return {ok: r.ok, d};
}
</script>"""


def page(title: str, body: str, script: str = "") -> str:
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark">'
        f'<meta name="description" content="FraudPakad: add our voice agent to a suspicious call. It warns you on the call and alerts your family.">'
        f"<title>{html.escape(title)}</title>{PWA_HEAD}<style>{CSS}</style></head>"
        f'<body><a class="skip" href="#main">Skip to content</a><main id="main" tabindex="-1">{body}</main>'
        f"{PWA_JS}{script}</body></html>"
    )


def number_block() -> str:
    if not config.FRAUD_SHIELD_NUMBER:
        return ""
    num = html.escape(config.FRAUD_SHIELD_NUMBER)
    return (f'<div class="card"><div class="muted">Or add us yourself: Add call → dial this number → Merge. '
            f'Save it as “FraudPakad”.</div><div class="big">{num}</div></div>')


def steps_block() -> str:
    return """<ol class="card steps">
<li class="step"><span class="n" aria-hidden="true">1</span><div>Suspicious call? Police, CBI, bank, courier, “digital arrest”, asking for money or OTP.<br><span class="muted" lang="hi">शक वाली कॉल आए</span></div></li>
<li class="step"><span class="n" aria-hidden="true">2</span><div>Tap <b>🛡️ Shield</b> in the FraudPakad app. We call you: answer (“Hold &amp; Accept”), then tap <b>Merge</b>. Keep talking normally.<br><span class="muted" lang="hi">Shield दबाएँ → हमारी कॉल उठाएँ → “Merge”</span></div></li>
<li class="step"><span class="n" aria-hidden="true">3</span><div>FraudPakad listens quietly. If it's a scam, it <b>warns you on the call</b> and your family gets an alert in seconds.<br><span class="muted" lang="hi">फ्रॉड हुआ तो FraudPakad कॉल पर ही चेतावनी देगा और परिवार को तुरंत अलर्ट</span></div></li>
</ol>"""


SIGNIN_JS = """<script>
const $ = id => document.getElementById(id);
let fpPhone = '';
$('otp-start').addEventListener('submit', async e => {
  e.preventDefault();
  $('otp-status').textContent = 'Calling you…';
  const {ok, d} = await fpJSON('/auth/otp/start', {phone: $('phone').value});
  $('otp-status').textContent = d.message || d.error || 'Something went wrong.';
  if (ok) { fpPhone = d.phone; $('otp-verify').hidden = false; $('code').focus(); }
});
$('otp-verify').addEventListener('submit', async e => {
  e.preventDefault();
  const {ok, d} = await fpJSON('/auth/otp/verify', {phone: fpPhone, code: $('code').value, name: $('name').value});
  if (ok) location.href = d.redirect || '/me'; else $('otp-status').textContent = d.error || 'Wrong code.';
});
</script>"""


@router.get("/", response_class=HTMLResponse)
async def landing(request: Request) -> Response:
    if session_user(request):
        return RedirectResponse("/me", status_code=303)
    body = f"""
<header class="row" style="border:0"><div class="brand"><img src="/static/logo.svg" alt="" width="28" height="28" style="vertical-align:-6px"> FraudPakad</div>
<a class="btn" style="padding:10px 16px;font-size:16px" href="#signin">Sign in</a></header>

<h1>Scam call? Add us to the call.</h1>
<p class="sub">Fraudsters pose as police, CBI, banks, even your own son, now with <b>AI-cloned voices</b>.
They scare you, keep you on the line and rush you to pay. Tap <b>Shield</b> and merge FraudPakad into the call: our voice agent listens,
spots the scam script, <b>says the warning out loud on the call</b>, and alerts <b>your family</b> in seconds.</p>

<section class="card" aria-labelledby="get-h">
<h2 id="get-h" style="margin-top:0">Get the Android app</h2>
<p>Sign in with your phone, add the people you protect, and tap <b>🛡️ Shield</b> on any unknown call. Scam alerts come straight to your phone.</p>
<p><a class="btn" href="https://github.com/suraj-sloth/FraudPakad-Bolna/releases/tag/apk-latest">⬇️ Download FraudPakad for Android</a></p>
<p class="muted">Android 10 or newer. Open the APK and allow installs from your browser when asked. No Android phone? Use the website below.</p>
</section>

<section class="card" id="signin" aria-labelledby="signin-h">
<h2 id="signin-h" style="margin-top:0">Sign in with your phone</h2>
<p class="muted">No password, no SMS. FraudPakad calls you and reads out a 6-digit code. That's also how you'll recognise our voice.</p>
<form id="otp-start" class="add" style="grid-template-columns:1fr auto">
<label>Your mobile number<input id="phone" name="phone" type="tel" inputmode="tel" autocomplete="tel" placeholder="e.g. 98765 43210" required></label>
<button class="btn">Call me with a code</button></form>
<form id="otp-verify" class="add" hidden>
<label>6-digit code<input id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6" placeholder="123456" required></label>
<label>Your name (optional)<input id="name" name="name" autocomplete="name" maxlength="40" placeholder="e.g. Asha"></label>
<button class="btn">Sign in</button></form>
<p id="otp-status" role="status" aria-live="polite" style="margin:10px 0 0"></p>
</section>

<h2>How it works</h2>
{steps_block()}
{number_block()}

<h2>Protect your parents in 2 minutes</h2>
<ol class="card steps">
<li class="step"><span class="n" aria-hidden="true">1</span><div>Sign in with your phone and tap <b>Turn on alerts</b>. Add FraudPakad to your home screen.</div></li>
<li class="step"><span class="n" aria-hidden="true">2</span><div>Add a parent's number under <b>Numbers you protect</b>, e.g. “Papa”.</div></li>
<li class="step"><span class="n" aria-hidden="true">3</span><div>Help Papa sign in on his phone, and show him the big <b>🛡️ Shield</b> button.</div></li>
<li class="step"><span class="n" aria-hidden="true">4</span><div>If Papa is ever on a scam call and shields it, <b>your</b> phone buzzes immediately so you can call him and break the spell.</div></li>
</ol>

<h2>What the alerts look like</h2>
<div class="grid">
<div class="tg"><h3 class="tgh"><span aria-hidden="true">🟡</span> Heads-up · to family</h3>Papa (+91 98765 43210) is on a call with some warning signs.
The caller claims to be from customs and mentions a seized parcel.<br><br><i>We're still listening…</i></div>
<div class="tg red"><h3 class="tgh"><span aria-hidden="true">🚨</span> Scam alert · to family</h3>Papa is on a likely <b>SCAM</b> call RIGHT NOW.<br>Type: Digital arrest (fake CBI)<br>
• Threatens arrest • Demands ₹50,000 “verification” • Says “don't tell anyone”<br><br>
<span aria-hidden="true">🔥</span> <i lang="hi-Latn">CBI officer jo UPI pe bail leta hai? Bhai, script toh update kar le 😂</i><br><br>👉 Call Papa now and ask him to hang up.</div>
<div class="tg"><h3 class="tgh"><span aria-hidden="true">🗣️</span> Spoken on the call</h3><span lang="hi">यह फ्रॉड कॉल है। फोन काटें, पैसे या OTP न दें।</span><br><br>
“FraudPakad warning: this is a scam. Real police never arrest on a phone call. Hang up and call 1930.”</div>
</div>

<h2>Android: FraudPakad Caller ID</h2>
<div class="card"><p class="muted" style="margin:0">Optional app that checks every unknown caller against numbers FraudPakad has caught, like a scam-only Truecaller,
and puts a <b>🛡️ Shield this call</b> button on the incoming-call notification. When our agent catches a scammer, that number is flagged on every FraudPakad phone.
<a href="https://github.com/suraj-sloth/FraudPakad-Bolna/releases/tag/apk-latest">Download the APK</a>.</p></div>

<h2>What we catch</h2>
<ul class="chips" style="list-style:none;padding:0" aria-label="Scam types we catch"><li><span aria-hidden="true">🚔</span> “Digital arrest” / fake CBI, ED, police</li><li><span aria-hidden="true">📦</span> FedEx/courier parcel with drugs</li><li><span aria-hidden="true">📵</span> TRAI “SIM will be blocked”</li><li><span aria-hidden="true">🏦</span> KYC / bank account frozen</li><li><span aria-hidden="true">⚡</span> Electricity cut tonight</li><li><span aria-hidden="true">💸</span> “Wrong UPI transfer, please return”</li><li><span aria-hidden="true">🗣️</span> AI voice-clone “family emergency”</li><li><span aria-hidden="true">📈</span> Investment / task scams</li><li><span aria-hidden="true">🧑‍💻</span> AnyDesk / screen-share requests</li></ul>
<p class="muted">Hindi, English and Hinglish today. A <b>Bolna</b> voice agent transcribes the call live and its LLM reads the
<b>script</b>, not the voice, so it still works when the deepfake is perfect.</p>

<h2>Roadmap</h2>
<div class="grid">
<div class="card"><span class="soon">Next</span><h3>WhatsApp voice &amp; video calls</h3><p class="muted">Most “digital arrest” scams happen on WhatsApp video with a fake police-station backdrop.</p></div>
<div class="card"><span class="soon">Next</span><h3>Zero-tap shield</h3><p class="muted">As your phone app, FraudPakad merges itself into calls from unknown numbers automatically.</p></div>
<div class="card"><span class="soon">Planned</span><h3>More Indian languages</h3><p class="muted">Tamil, Telugu, Bengali, Marathi and more with Bolna's multilingual agents.</p></div>
<div class="card"><span class="soon">Planned</span><h3>Report in one tap</h3><p class="muted">Send the scammer's number to Sanchar Saathi (Chakshu) and prefill a cybercrime.gov.in complaint.</p></div>
</div>

<h2>Privacy</h2>
<div class="card"><p class="muted" style="margin:0">We only listen when <b>you</b> add us to a call. The call is handled by our
Bolna voice agent, so Bolna processes the audio and keeps the call record in our Bolna account. Our own server keeps the transcript
in memory for at most an hour, and stores only your phone number, the numbers you choose to protect, and your alert subscriptions.</p></div>

<aside class="card help" aria-label="Already paid a scammer?"><b>Already paid a scammer?</b> Call <a href="tel:1930"><b>1930</b></a> immediately (National Cyber Crime Helpline) or report at
<a href="https://cybercrime.gov.in">cybercrime.gov.in</a>. The first hour matters most.</aside>
<p style="text-align:center;margin-top:24px"><a class="btn" href="#signin">Start protecting your family</a></p>"""
    return HTMLResponse(page("FraudPakad: scam call? Add us to the call", body, SIGNIN_JS))


DASHBOARD_JS = """<script>
const $ = id => document.getElementById(id);
function b64ToBytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/'); s += '='.repeat((4 - s.length % 4) % 4);
  return Uint8Array.from(atob(s), c => c.charCodeAt(0));
}
async function pushState() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) {
    $('push-status').textContent = 'This browser can\\'t show alerts. On iPhone, first add FraudPakad to your home screen.';
    $('push-on').hidden = true; return;
  }
  const reg = await navigator.serviceWorker.ready;
  const sub = await reg.pushManager.getSubscription();
  $('push-status').textContent = sub ? '✅ Alerts are on for this device.' : 'Alerts are off on this device.';
  $('push-on').textContent = sub ? 'Send a test alert' : 'Turn on alerts';
}
$('push-on').addEventListener('click', async () => {
  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (!sub) {
      if (await Notification.requestPermission() !== 'granted') {
        $('push-status').textContent = 'Notifications are blocked. Allow them in your browser settings.'; return;
      }
      const {key} = await (await fetch('/push/key')).json();
      sub = await reg.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: b64ToBytes(key)});
      await fpJSON('/push/subscribe', {subscription: sub.toJSON()});
    }
    const {d} = await fpJSON('/push/test');
    $('push-status').textContent = d.ok ? '✅ Alerts are on. We just sent a test.' : 'Couldn\\'t send a test alert.';
  } catch (e) { $('push-status').textContent = 'Couldn\\'t turn on alerts: ' + e.message; }
});
$('app-code').addEventListener('click', async () => {
  const {ok, d} = await fpJSON('/me/app-code');
  $('app-out').textContent = ok ? `Server: ${d.server}  ·  Code: ${d.code}  (valid 10 minutes)` : (d.error || 'Try again.');
});
let installEvt = null;
window.addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEvt = e; $('install').hidden = false; });
$('install').addEventListener('click', async () => { if (installEvt) { installEvt.prompt(); installEvt = null; $('install').hidden = true; } });
pushState();
</script>"""


@router.get("/me", response_class=HTMLResponse)
async def me(request: Request, msg: str = "") -> Response:
    chat_id = session_user(request)
    if not chat_id:
        return RedirectResponse("/", status_code=303)
    u = get_user(chat_id)
    ws = list_watches(chat_id)
    name = (u["name"] if u else "") or ""
    own = (
        f'<div class="row"><div><span aria-hidden="true">📱</span> <b>You</b><br><span class="muted">{html.escape(u["phone"])} · verified</span></div><div class="muted">Shield calls this number</div></div>'
        if u and u["phone"]
        else '<div class="row"><div><span aria-hidden="true">📱</span> <b>Your number</b><br><span class="muted">Not verified yet. Log out and sign in with your phone.</span></div></div>'
    )
    rows = "".join(
        f'<div class="row"><div><span aria-hidden="true">👪</span> <b>{html.escape(w["label"])}</b><br><span class="muted">{html.escape(w["phone"])}</span></div>'
        f'<form method="post" action="/me/remove"><input type="hidden" name="phone" value="{html.escape(w["phone"])}">'
        f'<button class="btn gray" aria-label="Remove {html.escape(w["label"])} ({html.escape(w["phone"])})">Remove</button></form></div>'
        for w in ws
    )
    note = f'<div class="card" role="status" style="background:#14301f">{html.escape(msg)}</div>' if msg else ""
    body = f"""
<header class="row" style="border:0"><div class="brand"><img src="/static/logo.svg" alt="" width="28" height="28" style="vertical-align:-6px"> FraudPakad</div>
<nav aria-label="Account"><button id="install" class="btn gray" hidden style="padding:10px 16px;font-size:16px">Install app</button>
&nbsp;<a class="tap" href="/logout">Log out</a></nav></header>
<div class="card" style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap">
<div><b>On a suspicious call right now?</b><br><span class="muted">We'll call your phone. Answer, then tap “Merge”.</span></div>
<form method="post" action="/me/callme"><button class="btn red" style="font-size:20px"><span aria-hidden="true">🛡️</span> Shield my call</button></form></div>
<h1>Namaste {html.escape(name)} <span aria-hidden="true">👋</span></h1>
{note}
<section class="card" aria-labelledby="alerts-h">
<h2 id="alerts-h" style="margin-top:0"><span aria-hidden="true">🔔</span> Alerts on this device</h2>
<p class="muted">Turn this on on every phone that should be told when someone you protect is on a scam call.</p>
<button id="push-on" class="btn">Turn on alerts</button>
<p id="push-status" role="status" aria-live="polite" style="margin:10px 0 0"></p>
</section>
<h2>Numbers you protect</h2>
<div class="card">{own}{rows or '<p class="muted">No family numbers yet.</p>'}
<form class="add" method="post" action="/me/add">
<label>Parent's phone number<input name="phone" type="tel" inputmode="tel" autocomplete="off" placeholder="e.g. 98765 43210" required></label>
<label>Their name<input name="label" autocomplete="off" placeholder="e.g. Papa" maxlength="40"></label>
<button class="btn">Add number</button></form></div>
<section class="card" aria-labelledby="app-h">
<h2 id="app-h" style="margin-top:0"><span aria-hidden="true">📱</span> Android Caller ID app</h2>
<p class="muted">Flags scam numbers before you pick up. <a href="https://github.com/suraj-sloth/FraudPakad-Bolna/releases/tag/apk-latest">Download the APK</a>, then link it here.</p>
<button id="app-code" class="btn gray">Get a code for the app</button>
<p id="app-out" role="status" aria-live="polite" style="margin:10px 0 0;font-size:18px"></p>
</section>
<h2>How Shield works</h2>
{steps_block()}
{number_block()}
<p><a class="btn gray" href="/live">See live calls for your numbers →</a></p>"""
    return HTMLResponse(page("FraudPakad · My numbers", body, DASHBOARD_JS))


@router.post("/me/add")
async def me_add(request: Request, phone: str = Form(...), label: str = Form("")) -> Response:
    chat_id = session_user(request)
    if not chat_id:
        return RedirectResponse("/", status_code=303)
    p = normalize_phone(phone)
    if not p:
        return RedirectResponse("/me?msg=That+number+doesn't+look+right", status_code=303)
    label = label.strip()[:40] or "Family"
    add_watch(chat_id, p, label)
    asyncio.create_task(tg_send(chat_id, watch_added_text(label, p)))
    return RedirectResponse(f"/me?msg=Added+{label}", status_code=303)


@router.post("/me/callme")
async def me_callme(request: Request) -> Response:
    chat_id = session_user(request)
    if not chat_id:
        return RedirectResponse("/", status_code=303)
    msg = await call_me(chat_id)
    asyncio.create_task(tg_send(chat_id, msg))
    from urllib.parse import quote
    return RedirectResponse(f"/me?msg={quote(msg[:200])}", status_code=303)


@router.post("/me/remove")
async def me_remove(request: Request, phone: str = Form(...)) -> Response:
    chat_id = session_user(request)
    if chat_id:
        remove_watch(chat_id, phone)
    return RedirectResponse("/me?msg=Removed", status_code=303)
