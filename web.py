"""PWA side: phone sign-in with a code read out by a Bolna voice call, Web Push alerts, and the PWA files.

Sign-in: you type your number, a small Bolna agent calls you and reads a 6-digit code, you type the code.
That verifies the number FraudPakad protects and calls for Shield, with no SMS provider and no DLT.
Limits stop it from being used to spam-call people or drain the Bolna wallet.

Alerts: notify() sends Web Push to every device the user enabled (and Telegram, if that's still switched on).
"""
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
from contextlib import closing
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import serialization
from fastapi import APIRouter, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from py_vapid import Vapid
from pywebpush import WebPushException, webpush

import accounts
import app_api
import config
import fcm

log = logging.getLogger("fraudpakad.web")
router = APIRouter()
STATIC = Path(__file__).resolve().parent / "static"

OTP_TTL_SEC = 300
OTP_MAX_TRIES = 5
OTPS: dict[str, dict] = {}  # phone -> {"hash", "exp", "tries"}
OTP_CALLS: dict[str, list[float]] = {}  # phone -> times a code call was placed
OTP_CALLS_ALL: list[float] = []


# ---------------------------------------------------------------- storage

def init_db() -> None:
    with closing(accounts.db()) as c, c:
        c.execute(
            "CREATE TABLE IF NOT EXISTS push_subs (endpoint TEXT PRIMARY KEY, chat_id INTEGER, "
            "p256dh TEXT, auth TEXT, created REAL)"
        )
        c.execute("CREATE INDEX IF NOT EXISTS push_subs_chat ON push_subs(chat_id)")


def account_for_phone(phone: str) -> int:
    """The account for a verified phone: an existing one with that number, else a new phone account."""
    u = accounts.get_user_by_phone(phone)
    if u:
        return u["chat_id"]
    chat_id = -int(phone.lstrip("+"))  # negative ids: phone accounts; positive ids: Telegram accounts
    accounts.upsert_user(chat_id, "", None)
    accounts.set_own_phone(chat_id, phone)
    return chat_id


# ---------------------------------------------------------------- phone sign-in

def _hash(code: str, phone: str) -> str:
    return hashlib.sha256(f"{config.SESSION_SECRET}:{phone}:{code}".encode()).hexdigest()


def _allowed_to_call(phone: str, now: float) -> str | None:
    """None if we may place another code call to this phone, else the reason we won't."""
    recent = [t for t in OTP_CALLS.get(phone, []) if now - t < 3600]
    OTP_CALLS[phone] = recent
    OTP_CALLS_ALL[:] = [t for t in OTP_CALLS_ALL if now - t < 3600]
    if len(recent) >= config.OTP_CALLS_PER_PHONE_PER_HOUR:
        return "Too many code calls to this number. Try again in an hour."
    if len(OTP_CALLS_ALL) >= config.OTP_CALLS_PER_HOUR_TOTAL:
        return "FraudPakad is busy right now. Try again in a few minutes."
    if recent and now - recent[-1] < 45:
        return "We just called you. Wait a minute before asking for another code."
    return None


async def call_with_code(phone: str, code: str) -> tuple[bool, str]:
    if not (config.BOLNA_API_KEY and config.BOLNA_OTP_AGENT_ID):
        return False, "Phone sign-in isn't set up on this server yet."
    spoken = " ".join(code)
    body = {"agent_id": config.BOLNA_OTP_AGENT_ID, "recipient_phone_number": phone,
            "user_data": {"otp_spoken": spoken}}
    if config.BOLNA_FROM_NUMBER:
        body["from_phone_number"] = config.BOLNA_FROM_NUMBER
    try:
        r = await accounts.http.post(f"{config.BOLNA_API}/call", json=body,
                                     headers={"Authorization": f"Bearer {config.BOLNA_API_KEY}"})
    except httpx.HTTPError as e:
        log.error("otp call error: %s", e)
        return False, "Couldn't place the call. Try again."
    if r.status_code >= 300:
        log.error("otp call %s: %s", r.status_code, r.text[:300])
        if "verified phone numbers" in r.text:
            return False, ("FraudPakad's Bolna account is on a trial, so it can only call numbers verified in the "
                           "Bolna dashboard. Verify this number there, then try again.")
        return False, "Couldn't place the call. Try again in a minute."
    return True, ""


async def _json(request: Request) -> dict:
    try:
        data = await request.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


@router.post("/auth/otp/start")
async def otp_start(request: Request) -> JSONResponse:
    phone = accounts.normalize_phone(str((await _json(request)).get("phone", "")))
    if not phone:
        return JSONResponse({"error": "Enter your mobile number, e.g. 98765 43210."}, 400)
    now = time.time()
    reason = _allowed_to_call(phone, now)
    if reason:
        return JSONResponse({"error": reason}, 429)
    code = f"{secrets.randbelow(10**6):06d}"
    ok, err = await call_with_code(phone, code)
    if not ok:
        return JSONResponse({"error": err}, 503)
    OTP_CALLS[phone].append(now)
    OTP_CALLS_ALL.append(now)
    OTPS[phone] = {"hash": _hash(code, phone), "exp": now + OTP_TTL_SEC, "tries": 0}
    log.info("otp call placed to %s…%s", phone[:3], phone[-2:])
    return JSONResponse({"ok": True, "phone": phone,
                         "message": f"FraudPakad is calling {phone}. Answer it and listen for your 6-digit code."})


def check_code(data: dict) -> tuple[int | None, str]:
    """Verify {phone, code, name?}: (account id, "") or (None, error). Shared by the website and the app."""
    phone = accounts.normalize_phone(str(data.get("phone", ""))) or ""
    code = "".join(ch for ch in str(data.get("code", "")) if ch.isdigit())
    entry = OTPS.get(phone)
    if not entry or entry["exp"] < time.time():
        OTPS.pop(phone, None)
        return None, "That code expired. Ask for a new call."
    entry["tries"] += 1
    if not hmac.compare_digest(entry["hash"], _hash(code, phone)):
        if entry["tries"] >= OTP_MAX_TRIES:
            OTPS.pop(phone, None)
            return None, "Too many wrong codes. Ask for a new call."
        return None, "Wrong code. Check the digits and try again."
    OTPS.pop(phone, None)
    chat_id = account_for_phone(phone)
    name = str(data.get("name", "")).strip()[:40]
    if name:
        u = accounts.get_user(chat_id)
        accounts.upsert_user(chat_id, name, u["username"] if u else None)
    return chat_id, ""


@router.post("/auth/otp/verify")
async def otp_verify(request: Request) -> Response:
    chat_id, err = check_code(await _json(request))
    if chat_id is None:
        return JSONResponse({"error": err}, 400)
    resp = JSONResponse({"ok": True, "redirect": "/me"})
    resp.set_cookie(accounts.COOKIE, accounts.make_session(chat_id), max_age=30 * 86400, httponly=True,
                    secure=True, samesite="lax")
    return resp


@router.get("/auth/admin-login")
async def admin_login(token: str = "", phone: str = "") -> Response:
    """Demo fallback if the code call can't go through: ADMIN_TOKEN signs in as any number."""
    p = accounts.normalize_phone(phone)
    if not (config.ADMIN_TOKEN and hmac.compare_digest(token, config.ADMIN_TOKEN) and p):
        return JSONResponse({"error": "forbidden"}, 403)
    return accounts.login_response(account_for_phone(p))


# ---------------------------------------------------------------- web push

_VAPID: Vapid | None = None


def vapid() -> Vapid:
    global _VAPID
    if _VAPID is None:
        path = Path(config.VAPID_KEY_FILE)
        if not path.exists():
            v = Vapid()
            v.generate_keys()
            v.save_key(str(path))
            path.chmod(0o600)
            log.info("generated a new Web Push key at %s", path)
        _VAPID = Vapid.from_file(str(path))
    return _VAPID


def vapid_public_key() -> str:
    raw = vapid().public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _send_push(sub: dict, payload: str) -> int | None:
    """Blocking; run in a thread. Returns an HTTP status if the subscription is gone."""
    try:
        webpush(sub, data=payload, vapid_private_key=vapid(),
                vapid_claims={"sub": f"https://{config.PUBLIC_HOST or 'localhost'}"}, ttl=600, timeout=10)
    except WebPushException as e:
        status = getattr(e.response, "status_code", None)
        log.warning("web push failed (%s)", status)
        return status
    return None


async def push_to(chat_id: int, title: str, body: str, url: str = "/me") -> int:
    with closing(accounts.db()) as c:
        subs = c.execute("SELECT endpoint, p256dh, auth FROM push_subs WHERE chat_id=?", (chat_id,)).fetchall()
    if not subs:
        return 0
    payload = json.dumps({"title": title, "body": body, "url": url})
    results = await asyncio.gather(*(
        asyncio.to_thread(_send_push, {"endpoint": s["endpoint"], "keys": {"p256dh": s["p256dh"], "auth": s["auth"]}},
                          payload)
        for s in subs
    ))
    gone = [s["endpoint"] for s, status in zip(subs, results) if status in (404, 410)]
    if gone:
        with closing(accounts.db()) as c, c:
            c.executemany("DELETE FROM push_subs WHERE endpoint=?", [(g,) for g in gone])
    return len(subs) - len(gone)


async def notify(chat_id: str | int, text: str, **extra) -> None:
    """Every alert goes through here: the Android app (FCM), Web Push, plus Telegram if it's enabled."""
    title, _, body = text.partition("\n")
    title, body = title.strip(), body.strip() or title.strip()
    kind = "alert" if ("ALERT" in title or title.startswith(("🔴", "🟡"))) else "info"
    await asyncio.gather(
        fcm.push_to(int(chat_id), title, body, kind),
        push_to(int(chat_id), title, body),
        accounts.tg_send(chat_id, text, **extra),
    )


@router.get("/push/key")
async def push_key() -> dict:
    return {"key": vapid_public_key()}


@router.post("/push/subscribe")
async def push_subscribe(request: Request) -> JSONResponse:
    chat_id = accounts.session_user(request)
    if not chat_id:
        return JSONResponse({"error": "sign in first"}, 401)
    sub = (await _json(request)).get("subscription") or {}
    keys = sub.get("keys") or {}
    endpoint = str(sub.get("endpoint", ""))
    if not endpoint.startswith("https://") or not keys.get("p256dh") or not keys.get("auth"):
        return JSONResponse({"error": "bad subscription"}, 400)
    with closing(accounts.db()) as c, c:
        c.execute(
            "INSERT INTO push_subs(endpoint, chat_id, p256dh, auth, created) VALUES (?,?,?,?,?) "
            "ON CONFLICT(endpoint) DO UPDATE SET chat_id=excluded.chat_id, p256dh=excluded.p256dh, auth=excluded.auth",
            (endpoint, chat_id, keys["p256dh"], keys["auth"], time.time()),
        )
    return JSONResponse({"ok": True})


@router.post("/push/test")
async def push_test(request: Request) -> JSONResponse:
    chat_id = accounts.session_user(request)
    if not chat_id:
        return JSONResponse({"error": "sign in first"}, 401)
    n = await push_to(chat_id, "🛡️ FraudPakad alerts are on", "This is how a scam alert will reach you.")
    return JSONResponse({"ok": n > 0, "devices": n})


# ---------------------------------------------------------------- android app pairing (code shown on the dashboard)

@router.post("/me/app-code")
async def app_code(request: Request) -> JSONResponse:
    chat_id = accounts.session_user(request)
    if not chat_id:
        return JSONResponse({"error": "sign in first"}, 401)
    return JSONResponse({"code": app_api.pair_code(chat_id), "server": f"https://{config.PUBLIC_HOST}"})


# ---------------------------------------------------------------- PWA files

MANIFEST = {
    "name": "FraudPakad",
    "short_name": "FraudPakad",
    "description": "Scam call? Add FraudPakad to the call. It warns you on the call and alerts your family.",
    "start_url": "/me",
    "scope": "/",
    "display": "standalone",
    "background_color": "#0f1115",
    "theme_color": "#0f1115",
    "icons": [
        {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
    ],
}

SERVICE_WORKER = """
self.addEventListener('install', e => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('push', e => {
  let d = {title: 'FraudPakad', body: '', url: '/me'};
  try { d = Object.assign(d, e.data.json()); } catch (_) {}
  e.waitUntil(self.registration.showNotification(d.title, {
    body: d.body, icon: '/static/icon-192.png', badge: '/static/badge-96.png',
    data: {url: d.url}, requireInteraction: d.title.includes('ALERT'), vibrate: [300, 100, 300]
  }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const url = (e.notification.data && e.notification.data.url) || '/me';
  e.waitUntil(clients.matchAll({type: 'window', includeUncontrolled: true}).then(ws => {
    for (const w of ws) { if ('focus' in w) { w.navigate(url); return w.focus(); } }
    return clients.openWindow(url);
  }));
});
"""


@router.get("/manifest.webmanifest")
async def manifest() -> Response:
    return Response(json.dumps(MANIFEST), media_type="application/manifest+json")


@router.get("/sw.js")
async def service_worker() -> Response:
    return Response(SERVICE_WORKER, media_type="text/javascript", headers={"Cache-Control": "no-cache"})


@router.get("/static/{name}")
async def static_file(name: str) -> Response:
    path = STATIC / name
    if "/" in name or ".." in name or not path.is_file():
        return Response(status_code=404)
    return FileResponse(path, headers={"Cache-Control": "public, max-age=86400"})
