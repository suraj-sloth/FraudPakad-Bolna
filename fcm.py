"""Firebase Cloud Messaging (HTTP v1): alerts to the FraudPakad Android app.

No Google SDK: we sign a short JWT with the Firebase service account's key, swap it for an OAuth token
(cached for an hour), and POST data messages to FCM. Data messages (not "notification" messages) so the
app always builds the notification itself, on its own high-priority alerts channel.

The service account JSON is a secret: it lives only on the server (FCM_SERVICE_ACCOUNT_FILE), never in git.
"""
import asyncio
import base64
import json
import logging
import time
from contextlib import closing
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import accounts
import config

log = logging.getLogger("fraudpakad.fcm")
SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
_SA: dict | None = None
_TOKEN: tuple[str, float] = ("", 0.0)  # (access token, expires at)


def init_db() -> None:
    with closing(accounts.db()) as c, c:
        c.execute("CREATE TABLE IF NOT EXISTS fcm_tokens (token TEXT PRIMARY KEY, chat_id INTEGER, "
                  "device_hash TEXT, created REAL)")
        c.execute("CREATE INDEX IF NOT EXISTS fcm_tokens_chat ON fcm_tokens(chat_id)")


def service_account() -> dict | None:
    global _SA
    if _SA is None:
        path = Path(config.FCM_SERVICE_ACCOUNT_FILE)
        if not path.is_file():
            return None
        _SA = json.loads(path.read_text())
    return _SA


def enabled() -> bool:
    return service_account() is not None


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def signed_jwt(sa: dict, now: float) -> str:
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {"iss": sa["client_email"], "scope": SCOPE, "aud": sa.get("token_uri") or "https://oauth2.googleapis.com/token",
              "iat": int(now), "exp": int(now) + 3600}
    unsigned = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(claims).encode())}"
    key = serialization.load_pem_private_key(sa["private_key"].encode(), password=None)
    return f"{unsigned}.{_b64(key.sign(unsigned.encode(), padding.PKCS1v15(), hashes.SHA256()))}"


async def access_token() -> str:
    global _TOKEN
    now = time.time()
    if _TOKEN[0] and _TOKEN[1] - 60 > now:
        return _TOKEN[0]
    sa = service_account()
    r = await accounts.http.post(sa.get("token_uri") or "https://oauth2.googleapis.com/token", data={
        "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": signed_jwt(sa, now)})
    if r.status_code >= 300:
        raise httpx.HTTPError(f"oauth token request failed: {r.status_code}")
    data = r.json()
    _TOKEN = (data["access_token"], now + int(data.get("expires_in", 3600)))
    return _TOKEN[0]


async def send(token: str, data: dict[str, str]) -> str:
    """'ok', 'gone' (the app was uninstalled / token is dead) or 'error'."""
    sa = service_account()
    try:
        bearer = await access_token()
        r = await accounts.http.post(
            f"https://fcm.googleapis.com/v1/projects/{sa['project_id']}/messages:send",
            json={"message": {"token": token, "data": data, "android": {"priority": "HIGH", "ttl": "600s"}}},
            headers={"Authorization": f"Bearer {bearer}"},
        )
    except httpx.HTTPError as e:
        log.warning("fcm error: %s", e)
        return "error"
    if r.status_code < 300:
        return "ok"
    text = r.text
    if r.status_code == 404 or "UNREGISTERED" in text or "not a valid FCM registration token" in text:
        return "gone"
    log.warning("fcm %s: %s", r.status_code, text[:200])
    return "error"


async def push_to(chat_id: int, title: str, body: str, kind: str = "alert") -> int:
    if not enabled():
        return 0
    with closing(accounts.db()) as c:
        tokens = [r["token"] for r in c.execute("SELECT token FROM fcm_tokens WHERE chat_id=?", (chat_id,))]
    if not tokens:
        return 0
    data = {"title": title, "body": body, "kind": kind}
    results = await asyncio.gather(*(send(t, data) for t in tokens))
    gone = [t for t, res in zip(tokens, results) if res == "gone"]
    if gone:
        with closing(accounts.db()) as c, c:
            c.executemany("DELETE FROM fcm_tokens WHERE token=?", [(t,) for t in gone])
    return sum(res == "ok" for res in results)


def save_token(chat_id: int, token: str, device_hash: str) -> None:
    with closing(accounts.db()) as c, c:
        c.execute("DELETE FROM fcm_tokens WHERE device_hash=? AND token<>?", (device_hash, token))
        c.execute("INSERT INTO fcm_tokens(token, chat_id, device_hash, created) VALUES (?,?,?,?) "
                  "ON CONFLICT(token) DO UPDATE SET chat_id=excluded.chat_id, device_hash=excluded.device_hash",
                  (token, chat_id, device_hash, time.time()))


def forget_device(device_hash: str) -> None:
    with closing(accounts.db()) as c, c:
        c.execute("DELETE FROM fcm_tokens WHERE device_hash=?", (device_hash,))
