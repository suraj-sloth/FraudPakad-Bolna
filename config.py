"""Settings, read once from the environment / .env."""
import hashlib
import os
import secrets

from dotenv import load_dotenv

load_dotenv()

PUBLIC_HOST = os.getenv("PUBLIC_HOST", "")  # host[:port] Bolna and browsers reach, e.g. x.ts.net:8443
DB_PATH = os.getenv("DB_PATH", "fraudshield.db")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")

# Bolna: the voice agent that joins the call, transcribes it, judges it and speaks the warning
BOLNA_API_KEY = os.getenv("BOLNA_API_KEY", "")
BOLNA_AGENT_ID = os.getenv("BOLNA_AGENT_ID", "")
# A second, tiny Bolna agent that reads a login code aloud (phone sign-in)
BOLNA_OTP_AGENT_ID = os.getenv("BOLNA_OTP_AGENT_ID", "")
BOLNA_API = os.getenv("BOLNA_API", "https://api.bolna.ai")
# The Bolna number people merge into a suspicious call (empty until you buy one; Shield works without it)
FRAUD_SHIELD_NUMBER = os.getenv("FRAUD_SHIELD_NUMBER", "")
# Optional: number "Call me now" rings from (one of your Bolna numbers); empty = Bolna's default
BOLNA_FROM_NUMBER = os.getenv("BOLNA_FROM_NUMBER", "")
# Shared secret: Bolna sends it as the tool's Bearer token; it is also part of the webhook URL
BOLNA_SECRET = os.getenv("BOLNA_SECRET", "")

# Phone sign-in: limits that protect people from being spam-called and the Bolna wallet from being drained
OTP_CALLS_PER_PHONE_PER_HOUR = int(os.getenv("OTP_CALLS_PER_PHONE_PER_HOUR", "3"))
OTP_CALLS_PER_HOUR_TOTAL = int(os.getenv("OTP_CALLS_PER_HOUR_TOTAL", "30"))

# Web Push (PWA alerts). The key file is created on first start if missing; keep it, or subscriptions break.
VAPID_KEY_FILE = os.getenv("VAPID_KEY_FILE", "vapid_private.pem")
# Firebase service account JSON (Project settings → Service accounts → Generate new private key). Secret.
FCM_SERVICE_ACCOUNT_FILE = os.getenv("FCM_SERVICE_ACCOUNT_FILE", "fcm_service_account.json")

# Telegram is optional now (the PWA replaces it). Set ENABLE_TELEGRAM=true and a token to keep the bot.
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_ENABLED = bool(TELEGRAM_BOT_TOKEN) and os.getenv("ENABLE_TELEGRAM", "true").lower() == "true"
TELEGRAM_WEBHOOK_SECRET = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
# Optional static fallbacks, alerted on every call in addition to subscribers
RELATIVE_CHAT_IDS = [c.strip() for c in os.getenv("TELEGRAM_RELATIVE_CHAT_IDS", "").split(",") if c.strip()]
VICTIM_CHAT_ID = os.getenv("TELEGRAM_VICTIM_CHAT_ID", "").strip()

# Signs login cookies. Set it in .env so logins survive restarts.
SESSION_SECRET = os.getenv("SESSION_SECRET", "") or (
    hashlib.sha256(b"session:" + TELEGRAM_BOT_TOKEN.encode()).hexdigest() if TELEGRAM_BOT_TOKEN
    else secrets.token_hex(32)
)
