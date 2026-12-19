"""Settings, read once from the environment / .env."""
import os

from dotenv import load_dotenv

load_dotenv()

PUBLIC_HOST = os.getenv("PUBLIC_HOST", "")  # host[:port] Bolna/Telegram reach, e.g. x.ts.net:8443
DB_PATH = os.getenv("DB_PATH", "fraudshield.db")
ADMIN_TOKEN = os.getenv("ADMIN_TOKEN", "")

# Bolna: the voice agent that joins the call, transcribes it, judges it and speaks the warning
BOLNA_API_KEY = os.getenv("BOLNA_API_KEY", "")
BOLNA_AGENT_ID = os.getenv("BOLNA_AGENT_ID", "")
BOLNA_API = os.getenv("BOLNA_API", "https://api.bolna.ai")
# The Bolna number people merge into a suspicious call (shown on the site and in the bot)
FRAUD_SHIELD_NUMBER = os.getenv("FRAUD_SHIELD_NUMBER", "")
# Optional: number "Call me now" rings from (one of your Bolna numbers); empty = Bolna's default
BOLNA_FROM_NUMBER = os.getenv("BOLNA_FROM_NUMBER", "")
# Shared secret: Bolna sends it as X-Api-Secret on tool calls; it is also part of the webhook URL
BOLNA_SECRET = os.getenv("BOLNA_SECRET", "")

TELEGRAM_BOT_TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
TELEGRAM_WEBHOOK_SECRET = os.getenv("TELEGRAM_WEBHOOK_SECRET", "")
# Optional static fallbacks, alerted on every call in addition to subscribers
RELATIVE_CHAT_IDS = [c.strip() for c in os.getenv("TELEGRAM_RELATIVE_CHAT_IDS", "").split(",") if c.strip()]
VICTIM_CHAT_ID = os.getenv("TELEGRAM_VICTIM_CHAT_ID", "").strip()
