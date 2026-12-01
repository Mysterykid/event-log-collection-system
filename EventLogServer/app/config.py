"""Server settings, read from environment variables (or a .env file).

Local development needs nothing: it uses SQLite in ./data.
On AWS set ELS_DATABASE_URL to PostgreSQL and ELS_SECRET_KEY to a random value.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

# Branding (shown on the website, in e-mails, Telegram messages and reports)
BRAND = "IT-BB"
BRAND_LONG = "IT BlackBox"
PRODUCT = "Multi-Platform Event Log Collection System"

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    """Tiny .env reader (KEY=VALUE lines) so no extra package is needed."""
    env_file = BASE_DIR / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv()

DATABASE_URL = os.environ.get("ELS_DATABASE_URL", f"sqlite:///{BASE_DIR / 'data' / 'eventlog.db'}")

def _secret_key() -> str:
    """Signs login cookies and encrypts stored secrets (tokens, API keys).
    Production: set ELS_SECRET_KEY. Development: generated once and kept in
    data/secret.key so it survives restarts. Changing it makes encrypted
    settings unreadable and logs everyone out."""
    if os.environ.get("ELS_SECRET_KEY"):
        return os.environ["ELS_SECRET_KEY"]
    path = BASE_DIR / "data" / "secret.key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(secrets.token_urlsafe(48), encoding="utf-8")
    return path.read_text(encoding="utf-8").strip()


SECRET_KEY = _secret_key()
SECRET_KEY_FROM_FILE = "ELS_SECRET_KEY" not in os.environ
# True in production (HTTPS): cookies are only sent over encrypted connections
COOKIE_SECURE = os.environ.get("ELS_COOKIE_SECURE", "0") == "1"
# Public address of the website, used in links inside Telegram/e-mail alerts
PUBLIC_URL = os.environ.get("ELS_PUBLIC_URL", "http://127.0.0.1:8000").rstrip("/")
# agent downloads offered on the Add device page (built by build_agent.py)
DOWNLOADS_DIR = os.environ.get("ELS_DOWNLOADS_DIR", str(BASE_DIR / "downloads"))

TOKEN_VALID_HOURS = 48          # unused enrollment tokens are deleted after this
PENDING_DEVICE_DAYS = 7         # devices that never connected are removed after this
REQUEST_LOG_DAYS = 7            # traffic-monitor history kept
# background housekeeping thread (turn off only for tests / extra workers)
RUN_JOBS = os.environ.get("ELS_RUN_JOBS", "1") == "1"

MAX_BATCH_EVENTS = int(os.environ.get("ELS_MAX_BATCH_EVENTS", "1000"))
MAX_BODY_BYTES = int(os.environ.get("ELS_MAX_BODY_BYTES", str(10 * 1024 * 1024)))  # after unzip
RETENTION_DAYS = int(os.environ.get("ELS_RETENTION_DAYS", "90"))
UPLOAD_INTERVAL_SECONDS = int(os.environ.get("ELS_UPLOAD_INTERVAL", "30"))
OFFLINE_AFTER_SECONDS = int(os.environ.get("ELS_OFFLINE_AFTER", "180"))
# Set to 1 behind nginx so the real client IP (X-Forwarded-For) is recorded.
BEHIND_PROXY = os.environ.get("ELS_BEHIND_PROXY", "0") == "1"

# ---- notifications
# Telegram updates (the user's "/start CODE" when connecting the bot):
#   polling - the server asks Telegram for new messages (works on a local PC)
#   webhook - Telegram calls /api/v1/telegram/webhook (needs a public HTTPS URL, e.g. on AWS;
#             run "python manage.py telegram-webhook" once after setting the bot token)
#   off     - do not read updates (sending alerts still works)
TELEGRAM_MODE = os.environ.get("ELS_TELEGRAM_MODE", "polling")
TELEGRAM_API = os.environ.get("ELS_TELEGRAM_API", "https://api.telegram.org").rstrip("/")
TELEGRAM_LINK_MINUTES = 15              # how long a "Connect Telegram" link works
NOTIFY_PER_HOUR = int(os.environ.get("ELS_NOTIFY_PER_HOUR", "30"))   # per user and channel
NOTIFICATION_LOG_DAYS = 30
