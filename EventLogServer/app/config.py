"""Server settings, read from environment variables (or a .env file).

Local development needs nothing: it uses SQLite in ./data.
On AWS set ELS_DATABASE_URL to PostgreSQL and ELS_SECRET_KEY to a random value.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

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

# Signs dashboard session cookies. MUST be set to a fixed random value in production,
# otherwise everyone is logged out whenever the server restarts.
SECRET_KEY = os.environ.get("ELS_SECRET_KEY") or secrets.token_urlsafe(48)
SECRET_KEY_IS_RANDOM = "ELS_SECRET_KEY" not in os.environ

MAX_BATCH_EVENTS = int(os.environ.get("ELS_MAX_BATCH_EVENTS", "1000"))
MAX_BODY_BYTES = int(os.environ.get("ELS_MAX_BODY_BYTES", str(10 * 1024 * 1024)))  # after unzip
RETENTION_DAYS = int(os.environ.get("ELS_RETENTION_DAYS", "90"))
UPLOAD_INTERVAL_SECONDS = int(os.environ.get("ELS_UPLOAD_INTERVAL", "30"))
OFFLINE_AFTER_SECONDS = int(os.environ.get("ELS_OFFLINE_AFTER", "180"))
# Set to 1 behind nginx so the real client IP (X-Forwarded-For) is recorded.
BEHIND_PROXY = os.environ.get("ELS_BEHIND_PROXY", "0") == "1"
