"""Encryption of stored secrets + admin settings.

Secrets that must be shown or used again later (enrollment tokens, the
Claude API key, Telegram bot token, SMTP password) are encrypted with
Fernet (AES-128-CBC + HMAC-SHA256) using a key derived from ELS_SECRET_KEY.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any, Dict

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from . import config
from .models import Setting, utcnow

_fernet = Fernet(base64.urlsafe_b64encode(
    hashlib.sha256(("els-store:" + config.SECRET_KEY).encode()).digest()))


def encrypt(text: str) -> str:
    return _fernet.encrypt(text.encode("utf-8")).decode() if text else ""


def decrypt(token: str) -> str:
    if not token:
        return ""
    try:
        return _fernet.decrypt(token.encode()).decode("utf-8")
    except InvalidToken:
        return ""


# ------------------------------------------------------------------ settings
# key -> (default, is_secret)
DEFAULTS: Dict[str, tuple] = {
    # AI explanations
    "ai_enabled": ("0", False),                 # 1 = on/off switch on the Settings page
    "ai_api_key": ("", True),
    "ai_service": ("", False),                  # found from the key, e.g. openai (see explain.SERVICES)
    "ai_model": ("", False),                    # picked automatically from the service's model list
    # notifications
    "telegram_bot_token": ("", True),
    "telegram_bot_username": ("", False),      # filled in automatically from the token
    "telegram_update_offset": ("0", False),    # last Telegram update read (polling)
    "smtp_host": ("", False),
    "smtp_port": ("587", False),
    "smtp_user": ("", False),
    "smtp_password": ("", True),
    "smtp_from": ("", False),
    "smtp_tls": ("starttls", False),            # starttls | ssl | none
    # data and limits
    "retention_days": (str(config.RETENTION_DAYS), False),
    "max_devices_per_user": ("20", False),
    # system alert thresholds (admin)
    "alert_cpu_percent": ("90", False),
    "alert_memory_percent": ("90", False),
    "alert_disk_percent": ("90", False),
    "alert_failed_logins": ("20", False),       # per 10 minutes
    "alert_invalid_keys": ("50", False),        # per 10 minutes
}


def get(db: Session, key: str) -> str:
    default, secret = DEFAULTS[key]
    row = db.get(Setting, key)
    if row is None:
        return default
    return decrypt(row.value) if secret else row.value


def get_int(db: Session, key: str) -> int:
    try:
        return int(get(db, key))
    except ValueError:
        return int(DEFAULTS[key][0] or 0)


def set_(db: Session, key: str, value: str) -> None:
    _, secret = DEFAULTS[key]
    row = db.get(Setting, key)
    stored = encrypt(value) if secret else value
    if row is None:
        db.add(Setting(key=key, value=stored))
    else:
        row.value = stored
        row.updated_at = utcnow()


def all_settings(db: Session) -> Dict[str, Any]:
    return {k: get(db, k) for k in DEFAULTS}


def mask(secret: str) -> str:
    """Show only the start and end of a secret, e.g. sk-ant-a...9f2c."""
    if not secret:
        return ""
    if len(secret) <= 10:
        return "•" * 8
    return secret[:7] + "•" * 8 + secret[-4:]
