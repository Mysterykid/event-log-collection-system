"""Keys, passwords and authentication.

* Agent API keys and enrollment tokens are long random strings. Only their
  SHA-256 hash is stored, so a database leak does not reveal usable keys.
* Dashboard passwords are hashed with scrypt (slow, salted; Python stdlib).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import config
from .db import get_db
from .identity import looks_like_api_key
from .models import Agent, User, utcnow

TOKEN_PREFIX = "elt_"       # enrollment token
# Agent API keys (AK<number>-<OS>_<secret>) are made in identity.py


def new_enrollment_token() -> str:
    return TOKEN_PREFIX + secrets.token_urlsafe(18)


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ passwords
_SCRYPT = dict(n=2 ** 14, r=8, p=1, dklen=32)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(dk).decode()


def verify_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, dk_b64 = stored.split("$")
        dk = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(salt_b64), **_SCRYPT)
        return hmac.compare_digest(dk, base64.b64decode(dk_b64))
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------- client address
def client_ip(request: Request) -> str:
    if config.BEHIND_PROXY:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else ""


# ---------------------------------------------------------------- agent auth
def current_agent(request: Request,
                  x_agent_key: str = Header(default="", alias="X-Agent-Key"),
                  db: Session = Depends(get_db)) -> Agent:
    """Dependency: the agent identified by the X-Agent-Key header."""
    if not looks_like_api_key(x_agent_key):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or malformed agent key")
    agent = db.scalar(select(Agent).where(Agent.api_key_hash == sha256(x_agent_key)))
    if agent is None or agent.revoked:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown or revoked agent key")
    agent.last_seen = utcnow()
    agent.public_ip = client_ip(request)
    return agent


# ----------------------------------------------------------------- user auth
_basic = HTTPBasic(auto_error=False)


def current_user(request: Request,
                 creds: HTTPBasicCredentials | None = Depends(_basic),
                 db: Session = Depends(get_db)) -> User:
    """Dependency for the read API: a dashboard session cookie or HTTP Basic login."""
    user = None
    uid = request.session.get("uid") if "session" in request.scope else None
    if uid:
        user = db.get(User, uid)
    elif creds:
        u = db.scalar(select(User).where(User.username == creds.username))
        if u and verify_password(creds.password, u.password_hash):
            user = u
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login required",
                            headers={"WWW-Authenticate": "Basic"})
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required")
    return user


def to_utc_naive(dt: datetime) -> datetime:
    """Convert an aware datetime to naive UTC (how the database stores time)."""
    if dt.tzinfo is not None:
        from datetime import timezone
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt
