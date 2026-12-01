"""Keys, passwords, sessions and access control.

* Passwords: scrypt with a random salt per user (never stored in plain text).
* Agent API keys / enrollment tokens: only SHA-256 hashes used for lookups.
* Website: signed session cookie (HttpOnly, SameSite=Lax, Secure on HTTPS)
  + CSRF token on every form / state-changing request.
* Roles: 'user' sees only his own devices and logs; 'admin' manages the
  system and never sees log contents.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timezone
from typing import Optional

from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import config
from .db import get_db
from .identity import looks_like_api_key
from .models import Agent, User, utcnow

TOKEN_PREFIX = "elt_"       # enrollment token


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


_DUMMY_HASH = hash_password(secrets.token_hex(8))


def burn_time() -> None:
    """Hash anyway when the username does not exist, so response time does not
    reveal which usernames are registered."""
    verify_password("x", _DUMMY_HASH)


def password_problem(password: str, username: str = "") -> str:
    """Returns '' if the password is acceptable, else the reason."""
    if len(password) < 8:
        return "Password must be at least 8 characters."
    if len(password) > 128:
        return "Password is too long."
    kinds = sum([any(c.islower() for c in password), any(c.isupper() for c in password),
                 any(c.isdigit() for c in password), any(not c.isalnum() for c in password)])
    if kinds < 3:
        return "Use at least three of: lowercase, uppercase, numbers, symbols."
    if username and username.lower() in password.lower():
        return "Password must not contain your username."
    return ""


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
    """Dependency: the agent identified by the X-Agent-Key header.
    Accepts the current key, or the new key after a rotation (then the old
    key stops working)."""
    if not looks_like_api_key(x_agent_key):
        request.state.auth_failed = True
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing or malformed agent key")
    h = sha256(x_agent_key)
    agent = db.scalar(select(Agent).where(Agent.api_key_hash == h))
    if agent is None:
        agent = db.scalar(select(Agent).where(Agent.next_key_hash == h))
        if agent is not None:                    # agent switched to its rotated key
            agent.api_key_hash, agent.next_key_hash, agent.next_key_enc = h, None, ""
    if agent is None or agent.revoked or agent.status != "active":
        request.state.auth_failed = True
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Unknown or revoked agent key")
    agent.last_seen = utcnow()
    agent.public_ip = client_ip(request)
    request.state.agent_id = agent.id
    return agent


# ------------------------------------------------------------------ sessions
def login_session(request: Request, user: User) -> None:
    request.session.clear()
    request.session["uid"] = user.id
    request.session["pwd"] = user.password_changed_at.isoformat()
    request.session["csrf"] = secrets.token_urlsafe(24)


def session_user(request: Request, db: Session) -> Optional[User]:
    uid = request.session.get("uid")
    if not uid:
        return None
    user = db.get(User, uid)
    # log out if the account was disabled or the password changed elsewhere
    if (user is None or not user.is_active or
            request.session.get("pwd") != user.password_changed_at.isoformat()):
        request.session.clear()
        return None
    return user


def csrf_token(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(24)
    return request.session["csrf"]


async def check_csrf(request: Request) -> None:
    """Dependency for state-changing website requests (forms and fetch calls)."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    sent = request.headers.get("x-csrf-token")
    if not sent and request.headers.get("content-type", "").startswith(
            ("application/x-www-form-urlencoded", "multipart/form-data")):
        sent = (await request.form()).get("csrf_token")
    expected = request.session.get("csrf", "")
    if not expected or not sent or not hmac.compare_digest(str(sent), expected):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid or missing CSRF token - reload the page")


class LoginRequired(Exception):
    """Raised by page dependencies; turned into a redirect to /login."""

    def __init__(self, next_url: str = "/") -> None:
        self.next_url = next_url


def _page_user(request: Request, db: Session, role: Optional[str]) -> User:
    user = session_user(request, db)
    if user is None:
        raise LoginRequired(request.url.path)
    if role and user.role != role:
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "This page is for administrators only" if role == "admin"
                            else "Administrators manage the system and cannot view device logs")
    return user


def page_any(request: Request, db: Session = Depends(get_db)) -> User:
    return _page_user(request, db, None)


def page_user(request: Request, db: Session = Depends(get_db)) -> User:
    return _page_user(request, db, "user")


def page_admin(request: Request, db: Session = Depends(get_db)) -> User:
    return _page_user(request, db, "admin")


# ------------------------------------------- JSON API auth (session or Basic)
_basic = HTTPBasic(auto_error=False)


def api_user(request: Request, creds: HTTPBasicCredentials | None = Depends(_basic),
             db: Session = Depends(get_db)) -> User:
    """Logged-in website session, or HTTP Basic (for testing with /docs)."""
    user = session_user(request, db)
    if user is None and creds:
        u = db.scalar(select(User).where(User.username == creds.username))
        if u and u.is_active and verify_password(creds.password, u.password_hash):
            user = u
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Login required",
                            headers={"WWW-Authenticate": "Basic"})
    return user


def api_owner(user: User = Depends(api_user)) -> User:
    """Device owners only - admins cannot read logs."""
    if user.role != "user":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Administrators cannot view device logs")
    return user


def api_admin(user: User = Depends(api_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Admin role required")
    return user


def to_utc_naive(dt: datetime) -> datetime:
    """Convert an aware datetime to naive UTC (how the database stores time)."""
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt
