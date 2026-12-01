"""Device (agent) lifecycle used by the website.

  user adds device -> pending + enrollment token (48 h, works once)
  agent registers with the token -> active + API key
  owner can: view token again, generate a new token, rotate key, rename, remove
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config, store
from .identity import (IdSpaceFull, key_pointer, make_agent_id, make_api_key, new_agent_number,
                       os_code)
from .models import Agent, User, utcnow
from .security import new_enrollment_token, sha256

PLATFORMS = {"windows": "Windows", "linux": "Linux"}


class DeviceError(Exception):
    """A problem the user should see (e.g. device limit reached)."""


@dataclass
class State:
    label: str        # shown to the user
    css: str          # pill colour
    key: str          # online | offline | pending | expired | revoked


def is_online(a: Agent, now: Optional[datetime] = None) -> bool:
    now = now or utcnow()
    return bool(a.status == "active" and not a.revoked and a.last_seen and
                now - a.last_seen < timedelta(seconds=config.OFFLINE_AFTER_SECONDS))


def token_valid(a: Agent, now: Optional[datetime] = None) -> bool:
    return bool(a.token_hash and a.token_expires_at and a.token_expires_at > (now or utcnow()))


def state(a: Agent, now: Optional[datetime] = None) -> State:
    if a.revoked:
        return State("Revoked", "muted", "revoked")
    if a.status != "active":
        if token_valid(a, now):
            return State("Pending", "pending", "pending")
        return State("Pending: token expired", "warning", "expired")
    if is_online(a, now):
        return State("Online", "online", "online")
    return State("Offline", "offline", "offline")


def current_token(a: Agent) -> str:
    """The enrollment token in clear text, while it is still valid."""
    return store.decrypt(a.token_enc) if token_valid(a) else ""


def _issue_token(a: Agent) -> str:
    token = new_enrollment_token()
    a.token_hash = sha256(token)
    a.token_enc = store.encrypt(token)
    a.token_expires_at = utcnow() + timedelta(hours=config.TOKEN_VALID_HOURS)
    return token


def count_devices(db: Session, user: User) -> int:
    return db.scalar(select(func.count()).select_from(Agent).where(Agent.owner_id == user.id)) or 0


def create_device(db: Session, user: User, name: str, platform: str) -> Agent:
    name = " ".join(name.split())[:100]
    if not name:
        raise DeviceError("Give the device a name, e.g. 'Lab PC 3' or 'Web server'.")
    if platform not in PLATFORMS:
        raise DeviceError("Choose Windows or Linux.")
    limit = store.get_int(db, "max_devices_per_user")
    if limit and count_devices(db, user) >= limit:
        raise DeviceError(f"You can have at most {limit} devices. Remove one you no longer use.")
    if db.scalar(select(Agent.id).where(Agent.owner_id == user.id,
                                        func.lower(Agent.name) == name.lower())):
        raise DeviceError(f"You already have a device called '{name}'.")
    code = os_code(platform)
    try:
        number = new_agent_number(lambda n: db.scalar(
            select(Agent.id).where(Agent.agent_number == n)) is not None)
    except IdSpaceFull as exc:
        raise DeviceError(str(exc))
    agent = Agent(id=make_agent_id(number, code), agent_number=number, os_code=code,
                  owner_id=user.id, name=name, platform=PLATFORMS[platform], status="pending",
                  key_pointer=key_pointer(number, code))
    _issue_token(agent)
    db.add(agent)
    db.commit()
    return agent


def new_token(db: Session, agent: Agent) -> str:
    """New enrollment token (old one stops working). For a pending device whose
    token expired, or to re-install the agent on an active device."""
    token = _issue_token(agent)
    db.commit()
    return token


def cancel_token(db: Session, agent: Agent) -> None:
    agent.token_hash, agent.token_enc, agent.token_expires_at = None, "", None
    db.commit()


def rotate_key(db: Session, agent: Agent) -> None:
    """Prepare a new API key. The agent receives it with its next heartbeat;
    the old key stops working as soon as the agent uses the new one."""
    if agent.status != "active" or agent.revoked:
        raise DeviceError("Only a connected device can get a new key.")
    key = make_api_key(agent.agent_number, agent.os_code)
    agent.next_key_hash = sha256(key)
    agent.next_key_enc = store.encrypt(key)
    db.commit()


def rename(db: Session, user: User, agent: Agent, name: str) -> None:
    name = " ".join(name.split())[:100]
    if not name:
        raise DeviceError("The name cannot be empty.")
    if db.scalar(select(Agent.id).where(Agent.owner_id == user.id, Agent.id != agent.id,
                                        func.lower(Agent.name) == name.lower())):
        raise DeviceError(f"You already have a device called '{name}'.")
    agent.name = name
    db.commit()


def remove(db: Session, agent: Agent) -> None:
    """Delete the device and all its logs and alerts."""
    db.delete(agent)
    db.commit()
