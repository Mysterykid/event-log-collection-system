"""Database tables."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (JSON, BigInteger, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    """All times are stored as naive UTC (works the same in SQLite and PostgreSQL)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


DEFAULT_TELEGRAM_LEVELS = ["Critical"]
DEFAULT_EMAIL_LEVELS = ["Critical", "Error"]


class User(Base):
    """Website account. role = 'user' (owns devices, sees own logs) or 'admin' (runs the system)."""
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    full_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="user")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    # bumped on password change -> old reset links and sessions stop working
    password_changed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    # ---- notification preferences
    telegram_chat_id: Mapped[str] = mapped_column(String(64), default="")
    telegram_link_code: Mapped[str] = mapped_column(String(32), default="", index=True)
    telegram_link_expires: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    notify_telegram: Mapped[bool] = mapped_column(Boolean, default=True)
    notify_email: Mapped[bool] = mapped_column(Boolean, default=True)
    telegram_levels: Mapped[list] = mapped_column(JSON, default=lambda: list(DEFAULT_TELEGRAM_LEVELS))
    email_levels: Mapped[list] = mapped_column(JSON, default=lambda: list(DEFAULT_EMAIL_LEVELS))
    notify_offline: Mapped[bool] = mapped_column(Boolean, default=True)

    agents = relationship("Agent", back_populates="owner", cascade="all, delete-orphan",
                          passive_deletes=True)

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


class Agent(Base):
    """A device (Windows/Linux PC) owned by a user and running the Event Log Agent.

    Lifecycle: pending (added on the website, waiting for the agent to connect)
            -> active (agent registered with the enrollment token)
    """
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)          # AG4831-01-011226
    agent_number: Mapped[str] = mapped_column(String(4), unique=True, index=True)
    os_code: Mapped[str] = mapped_column(String(2))                          # 01 Windows, 02 Linux
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100))                           # user's label
    status: Mapped[str] = mapped_column(String(16), default="pending")       # pending | active

    # enrollment token: hash for lookup + encrypted copy so the owner can view it again
    token_hash: Mapped[Optional[str]] = mapped_column(String(64), unique=True, index=True, nullable=True)
    token_enc: Mapped[str] = mapped_column(Text, default="")
    token_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    key_pointer: Mapped[str] = mapped_column(String(16), default="")         # AK4831-01 (not secret)
    api_key_hash: Mapped[Optional[str]] = mapped_column(String(64), unique=True, index=True, nullable=True)
    # key rotation: new key handed to the agent on its next heartbeat
    next_key_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    next_key_enc: Mapped[str] = mapped_column(Text, default="")
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)

    hostname: Mapped[str] = mapped_column(String(255), default="")
    platform: Mapped[str] = mapped_column(String(32))                        # Windows | Linux
    os_name: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")
    mac_address: Mapped[str] = mapped_column(String(32), default="")
    public_ip: Mapped[str] = mapped_column(String(64), default="")
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)           # agent runs elevated
    device_info: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    registered_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_upload: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    events_received: Mapped[int] = mapped_column(Integer, default=0)
    bytes_received: Mapped[int] = mapped_column(Integer, default=0)
    queue_length: Mapped[int] = mapped_column(Integer, default=0)
    offline_alerted: Mapped[bool] = mapped_column(Boolean, default=False)

    owner = relationship("User", back_populates="agents")
    events = relationship("Event", back_populates="agent", cascade="all, delete-orphan",
                          passive_deletes=True)


class Event(Base):
    """One log event collected by an agent."""
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("agent_id", "record_key", name="uq_event_agent_record"),
        Index("ix_events_agent_time", "agent_id", "timestamp"),
        Index("ix_events_level_time", "level", "timestamp"),
        Index("ix_events_received", "received_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    record_key: Mapped[str] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)       # UTC
    level: Mapped[str] = mapped_column(String(16))
    category: Mapped[str] = mapped_column(String(16))
    source: Mapped[str] = mapped_column(String(255), default="")
    code: Mapped[str] = mapped_column(String(64), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    log_name: Mapped[str] = mapped_column(String(255), default="")
    record_id: Mapped[str] = mapped_column(String(128), default="")
    host: Mapped[str] = mapped_column(String(255), default="")
    details: Mapped[dict] = mapped_column(JSON, default=dict)
    received_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    agent = relationship("Agent", back_populates="events")


class Alert(Base):
    """A Critical/Error problem (or device offline) the owner should look at.
    Repeats of the same event on the same device are grouped into one alert."""
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alerts_owner_status", "owner_id", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[Optional[int]] = mapped_column(ForeignKey("events.id", ondelete="SET NULL"), nullable=True)
    group_key: Mapped[str] = mapped_column(String(300))       # source|code|level
    kind: Mapped[str] = mapped_column(String(16), default="event")    # event | offline
    level: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(300))
    count: Mapped[int] = mapped_column(Integer, default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    status: Mapped[str] = mapped_column(String(16), default="new")    # new | acknowledged | resolved
    note: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)

    agent = relationship("Agent")


class SystemAlert(Base):
    """System problems for the admin (server resources, attacks, errors)."""
    __tablename__ = "system_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), index=True)    # cpu | memory | disk | logins | keys
    level: Mapped[str] = mapped_column(String(16))
    message: Mapped[str] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)


class ServerStat(Base):
    """Server resource use, saved every minute for the System Dashboard chart (kept 7 days)."""
    __tablename__ = "server_stats"

    ts: Mapped[datetime] = mapped_column(DateTime, primary_key=True, default=utcnow)
    cpu: Mapped[float] = mapped_column(Float)              # % of all cores, average over the minute
    memory: Mapped[float] = mapped_column(Float)           # % used
    disk: Mapped[float] = mapped_column(Float)             # % used (disk with the database)
    db_size: Mapped[int] = mapped_column(BigInteger, default=0)


class NotificationLog(Base):
    __tablename__ = "notification_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    alert_id: Mapped[Optional[int]] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True)
    channel: Mapped[str] = mapped_column(String(16))             # telegram | email
    subject: Mapped[str] = mapped_column(String(300), default="")
    ok: Mapped[bool] = mapped_column(Boolean, default=True)
    error: Mapped[str] = mapped_column(String(500), default="")
    sent_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class RequestLog(Base):
    """Agent API traffic for the admin's Traffic Monitor (no log contents)."""
    __tablename__ = "request_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    method: Mapped[str] = mapped_column(String(8))
    path: Mapped[str] = mapped_column(String(200))
    status: Mapped[int] = mapped_column(Integer)
    agent_id: Mapped[str] = mapped_column(String(36), default="", index=True)
    ip: Mapped[str] = mapped_column(String(64), default="")
    bytes_in: Mapped[int] = mapped_column(Integer, default=0)
    events: Mapped[int] = mapped_column(Integer, default=0)
    duration_ms: Mapped[float] = mapped_column(Float, default=0)


class LoginAttempt(Base):
    __tablename__ = "login_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    username: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    ok: Mapped[bool] = mapped_column(Boolean, default=False)


class Setting(Base):
    """Admin settings. Secrets (API keys, passwords) are stored encrypted."""
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Explanation(Base):
    """Cached 'possible cause / possible solution' for a kind of event."""
    __tablename__ = "explanations"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)    # hash of platform|source|code|pattern
    origin: Mapped[str] = mapped_column(String(16))                    # knowledge | ai
    model: Mapped[str] = mapped_column(String(64), default="")
    cause: Mapped[str] = mapped_column(Text)
    solution: Mapped[list] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
