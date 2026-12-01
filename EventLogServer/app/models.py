"""Database tables."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    """All times are stored as naive UTC (works the same in SQLite and PostgreSQL)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    """Dashboard login."""
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="viewer")      # admin | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_login: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)


class EnrollmentToken(Base):
    """One-time-ish secret an admin hands out so a new agent can register."""
    __tablename__ = "enrollment_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    label: Mapped[str] = mapped_column(String(128), default="")
    max_uses: Mapped[int] = mapped_column(Integer, default=1)            # 0 = unlimited
    uses: Mapped[int] = mapped_column(Integer, default=0)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    def usable(self) -> bool:
        if self.revoked:
            return False
        if self.expires_at and self.expires_at < utcnow():
            return False
        return self.max_uses == 0 or self.uses < self.max_uses


class Agent(Base):
    """A registered device running the Event Log Agent."""
    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)          # e.g. AG4831-01-011226
    agent_number: Mapped[str] = mapped_column(String(4), unique=True, index=True)  # 4831
    os_code: Mapped[str] = mapped_column(String(2))                          # 01 Windows, 02 Linux
    key_pointer: Mapped[str] = mapped_column(String(16), default="")         # AK4831-01 (not secret)
    api_key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    platform: Mapped[str] = mapped_column(String(32))                     # Windows | Linux
    os_name: Mapped[str] = mapped_column(String(255), default="")
    ip_address: Mapped[str] = mapped_column(String(64), default="")       # reported by agent
    mac_address: Mapped[str] = mapped_column(String(32), default="", index=True)
    public_ip: Mapped[str] = mapped_column(String(64), default="")        # seen by server
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    device_info: Mapped[dict] = mapped_column(JSON, default=dict)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    last_upload: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    events_received: Mapped[int] = mapped_column(Integer, default=0)
    queue_length: Mapped[int] = mapped_column(Integer, default=0)         # agent's offline backlog

    events = relationship("Event", back_populates="agent", cascade="all, delete-orphan",
                          passive_deletes=True)


class Event(Base):
    """One log event collected by an agent."""
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("agent_id", "record_key", name="uq_event_agent_record"),
        Index("ix_events_agent_time", "agent_id", "timestamp"),
        Index("ix_events_level_time", "level", "timestamp"),
        Index("ix_events_category_time", "category", "timestamp"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(ForeignKey("agents.id", ondelete="CASCADE"))
    record_key: Mapped[str] = mapped_column(String(64))       # agent-side unique id (dedupe)
    timestamp: Mapped[datetime] = mapped_column(DateTime, index=True)     # UTC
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
