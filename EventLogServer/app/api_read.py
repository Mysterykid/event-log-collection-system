"""Read API used by the web dashboard (and handy for testing via /docs).
Requires a dashboard login (session cookie or HTTP Basic)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from . import config
from .db import get_db
from .models import Agent, Event, User, utcnow
from .schemas import AgentOut, EventOut, EventPage
from .security import admin_user, current_user, to_utc_naive

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

LEVEL_ORDER = case({"Critical": 0, "Error": 1, "Warning": 2}, value=Event.level, else_=3)


def utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Database times are naive UTC; mark them as UTC so clients convert to local time."""
    return dt.replace(tzinfo=timezone.utc) if dt else dt


def is_online(agent: Agent) -> bool:
    return bool(agent.last_seen and not agent.revoked and
                utcnow() - agent.last_seen < timedelta(seconds=config.OFFLINE_AFTER_SECONDS))


def agent_out(a: Agent) -> AgentOut:
    return AgentOut(id=a.id, key_pointer=a.key_pointer, hostname=a.hostname, platform=a.platform, os_name=a.os_name,
                    ip_address=a.ip_address, mac_address=a.mac_address, public_ip=a.public_ip,
                    agent_version=a.agent_version, is_admin=a.is_admin, online=is_online(a),
                    revoked=a.revoked, created_at=utc(a.created_at), last_seen=utc(a.last_seen),
                    last_upload=utc(a.last_upload), events_received=a.events_received,
                    queue_length=a.queue_length)


@router.get("/agents", response_model=List[AgentOut])
def list_agents(db: Session = Depends(get_db), _: User = Depends(current_user)):
    return [agent_out(a) for a in db.scalars(select(Agent).order_by(Agent.hostname))]


@router.get("/agents/{agent_id}")
def get_agent(agent_id: str, db: Session = Depends(get_db), _: User = Depends(current_user)):
    a = db.get(Agent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    return {**agent_out(a).model_dump(), "device_info": a.device_info}


@router.post("/agents/{agent_id}/revoke", response_model=AgentOut)
def revoke_agent(agent_id: str, db: Session = Depends(get_db), _: User = Depends(admin_user)):
    a = db.get(Agent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    a.revoked = True
    db.commit()
    return agent_out(a)


def filtered_events(agent_id: Optional[str], level: Optional[List[str]],
                    category: Optional[List[str]], since: Optional[datetime],
                    until: Optional[datetime], q: Optional[str]):
    stmt = select(Event, Agent.hostname).join(Agent, Agent.id == Event.agent_id)
    if agent_id:
        stmt = stmt.where(Event.agent_id == agent_id)
    if level:
        stmt = stmt.where(Event.level.in_(level))
    if category:
        stmt = stmt.where(Event.category.in_(category))
    if since:
        stmt = stmt.where(Event.timestamp >= to_utc_naive(since))
    if until:
        stmt = stmt.where(Event.timestamp <= to_utc_naive(until))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Event.description.ilike(like), Event.source.ilike(like),
                              Event.code.ilike(like), Agent.hostname.ilike(like)))
    return stmt


@router.get("/events", response_model=EventPage)
def list_events(agent_id: Optional[str] = None,
                level: Optional[List[str]] = Query(default=None),
                category: Optional[List[str]] = Query(default=None),
                since: Optional[datetime] = None, until: Optional[datetime] = None,
                q: Optional[str] = Query(default=None, max_length=200),
                sort: str = Query(default="priority", pattern="^(priority|newest|oldest)$"),
                limit: int = Query(default=100, ge=1, le=1000), offset: int = Query(default=0, ge=0),
                db: Session = Depends(get_db), _: User = Depends(current_user)):
    """Events, Critical first then Error, Warning, Information (newest first in each)."""
    stmt = filtered_events(agent_id, level, category, since, until, q)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    order = {"priority": (LEVEL_ORDER, Event.timestamp.desc()),
             "newest": (Event.timestamp.desc(),),
             "oldest": (Event.timestamp.asc(),)}[sort]
    rows = db.execute(stmt.order_by(*order).limit(limit).offset(offset)).all()
    items = [EventOut(id=e.id, agent_id=e.agent_id, hostname=host, timestamp=utc(e.timestamp),
                      level=e.level, category=e.category, source=e.source, code=e.code,
                      description=e.description, log_name=e.log_name, record_id=e.record_id,
                      details=e.details or {}, received_at=utc(e.received_at)) for e, host in rows]
    return EventPage(total=total or 0, items=items)


@router.get("/stats")
def stats(hours: int = Query(default=24, ge=1, le=24 * 365), db: Session = Depends(get_db),
          _: User = Depends(current_user)):
    """Counts for the dashboard overview."""
    since = utcnow() - timedelta(hours=hours)
    by_level = dict(db.execute(select(Event.level, func.count()).where(Event.timestamp >= since)
                               .group_by(Event.level)).all())
    by_category = dict(db.execute(select(Event.category, func.count())
                                  .where(Event.timestamp >= since).group_by(Event.category)).all())
    agents = list(db.scalars(select(Agent)))
    return {
        "hours": hours,
        "by_level": {lvl: by_level.get(lvl, 0) for lvl in ("Critical", "Error", "Warning", "Information")},
        "by_category": {c: by_category.get(c, 0) for c in ("Application", "System", "Security", "Network")},
        "agents_total": len(agents),
        "agents_online": sum(1 for a in agents if is_online(a)),
    }
