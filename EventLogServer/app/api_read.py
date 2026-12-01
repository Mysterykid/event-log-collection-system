"""Read API used by the web dashboard (and handy for testing via /docs).
Requires a user login (session cookie or HTTP Basic). Every query is limited
to the devices of the logged-in user; administrators cannot read logs."""

from __future__ import annotations

import csv
import io

from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from . import config, explain
from .db import get_db
from .models import Agent, Event, User, utcnow
from .schemas import AgentOut, EventOut, EventPage
from .security import api_owner, to_utc_naive

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

LEVEL_ORDER = case({"Critical": 0, "Error": 1, "Warning": 2}, value=Event.level, else_=3)

# Log Explorer column sorting: ?sort=<column>&dir=asc|desc
SORT_PATTERN = "^(priority|time|device|category|source|code|newest|oldest)$"
SORT_COLUMNS = {"priority": LEVEL_ORDER, "time": Event.timestamp, "device": Agent.name,
                "category": Event.category, "source": Event.source, "code": Event.code}


def event_order(sort: str = "priority", dir: str = "desc") -> tuple:
    """ORDER BY for the chosen column. 'desc' on priority means Critical first.
    Ties are broken by time (newest first) so the order is stable between pages."""
    if sort in ("newest", "oldest"):                        # older links / bookmarks
        sort, dir = "time", "desc" if sort == "newest" else "asc"
    col = SORT_COLUMNS[sort]
    if sort == "priority":                                  # LEVEL_ORDER is 0 for Critical
        return (LEVEL_ORDER.asc() if dir == "desc" else LEVEL_ORDER.desc(),
                Event.timestamp.desc(), Event.id.desc())
    if sort == "code":
        # events without an ID go last; numeric IDs sort as numbers (41 before 1000)
        blank = case((func.coalesce(Event.code, "") == "", 1), else_=0)
        keys = (func.length(Event.code), Event.code)
        return (blank, *(k.desc() if dir == "desc" else k.asc() for k in keys),
                Event.timestamp.desc(), Event.id.desc())
    return (col.desc() if dir == "desc" else col.asc(), Event.timestamp.desc(), Event.id.desc())


def utc(dt: Optional[datetime]) -> Optional[datetime]:
    """Database times are naive UTC; mark them as UTC so clients convert to local time."""
    return dt.replace(tzinfo=timezone.utc) if dt else dt


def is_online(agent: Agent) -> bool:
    return bool(agent.status == "active" and agent.last_seen and not agent.revoked and
                utcnow() - agent.last_seen < timedelta(seconds=config.OFFLINE_AFTER_SECONDS))


def agent_out(a: Agent) -> AgentOut:
    return AgentOut(id=a.id, name=a.name, status=a.status, key_pointer=a.key_pointer, hostname=a.hostname, platform=a.platform, os_name=a.os_name,
                    ip_address=a.ip_address, mac_address=a.mac_address, public_ip=a.public_ip,
                    agent_version=a.agent_version, is_admin=a.is_admin, online=is_online(a),
                    revoked=a.revoked, created_at=utc(a.created_at), last_seen=utc(a.last_seen),
                    last_upload=utc(a.last_upload), events_received=a.events_received,
                    queue_length=a.queue_length)


@router.get("/agents", response_model=List[AgentOut])
def list_agents(db: Session = Depends(get_db), user: User = Depends(api_owner)):
    return [agent_out(a) for a in db.scalars(select(Agent).where(Agent.owner_id == user.id)
                                             .order_by(Agent.name))]


def own_agent(db: Session, user: User, agent_id: str) -> Agent:
    a = db.get(Agent, agent_id)
    if a is None or a.owner_id != user.id:       # other users' devices look "not found"
        raise HTTPException(404, "Device not found")
    return a


@router.get("/agents/{agent_id}")
def get_agent(agent_id: str, db: Session = Depends(get_db), user: User = Depends(api_owner)):
    a = own_agent(db, user, agent_id)
    return {**agent_out(a).model_dump(), "device_info": a.device_info}


def filtered_events(owner_id: int, agent_id: Optional[str], level: Optional[List[str]],
                    category: Optional[List[str]], since: Optional[datetime],
                    until: Optional[datetime], q: Optional[str]):
    stmt = (select(Event, Agent.name).join(Agent, Agent.id == Event.agent_id)
            .where(Agent.owner_id == owner_id))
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
                              Event.code.ilike(like), Agent.name.ilike(like),
                              Agent.hostname.ilike(like)))
    return stmt


@router.get("/events", response_model=EventPage)
def list_events(agent_id: Optional[str] = None,
                level: Optional[List[str]] = Query(default=None),
                category: Optional[List[str]] = Query(default=None),
                since: Optional[datetime] = None, until: Optional[datetime] = None,
                q: Optional[str] = Query(default=None, max_length=200),
                sort: str = Query(default="priority", pattern=SORT_PATTERN),
                dir: str = Query(default="desc", pattern="^(asc|desc)$"),
                limit: int = Query(default=100, ge=1, le=1000), offset: int = Query(default=0, ge=0),
                db: Session = Depends(get_db), user: User = Depends(api_owner)):
    """Events sorted by any column (default: Critical first, newest first within a priority)."""
    stmt = filtered_events(user.id, agent_id, level, category, since, until, q)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.execute(stmt.order_by(*event_order(sort, dir)).limit(limit).offset(offset)).all()
    items = [EventOut(id=e.id, agent_id=e.agent_id, hostname=host, timestamp=utc(e.timestamp),
                      level=e.level, category=e.category, source=e.source, code=e.code,
                      description=e.description, log_name=e.log_name, record_id=e.record_id,
                      details=e.details or {}, received_at=utc(e.received_at)) for e, host in rows]
    return EventPage(total=total or 0, items=items)


@router.get("/stats")
def stats(hours: int = Query(default=24, ge=1, le=24 * 365), db: Session = Depends(get_db),
          user: User = Depends(api_owner)):
    """Counts for the dashboard overview (own devices only)."""
    since = utcnow() - timedelta(hours=hours)
    mine = (select(Event).join(Agent, Agent.id == Event.agent_id)
            .where(Agent.owner_id == user.id, Event.timestamp >= since).subquery())
    by_level = dict(db.execute(select(mine.c.level, func.count()).group_by(mine.c.level)).all())
    by_category = dict(db.execute(select(mine.c.category, func.count())
                                  .group_by(mine.c.category)).all())
    agents = list(db.scalars(select(Agent).where(Agent.owner_id == user.id)))
    return {
        "hours": hours,
        "by_level": {lvl: by_level.get(lvl, 0) for lvl in ("Critical", "Error", "Warning", "Information")},
        "by_category": {c: by_category.get(c, 0) for c in ("Application", "System", "Security", "Network")},
        "agents_total": len(agents),
        "agents_online": sum(1 for a in agents if is_online(a)),
    }


# --------------------------------------------------------------- CSV export
CSV_MAX_ROWS = 50_000


@router.get("/events/export.csv")
def export_csv(agent_id: Optional[str] = None,
               level: Optional[List[str]] = Query(default=None),
               category: Optional[List[str]] = Query(default=None),
               since: Optional[datetime] = None, until: Optional[datetime] = None,
               q: Optional[str] = Query(default=None, max_length=200),
               sort: str = Query(default="priority", pattern=SORT_PATTERN),
               dir: str = Query(default="desc", pattern="^(asc|desc)$"),
               db: Session = Depends(get_db), user: User = Depends(api_owner)):
    """The filtered events as a CSV file, in the same order as the table, at most 50,000 rows."""
    stmt = filtered_events(user.id, agent_id, level, category, since, until, q)
    rows = db.execute(stmt.order_by(*event_order(sort, dir)).limit(CSV_MAX_ROWS)).all()

    def generate():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Time (UTC)", "Level", "Log", "Device", "Device ID", "Source", "Event ID / code",
                    "Description", "Log name", "Record ID"])
        for e, name in rows:
            # neutralise values that spreadsheet programs would run as formulas
            desc = " ".join((e.description or "").split())
            cells = [e.timestamp.strftime("%Y-%m-%d %H:%M:%S"), e.level, e.category, name, e.agent_id,
                     e.source, e.code, desc, e.log_name, e.record_id]
            w.writerow([("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c
                        for c in cells])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate()

    stamp = utcnow().strftime("%Y%m%d-%H%M")
    return StreamingResponse(generate(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="events-{stamp}.csv"'})


# ------------------------------------------------------------- one event
def own_event(db: Session, user: User, event_id: int):
    row = db.execute(select(Event, Agent).join(Agent, Agent.id == Event.agent_id)
                     .where(Event.id == event_id, Agent.owner_id == user.id)).first()
    if row is None:
        raise HTTPException(404, "Event not found")
    return row


@router.get("/events/{event_id}")
def get_event(event_id: int, db: Session = Depends(get_db), user: User = Depends(api_owner)):
    e, a = own_event(db, user, event_id)
    return {**EventOut(id=e.id, agent_id=e.agent_id, hostname=a.name, timestamp=utc(e.timestamp),
                       level=e.level, category=e.category, source=e.source, code=e.code,
                       description=e.description, log_name=e.log_name, record_id=e.record_id,
                       details=e.details or {}, received_at=utc(e.received_at)).model_dump(mode="json"),
            "device_name": a.name, "device_hostname": a.hostname, "platform": a.platform}


@router.get("/events/{event_id}/explain")
def explain_event(event_id: int, db: Session = Depends(get_db), user: User = Depends(api_owner)):
    """Possible cause and possible solution (knowledge base, cached AI answer or AI)."""
    e, a = own_event(db, user, event_id)
    return explain.explain(db, e, a)
