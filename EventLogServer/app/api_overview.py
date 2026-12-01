"""Data for the user's Overview page (own devices only)."""

from __future__ import annotations

from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, distinct, func, select
from sqlalchemy.orm import Session

from . import devices
from .db import engine, get_db
from .models import Agent, Event, User, utcnow
from .security import api_owner

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

LEVELS = ["Critical", "Error", "Warning", "Information"]
CATEGORIES = ["Application", "System", "Security", "Network"]
PERIODS = {"24h": ("hour", 24), "7d": ("day", 7), "30d": ("day", 30)}
_PG = engine.dialect.name == "postgresql"


def _iso(dt):
    return dt.replace(tzinfo=timezone.utc).isoformat() if dt else None


def _bucket(unit: str, tz_minutes: int):
    """SQL expression: the event time in the viewer's local time, cut to the hour or day."""
    if _PG:
        fmt = "YYYY-MM-DD HH24:00" if unit == "hour" else "YYYY-MM-DD"
        return func.to_char(Event.timestamp + timedelta(minutes=tz_minutes), fmt)
    fmt = "%Y-%m-%d %H:00" if unit == "hour" else "%Y-%m-%d"
    return func.strftime(fmt, Event.timestamp, f"{tz_minutes:+d} minutes")


@router.get("/overview")
def overview(period: str = Query(default="24h", pattern="^(24h|7d|30d)$"),
             tz: int = Query(default=0, ge=-14 * 60, le=14 * 60,
                             description="viewer's offset from UTC in minutes, e.g. 480 for UTC+8"),
             db: Session = Depends(get_db), user: User = Depends(api_owner)):
    unit, n = PERIODS[period]
    now = utcnow()
    local_now = now + timedelta(minutes=tz)
    if unit == "hour":
        first_local = local_now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=n - 1)
        labels = [(first_local + timedelta(hours=i)).strftime("%Y-%m-%d %H:00") for i in range(n)]
    else:
        first_local = local_now.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=n - 1)
        labels = [(first_local + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(n)]
    since = first_local - timedelta(minutes=tz)                 # back to UTC
    prev_since = since - (now - since)

    mine = Agent.owner_id == user.id

    # events over time, stacked by level
    b = _bucket(unit, tz)
    series = {lvl: [0] * n for lvl in LEVELS}
    index = {lab: i for i, lab in enumerate(labels)}
    for bucket, level, cnt in db.execute(
            select(b, Event.level, func.count()).join(Agent, Agent.id == Event.agent_id)
            .where(mine, Event.timestamp >= since).group_by(b, Event.level)):
        if bucket in index and level in series:
            series[level][index[bucket]] = cnt

    def by_level(start, end=None):
        stmt = (select(Event.level, func.count()).join(Agent, Agent.id == Event.agent_id)
                .where(mine, Event.timestamp >= start))
        if end is not None:
            stmt = stmt.where(Event.timestamp < end)
        got = dict(db.execute(stmt.group_by(Event.level)).all())
        return {lvl: got.get(lvl, 0) for lvl in LEVELS}

    # by log type (category) and level
    by_cat = {c: {lvl: 0 for lvl in LEVELS} for c in CATEGORIES}
    for cat, level, cnt in db.execute(
            select(Event.category, Event.level, func.count()).join(Agent, Agent.id == Event.agent_id)
            .where(mine, Event.timestamp >= since).group_by(Event.category, Event.level)):
        if cat in by_cat and level in LEVELS:
            by_cat[cat][level] = cnt

    # per-device counts
    agents = list(db.scalars(select(Agent).where(mine).order_by(Agent.name)))
    per_dev = {a.id: {lvl: 0 for lvl in LEVELS} for a in agents}
    for agent_id, level, cnt in db.execute(
            select(Event.agent_id, Event.level, func.count()).join(Agent, Agent.id == Event.agent_id)
            .where(mine, Event.timestamp >= since).group_by(Event.agent_id, Event.level)):
        if level in LEVELS:
            per_dev[agent_id][level] = cnt
    states = {"online": 0, "offline": 0, "pending": 0}
    table = []
    for a in agents:
        st = devices.state(a, now)
        states["pending" if st.key in ("pending", "expired") else
               "offline" if st.key == "revoked" else st.key] += 1
        table.append({"id": a.id, "name": a.name, "platform": a.platform, "state": st.label,
                      "state_css": st.css, "last_seen": _iso(a.last_seen), **per_dev[a.id]})
    top = sorted((r for r in table if r["Critical"] + r["Error"]),
                 key=lambda r: (r["Critical"], r["Error"], r["Warning"]), reverse=True)[:5]

    # most frequent problems
    level_rank = case({"Critical": 0, "Error": 1, "Warning": 2}, value=Event.level, else_=3)
    frequent = [{"source": s, "code": c, "level": lvl, "count": cnt, "devices": devs,
                 "last_seen": _iso(last), "sample": sample}
                for s, c, lvl, cnt, devs, last, sample in db.execute(
                    select(Event.source, Event.code, Event.level, func.count(),
                           func.count(distinct(Event.agent_id)), func.max(Event.timestamp),
                           func.max(Event.description))
                    .join(Agent, Agent.id == Event.agent_id)
                    .where(mine, Event.timestamp >= since,
                           Event.level.in_(("Critical", "Error", "Warning")))
                    .group_by(Event.source, Event.code, Event.level)
                    .order_by(func.count().desc(), func.min(level_rank)).limit(10))]
    for f in frequent:
        f["sample"] = " ".join((f["sample"] or "").split())[:160]

    latest = [{"id": e.id, "timestamp": _iso(e.timestamp), "device": name, "agent_id": e.agent_id,
               "source": e.source, "code": e.code,
               "description": " ".join((e.description or "").split())[:200]}
              for e, name in db.execute(
                  select(Event, Agent.name).join(Agent, Agent.id == Event.agent_id)
                  .where(mine, Event.level == "Critical", Event.timestamp >= since)
                  .order_by(Event.timestamp.desc()).limit(8))]

    return {"period": period, "unit": unit, "labels": labels, "series": series,
            "totals": by_level(since), "previous": by_level(prev_since, since),
            "by_category": by_cat, "devices": states, "device_count": len(agents),
            "device_table": table, "top_devices": top, "frequent": frequent,
            "latest_critical": latest, "generated_at": _iso(now)}
