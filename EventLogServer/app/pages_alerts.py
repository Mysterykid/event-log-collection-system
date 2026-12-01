"""User page: Alerts (New -> Acknowledged -> Resolved), plus a JSON list."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, Form, Query, Request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from . import alerts
from .db import get_db
from .models import Agent, Alert, User
from .security import api_owner, check_csrf, page_user
from .web import flash, iso_utc, redirect, render

router = APIRouter()
PAGE = 100
STATUS_VIEWS = {"open": alerts.OPEN, "new": ("new",), "acknowledged": ("acknowledged",),
                "resolved": ("resolved",), "all": alerts.STATUSES}


def _query(user: User, status: str, level: str, agent_id: str, q: str):
    stmt = select(Alert).where(Alert.owner_id == user.id,
                               Alert.status.in_(STATUS_VIEWS.get(status, alerts.OPEN)))
    if level in ("Critical", "Error"):
        stmt = stmt.where(Alert.level == level, Alert.kind == "event")
    elif level == "offline":
        stmt = stmt.where(Alert.kind == "offline")
    if agent_id:
        stmt = stmt.where(Alert.agent_id == agent_id)
    if q.strip():
        like = f"%{q.strip()[:100]}%"
        stmt = stmt.where(or_(Alert.title.ilike(like), Alert.group_key.ilike(like)))
    return stmt


@router.get("/alerts", include_in_schema=False)
def alerts_page(request: Request, status: str = "open", level: str = "", agent_id: str = "",
                q: str = "", id: Optional[int] = None, offset: int = 0,
                user: User = Depends(page_user), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Alert.status, func.count()).where(Alert.owner_id == user.id)
                             .group_by(Alert.status)).all())
    single = None
    if id is not None:                       # opened from a Telegram / e-mail link
        single = db.scalar(select(Alert).where(Alert.id == id, Alert.owner_id == user.id))
        rows, total = ([single] if single else []), (1 if single else 0)
    else:
        stmt = _query(user, status, level, agent_id, q)
        total = db.scalar(select(func.count()).select_from(stmt.subquery()))
        offset = max(0, offset)
        rows = list(db.scalars(stmt.order_by(
            (Alert.status == "resolved"), (Alert.level != "Critical"), Alert.last_seen.desc())
            .offset(offset).limit(PAGE)))
    devices = {a.id: a for a in db.scalars(select(Agent).where(Agent.owner_id == user.id)
                                           .order_by(Agent.name))}
    return render(request, "app/alerts.html", user, title="Alerts", rows=rows, total=total,
                  counts={s: counts.get(s, 0) for s in alerts.STATUSES}, devices=devices,
                  f={"status": status if status in STATUS_VIEWS else "open", "level": level,
                     "agent_id": agent_id, "q": q}, single_id=id, single=single,
                  offset=offset, page_size=PAGE, back=request.url.path + (f"?{request.url.query}" if request.url.query else ""))


@router.post("/alerts/status", include_in_schema=False, dependencies=[Depends(check_csrf)])
def change_status(request: Request, ids: List[int] = Form(default=[]), status: str = Form(""),
                  one: str = Form(""), back: str = Form("/alerts"),
                  user: User = Depends(page_user), db: Session = Depends(get_db)):
    if one:                                            # button on a single row: "<id>:<status>"
        alert_id, _, status = one.partition(":")
        ids = [int(alert_id)] if alert_id.isdigit() else []
    if status not in alerts.STATUSES:
        flash(request, "Unknown action.", "error")
    elif not ids:
        flash(request, "Select at least one alert first.", "warning")
    else:
        n = alerts.set_status(db, user, ids, status)
        word = {"new": "reopened", "acknowledged": "acknowledged", "resolved": "resolved"}[status]
        flash(request, f"{n} alert{'s' if n != 1 else ''} {word}.", "success")
    target = back if back.startswith("/alerts") and "//" not in back else "/alerts"
    return redirect(target)


# ---------------------------------------------------------------- JSON API
@router.get("/api/v1/alerts", tags=["user"])
def list_alerts(status: str = Query("open", pattern="^(open|new|acknowledged|resolved|all)$"),
                level: str = "", agent_id: str = "", q: str = "",
                limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
                user: User = Depends(api_owner), db: Session = Depends(get_db)):
    """Your alerts, newest first. Same filters as the Alerts page."""
    stmt = _query(user, status, level, agent_id, q)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    items = db.scalars(stmt.order_by(Alert.last_seen.desc()).offset(offset).limit(limit))
    return {"total": total, "items": [{
        "id": a.id, "agent_id": a.agent_id, "kind": a.kind, "level": a.level, "title": a.title,
        "count": a.count, "status": a.status, "event_id": a.event_id,
        "first_seen": iso_utc(a.first_seen), "last_seen": iso_utc(a.last_seen)} for a in items]}
