"""Reports pages: /reports (users) and /admin/reports (admin)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import reports
from .db import get_db
from .models import Agent, User, utcnow
from .security import page_admin, page_user
from .web import render

router = APIRouter(include_in_schema=False)


def _out(request: Request, user: User, rep: reports.Report, fmt: str, name: str, **ctx):
    if fmt == "csv":
        stamp = utcnow().strftime("%Y%m%d-%H%M")
        return Response(reports.to_csv(rep), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}-{stamp}.csv"'})
    return render(request, "app/report.html", user, title="Reports" if not user.is_admin else "System Reports",
                  rep=rep, now=utcnow(), query=request.url.query, **ctx)


@router.get("/reports")
def user_reports(request: Request, preset: str = "7d", start: str = "", end: str = "", agent_id: str = "",
                 tz: int = Query(0, ge=-840, le=840), format: str = "",
                 user: User = Depends(page_user), db: Session = Depends(get_db)):
    since, until, preset = reports.period(preset, start, end, tz)
    rep = reports.user_report(db, user, since, until, agent_id)
    agents = list(db.scalars(select(Agent).where(Agent.owner_id == user.id).order_by(Agent.name)))
    return _out(request, user, rep, format, "eventlog-report", action="/reports", agents=agents,
                f={"preset": preset, "start": start, "end": end, "agent_id": agent_id})


@router.get("/admin/reports")
def admin_reports(request: Request, preset: str = "7d", start: str = "", end: str = "",
                  tz: int = Query(0, ge=-840, le=840), format: str = "",
                  user: User = Depends(page_admin), db: Session = Depends(get_db)):
    since, until, preset = reports.period(preset, start, end, tz)
    rep = reports.admin_report(db, since, until)
    return _out(request, user, rep, format, "eventlog-system-report", action="/admin/reports", agents=None,
                f={"preset": preset, "start": start, "end": end, "agent_id": ""})
