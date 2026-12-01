"""User pages: Overview and Log Explorer (data comes from the JSON API)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import get_db
from .models import Agent, User
from .security import page_user
from .web import render

router = APIRouter(include_in_schema=False)


@router.get("/overview")
def overview_page(request: Request, user: User = Depends(page_user), db: Session = Depends(get_db)):
    has_devices = db.scalar(select(Agent.id).where(Agent.owner_id == user.id).limit(1)) is not None
    return render(request, "app/overview.html", user, title="Overview", has_devices=has_devices)


@router.get("/logs")
def logs_page(request: Request, user: User = Depends(page_user), db: Session = Depends(get_db)):
    agents = list(db.scalars(select(Agent).where(Agent.owner_id == user.id, Agent.status == "active")
                             .order_by(Agent.name)))
    return render(request, "app/logs.html", user, title="Log Explorer", agents=agents)
