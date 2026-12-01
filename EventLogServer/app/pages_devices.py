"""User pages: Devices list, Add device, Device details."""

from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config, devices, pages_download
from .db import get_db
from .models import Agent, Event, User, utcnow
from .security import check_csrf, page_user
from .web import flash, redirect, render

router = APIRouter(include_in_schema=False)
LEVELS = ("Critical", "Error", "Warning", "Information")


def own_device(db: Session, user: User, agent_id: str) -> Agent:
    a = db.get(Agent, agent_id)
    if a is None or a.owner_id != user.id:          # other users' devices look "not found"
        raise HTTPException(404, "Device not found")
    return a


# ------------------------------------------------------------------- list
@router.get("/devices")
def device_list(request: Request, q: str = "", platform: str = "", state: str = "",
                user: User = Depends(page_user), db: Session = Depends(get_db)):
    now = utcnow()
    rows = list(db.scalars(select(Agent).where(Agent.owner_id == user.id).order_by(Agent.name)))
    # Critical / Error counts per device in the last 24 hours
    counts = {}
    for agent_id, level, n in db.execute(
            select(Event.agent_id, Event.level, func.count())
            .join(Agent, Agent.id == Event.agent_id)
            .where(Agent.owner_id == user.id, Event.timestamp >= now - timedelta(hours=24),
                   Event.level.in_(("Critical", "Error")))
            .group_by(Event.agent_id, Event.level)):
        counts.setdefault(agent_id, {})[level] = n

    items = []
    for a in rows:
        st = devices.state(a, now)
        items.append({"a": a, "state": st, "crit": counts.get(a.id, {}).get("Critical", 0),
                      "err": counts.get(a.id, {}).get("Error", 0)})
    summary = {k: sum(1 for i in items if i["state"].key == k)
               for k in ("online", "offline", "pending", "expired", "revoked")}

    needle = q.strip().lower()
    if needle:
        items = [i for i in items if needle in " ".join(
            [i["a"].name, i["a"].id, i["a"].hostname, i["a"].ip_address, i["a"].mac_address]).lower()]
    if platform in ("Windows", "Linux"):
        items = [i for i in items if i["a"].platform == platform]
    if state:
        want = {"pending": ("pending", "expired")}.get(state, (state,))
        items = [i for i in items if i["state"].key in want]
    return render(request, "app/devices.html", user, title="Devices", items=items, total=len(rows),
                  summary=summary, q=q, platform=platform, state=state)


# -------------------------------------------------------------------- add
@router.get("/devices/add")
def add_page(request: Request, user: User = Depends(page_user)):
    return render(request, "app/device_add.html", user, title="Add device", form={})


@router.post("/devices/add", dependencies=[Depends(check_csrf)])
def add_device(request: Request, name: str = Form(""), platform: str = Form(""),
               user: User = Depends(page_user), db: Session = Depends(get_db)):
    try:
        agent = devices.create_device(db, user, name, platform)
    except devices.DeviceError as exc:
        return render(request, "app/device_add.html", user, status_code=400, title="Add device",
                      error=str(exc), form={"name": name, "platform": platform})
    flash(request, f"Device '{agent.name}' added. Follow the setup steps below to connect it.", "success")
    return redirect(f"/devices/{agent.id}")


# ---------------------------------------------------------------- details
@router.get("/devices/{agent_id}")
def device_page(agent_id: str, request: Request, user: User = Depends(page_user),
                db: Session = Depends(get_db)):
    a = own_device(db, user, agent_id)
    now = utcnow()

    def level_counts(hours: int) -> dict:
        got = dict(db.execute(select(Event.level, func.count()).where(
            Event.agent_id == a.id, Event.timestamp >= now - timedelta(hours=hours))
            .group_by(Event.level)).all())
        return {lvl: got.get(lvl, 0) for lvl in LEVELS}

    latest = list(db.scalars(
        select(Event).where(Event.agent_id == a.id, Event.level.in_(("Critical", "Error")))
        .order_by(Event.timestamp.desc()).limit(10)))
    info = a.device_info or {}
    return render(request, "app/device.html", user, title=a.name, a=a,
                  state=devices.state(a, now), token=devices.current_token(a),
                  server_url=config.PUBLIC_URL, valid_hours=config.TOKEN_VALID_HOURS,
                  downloads=pages_download.available(),
                  pending_days=config.PENDING_DEVICE_DAYS,
                  remove_at=(a.created_at + timedelta(days=config.PENDING_DEVICE_DAYS)
                             if a.status == "pending" and not a.registered_at else None),
                  counts_24h=level_counts(24), counts_7d=level_counts(24 * 7), latest=latest,
                  system=info.get("system") or {}, adapters=info.get("network_adapters") or [],
                  disks=info.get("disks") or [], rotation_pending=bool(a.next_key_hash))


def _act(request: Request, agent_id: str, user: User, db: Session, fn, ok: str):
    a = own_device(db, user, agent_id)
    try:
        fn(a)
        flash(request, ok.format(name=a.name), "success")
    except devices.DeviceError as exc:
        flash(request, str(exc), "error")
    return redirect(f"/devices/{a.id}")


@router.post("/devices/{agent_id}/rename", dependencies=[Depends(check_csrf)])
def rename_device(agent_id: str, request: Request, name: str = Form(""),
                  user: User = Depends(page_user), db: Session = Depends(get_db)):
    return _act(request, agent_id, user, db, lambda a: devices.rename(db, user, a, name),
                "Device renamed to '{name}'.")


@router.post("/devices/{agent_id}/token", dependencies=[Depends(check_csrf)])
def new_token(agent_id: str, request: Request, user: User = Depends(page_user),
              db: Session = Depends(get_db)):
    return _act(request, agent_id, user, db, lambda a: devices.new_token(db, a),
                f"New enrollment token created. It is valid for {config.TOKEN_VALID_HOURS} hours.")


@router.post("/devices/{agent_id}/token/cancel", dependencies=[Depends(check_csrf)])
def cancel_token(agent_id: str, request: Request, user: User = Depends(page_user),
                 db: Session = Depends(get_db)):
    return _act(request, agent_id, user, db, lambda a: devices.cancel_token(db, a),
                "Enrollment token cancelled.")


@router.post("/devices/{agent_id}/rotate", dependencies=[Depends(check_csrf)])
def rotate(agent_id: str, request: Request, user: User = Depends(page_user),
           db: Session = Depends(get_db)):
    return _act(request, agent_id, user, db, lambda a: devices.rotate_key(db, a),
                "New API key prepared. The agent switches to it with its next heartbeat "
                "and the old key then stops working.")


@router.post("/devices/{agent_id}/remove", dependencies=[Depends(check_csrf)])
def remove(agent_id: str, request: Request, user: User = Depends(page_user),
           db: Session = Depends(get_db)):
    a = own_device(db, user, agent_id)
    name = a.name
    devices.remove(db, a)
    flash(request, f"Device '{name}' and all its logs were removed.", "success")
    return redirect("/devices")
