"""API used by the Event Log Agents: register, heartbeat, upload logs."""

from __future__ import annotations

import json

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import alerts, config, notify, store
from .db import get_db
from .identity import key_pointer, make_api_key, os_code
from .models import Agent, Event, utcnow
from .schemas import (EventBatch, EventBatchResponse, HeartbeatRequest, HeartbeatResponse,
                      RegisterRequest, RegisterResponse)
from .security import client_ip, current_agent, sha256, to_utc_naive

router = APIRouter(prefix="/api/v1", tags=["agent"])


async def json_body(request: Request) -> dict:
    """Read the JSON body (gzip is already undone by GzipRequestMiddleware)."""
    declared = int(request.headers.get("content-length") or 0)
    if declared > config.MAX_BODY_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Body too large")
    raw = await request.body()
    try:
        return json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Body is not valid JSON")


# ------------------------------------------------------------------ register
@router.post("/agents/register", response_model=RegisterResponse)
def register(req: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    """Exchange the enrollment token of a device (added by its owner on the
    website) for the API key. Each token works once and only for 48 hours,
    and only from the platform chosen when the device was added."""
    agent = db.scalar(select(Agent).where(Agent.token_hash == sha256(req.enrollment_token)))
    if agent is None or agent.token_expires_at is None or agent.token_expires_at < utcnow():
        request.state.auth_failed = True
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            "Invalid or expired enrollment token - generate a new one on the website")
    try:
        code = os_code(req.platform)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))
    if code != agent.os_code:
        want = "Windows" if agent.os_code == "01" else "Linux"
        raise HTTPException(status.HTTP_409_CONFLICT,
                            f"This token is for a {want} device but the agent runs on {req.platform}")

    api_key = make_api_key(agent.agent_number, agent.os_code)
    now = utcnow()
    agent.status = "active"
    agent.key_pointer = key_pointer(agent.agent_number, agent.os_code)
    agent.api_key_hash = sha256(api_key)
    agent.next_key_hash, agent.next_key_enc = None, ""
    agent.token_hash, agent.token_enc, agent.token_expires_at = None, "", None   # used once
    agent.revoked = False
    agent.hostname = req.hostname
    agent.platform = "Windows" if code == "01" else "Linux"
    agent.os_name = req.os_name
    agent.ip_address = req.ip_address
    agent.mac_address = req.mac_address
    agent.agent_version = req.agent_version
    agent.is_admin = req.is_admin
    agent.device_info = req.device_info
    agent.public_ip = client_ip(request)
    agent.registered_at = agent.registered_at or now
    agent.last_seen = now
    agent.offline_alerted = False
    db.commit()
    request.state.agent_id = agent.id
    return RegisterResponse(agent_id=agent.id, api_key=api_key,
                            upload_interval=config.UPLOAD_INTERVAL_SECONDS)


# ----------------------------------------------------------------- heartbeat
@router.post("/agents/heartbeat", response_model=HeartbeatResponse)
def heartbeat(req: HeartbeatRequest, agent: Agent = Depends(current_agent),
              db: Session = Depends(get_db)):
    for field in ("ip_address", "mac_address", "os_name", "agent_version"):
        value = getattr(req, field)
        if value:
            setattr(agent, field, value)
    agent.is_admin = req.is_admin
    agent.queue_length = req.queue_length
    if req.device_info:
        agent.device_info = req.device_info
    # key rotation: hand over the new key; the old one keeps working until the
    # agent uses the new one (see security.current_agent)
    new_key = store.decrypt(agent.next_key_enc) if agent.next_key_hash else ""
    db.commit()
    return HeartbeatResponse(status="ok", server_time=utcnow(),
                             upload_interval=config.UPLOAD_INTERVAL_SECONDS,
                             new_api_key=new_key or None)


# -------------------------------------------------------------------- upload
@router.post("/logs", response_model=EventBatchResponse)
def upload_logs(request: Request, background: BackgroundTasks, body: dict = Depends(json_body),
                agent: Agent = Depends(current_agent), db: Session = Depends(get_db)):
    """Receive a batch of events. Events already stored (same record_key)
    are skipped, so an agent can safely re-send after a network error."""
    try:
        batch = EventBatch.model_validate(body)
    except ValidationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                            json.loads(exc.json(include_url=False)))
    if len(batch.events) > config.MAX_BATCH_EVENTS:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            f"At most {config.MAX_BATCH_EVENTS} events per batch")

    # drop duplicates inside the batch and ones already in the database
    unique = {e.record_key: e for e in batch.events}
    existing = set()
    keys = list(unique)
    for i in range(0, len(keys), 500):
        existing.update(db.scalars(select(Event.record_key).where(
            Event.agent_id == agent.id, Event.record_key.in_(keys[i:i + 500]))))
    new = [e for k, e in unique.items() if k not in existing]

    now = utcnow()
    rows = [Event(agent_id=agent.id, record_key=e.record_key,
                  timestamp=to_utc_naive(e.timestamp), level=e.level, category=e.category,
                  source=e.source, code=e.code, description=e.description,
                  log_name=e.log_name, record_id=e.record_id, host=e.host or agent.hostname,
                  details=e.details, received_at=now) for e in new]
    agent.queue_length = batch.queue_length
    agent.last_upload = now
    db.add_all(rows)
    try:
        db.commit()
    except IntegrityError:                      # two uploads raced: insert one by one
        db.rollback()
        stored = []
        for r in rows:
            db.add(r)
            try:
                db.commit()
                stored.append(r)
            except IntegrityError:
                db.rollback()
        rows = stored
    agent = db.merge(agent)
    agent.events_received += len(rows)
    agent.bytes_received += int(request.headers.get("content-length") or 0)
    db.commit()
    request.state.events = len(rows)                  # for the Traffic Monitor
    # Critical / Error -> alerts (grouped); notifications are sent after the response
    new_alerts = alerts.from_events(db, agent, rows)
    if new_alerts:
        background.add_task(notify.send_alerts, new_alerts)
    return EventBatchResponse(accepted=len(rows), duplicates=len(batch.events) - len(rows))
