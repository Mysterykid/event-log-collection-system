"""API used by the Event Log Agents: register, heartbeat, upload logs."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import config
from .db import get_db
from .identity import (IdSpaceFull, key_pointer, make_agent_id, make_api_key, new_agent_number,
                       os_code)
from .models import Agent, EnrollmentToken, Event, utcnow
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
    """Exchange an enrollment token for an agent ID + API key.
    A device that registers again (same hostname + MAC) keeps its ID and history
    and simply gets a new key."""
    token = db.scalar(select(EnrollmentToken).where(
        EnrollmentToken.token_hash == sha256(req.enrollment_token)))
    if token is None or not token.usable():
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid, expired or used-up enrollment token")

    try:
        code = os_code(req.platform)
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc))

    agent = None
    if req.mac_address:
        agent = db.scalar(select(Agent).where(Agent.hostname == req.hostname,
                                              Agent.mac_address == req.mac_address))
    if agent is None:
        # New device: AG<random 4 digits>-<OS>-<DDMMYY>. The number is unique
        # across all agents, so the key pointer AK<number>-<OS> is unique too.
        try:
            number = new_agent_number(lambda n: db.scalar(
                select(Agent.id).where(Agent.agent_number == n)) is not None)
        except IdSpaceFull as exc:
            raise HTTPException(status.HTTP_507_INSUFFICIENT_STORAGE, str(exc))
        agent = Agent(id=make_agent_id(number, code), agent_number=number, os_code=code,
                      hostname=req.hostname, platform=req.platform)
        db.add(agent)

    # Same device registering again keeps its ID/number and gets a new secret.
    api_key = make_api_key(agent.agent_number, agent.os_code)
    agent.key_pointer = key_pointer(agent.agent_number, agent.os_code)
    agent.api_key_hash = sha256(api_key)
    agent.revoked = False
    agent.platform = req.platform
    agent.os_name = req.os_name
    agent.ip_address = req.ip_address
    agent.mac_address = req.mac_address
    agent.agent_version = req.agent_version
    agent.is_admin = req.is_admin
    agent.device_info = req.device_info
    agent.public_ip = client_ip(request)
    agent.last_seen = utcnow()
    token.uses += 1
    try:
        db.commit()
    except IntegrityError:          # two new devices drew the same number at the same moment
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Registration clash, please try again")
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
    db.commit()
    return HeartbeatResponse(status="ok", server_time=utcnow(),
                             upload_interval=config.UPLOAD_INTERVAL_SECONDS)


# -------------------------------------------------------------------- upload
@router.post("/logs", response_model=EventBatchResponse)
def upload_logs(body: dict = Depends(json_body), agent: Agent = Depends(current_agent),
                db: Session = Depends(get_db)):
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
        inserted = 0
        for r in rows:
            db.add(r)
            try:
                db.commit()
                inserted += 1
            except IntegrityError:
                db.rollback()
        rows = rows[:inserted]
    agent = db.merge(agent)
    agent.events_received += len(rows)
    db.commit()
    return EventBatchResponse(accepted=len(rows), duplicates=len(batch.events) - len(rows))
