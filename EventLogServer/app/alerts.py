"""Alerts for device owners.

* Critical and Error events create alerts. Repeats of the same problem on the
  same device (same source, event ID and level) are grouped into the open
  alert: its counter goes up instead of creating a new alert, so one noisy
  problem does not flood the list or the user's phone.
* An alert goes  New -> Acknowledged -> Resolved. When a resolved problem
  happens again, a new alert is opened.
* A device that stops sending heartbeats gets an "offline" alert, which is
  resolved automatically when the device comes back.

Only events from the last 24 hours create alerts, so the history an agent
uploads when it is first installed does not set off old alarms.
"""

from __future__ import annotations

import time
from datetime import timedelta
from typing import Iterable, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import config
from .models import Agent, Alert, Event, User, utcnow

ALERT_LEVELS = ("Critical", "Error")
OPEN = ("new", "acknowledged")
STATUSES = ("new", "acknowledged", "resolved")
MAX_EVENT_AGE = timedelta(hours=24)

_started = time.monotonic()        # offline checks wait until agents had time to report


def group_key(e: Event) -> str:
    return f"{e.source}|{e.code}|{e.level}"[:300]


def title_for(e: Event) -> str:
    first = (e.description or "").strip().splitlines()[0] if (e.description or "").strip() else ""
    head = e.source + (f" {e.code}" if e.code else "")
    return (f"{head}: {first}" if first else head)[:300]


def from_events(db: Session, agent: Agent, events: Iterable[Event]) -> List[int]:
    """Create or update alerts for newly stored events.
    Returns the ids of NEW alerts (only those are sent as notifications)."""
    cutoff = utcnow() - MAX_EVENT_AGE
    groups: dict = {}
    for e in events:
        if e.level in ALERT_LEVELS and e.timestamp >= cutoff:
            groups.setdefault(group_key(e), []).append(e)
    if not groups:
        return []

    open_alerts = {a.group_key: a for a in db.scalars(select(Alert).where(
        Alert.agent_id == agent.id, Alert.kind == "event", Alert.status.in_(OPEN),
        Alert.group_key.in_(list(groups))))}
    created = []
    now = utcnow()
    for key, evs in groups.items():
        evs.sort(key=lambda e: e.timestamp)
        latest = evs[-1]
        a = open_alerts.get(key)
        if a is not None:                               # repeat: group into the open alert
            a.count += len(evs)
            if latest.timestamp >= a.last_seen:
                a.last_seen, a.event_id = latest.timestamp, latest.id
            a.updated_at = now
        else:
            a = Alert(owner_id=agent.owner_id, agent_id=agent.id, event_id=latest.id,
                      group_key=key, kind="event", level=latest.level, title=title_for(latest),
                      count=len(evs), first_seen=evs[0].timestamp, last_seen=latest.timestamp,
                      status="new")
            db.add(a)
            created.append(a)
    db.commit()
    return [a.id for a in created]


# ------------------------------------------------------------ offline devices
def check_offline(db: Session) -> List[int]:
    """Open an alert for devices that went offline; resolve it when they are back.
    Returns ids of alerts to notify about (offline and back-online)."""
    # after a server restart, give every agent time to send a heartbeat first
    if time.monotonic() - _started < config.OFFLINE_AFTER_SECONDS + 60:
        return []
    now = utcnow()
    limit = now - timedelta(seconds=config.OFFLINE_AFTER_SECONDS)
    notify = []
    agents = db.scalars(select(Agent).join(User).where(
        Agent.status == "active", Agent.revoked.is_(False), Agent.last_seen.is_not(None)))
    for ag in agents:
        offline = ag.last_seen < limit
        if offline and not ag.offline_alerted:
            ag.offline_alerted = True
            if not ag.owner.notify_offline:
                continue
            a = Alert(owner_id=ag.owner_id, agent_id=ag.id, group_key="offline", kind="offline",
                      level="Error", title="Device is offline (no contact from the agent)",
                      first_seen=ag.last_seen, last_seen=ag.last_seen, status="new")
            db.add(a)
            db.flush()
            notify.append(a.id)
        elif not offline and ag.offline_alerted:
            ag.offline_alerted = False
            for a in db.scalars(select(Alert).where(Alert.agent_id == ag.id, Alert.kind == "offline",
                                                    Alert.status.in_(OPEN))):
                a.status, a.updated_at, a.last_seen = "resolved", now, ag.last_seen
                a.note = "Resolved automatically: the device is back online."
                notify.append(a.id)
    db.commit()
    return notify


# ------------------------------------------------------------------ changes
def set_status(db: Session, user: User, ids: Iterable[int], status: str) -> int:
    """Change the status of the user's own alerts. Returns how many changed."""
    if status not in STATUSES:
        raise ValueError("Unknown status")
    ids = [int(i) for i in ids][:500]
    if not ids:
        return 0
    n = 0
    for a in db.scalars(select(Alert).where(Alert.owner_id == user.id, Alert.id.in_(ids))):
        if a.status != status:
            a.status, a.updated_at = status, utcnow()
            n += 1
    db.commit()
    return n


def purge_resolved(db: Session, days: int) -> int:
    old = list(db.scalars(select(Alert).where(Alert.status == "resolved",
                                              Alert.last_seen < utcnow() - timedelta(days=days))))
    for a in old:
        db.delete(a)
    db.commit()
    return len(old)
