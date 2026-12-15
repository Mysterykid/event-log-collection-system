"""Background housekeeping, run in a thread inside the server process.

Every minute:
  * delete enrollment tokens older than 48 hours (unused)
  * remove devices that stayed pending (never connected) for 7 days
Every hour:
  * delete events older than the retention period (admin setting)
  * delete traffic / login history older than 7 days
  * open an alert when a device goes offline, resolve it when it is back
  * check server resources and attacks (sysmon.py) and alert the admins
  * save CPU / memory / disk / database size for the System Dashboard chart
Every hour also:
  * delete resolved alerts older than the retention period, and old
    notification history
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import timedelta
from typing import Callable, List, Tuple

from sqlalchemy import delete, select, update

from . import alerts, config, notify, store, sysmon
from .db import SessionLocal
from .models import (Agent, Event, LoginAttempt, NotificationLog, RequestLog, ServerStat,
                     SystemAlert, utcnow)

log = logging.getLogger("uvicorn.error")


def expire_tokens(db) -> int:
    n = db.execute(update(Agent).where(Agent.token_hash.is_not(None),
                                       Agent.token_expires_at < utcnow())
                   .values(token_hash=None, token_enc="", token_expires_at=None)).rowcount
    db.commit()
    return n


def remove_stale_pending(db) -> int:
    cutoff = utcnow() - timedelta(days=config.PENDING_DEVICE_DAYS)
    stale = list(db.scalars(select(Agent).where(Agent.status == "pending",
                                                Agent.registered_at.is_(None),
                                                Agent.created_at < cutoff)))
    for a in stale:
        db.delete(a)
    db.commit()
    return len(stale)


def purge_old_events(db) -> int:
    days = store.get_int(db, "retention_days") or config.RETENTION_DAYS
    n = db.execute(delete(Event).where(Event.timestamp < utcnow() - timedelta(days=days))).rowcount
    db.commit()
    return n


def purge_history(db) -> int:
    cutoff = utcnow() - timedelta(days=config.REQUEST_LOG_DAYS)
    n = db.execute(delete(RequestLog).where(RequestLog.ts < cutoff)).rowcount
    n += db.execute(delete(LoginAttempt).where(LoginAttempt.ts < cutoff)).rowcount
    n += db.execute(delete(ServerStat).where(ServerStat.ts < cutoff)).rowcount
    n += db.execute(delete(NotificationLog).where(
        NotificationLog.sent_at < utcnow() - timedelta(days=config.NOTIFICATION_LOG_DAYS))).rowcount
    n += db.execute(delete(SystemAlert).where(
        SystemAlert.created_at < utcnow() - timedelta(days=config.NOTIFICATION_LOG_DAYS))).rowcount
    db.commit()
    return n


def offline_devices(db) -> int:
    ids = alerts.check_offline(db)
    notify.send_alerts(ids)
    return len(ids)


def system_checks(db) -> int:
    ids = sysmon.check(db)
    notify.send_system(ids)
    return len(ids)


def record_stats(db) -> int:
    return sysmon.record(db)


def purge_old_alerts(db) -> int:
    return alerts.purge_resolved(db, store.get_int(db, "retention_days") or config.RETENTION_DAYS)


# (function, every N seconds)
JOBS: List[Tuple[Callable, int]] = [
    (expire_tokens, 60),
    (remove_stale_pending, 60),
    (offline_devices, 60),
    (system_checks, 60),
    (record_stats, 60),
    (purge_old_events, 3600),
    (purge_history, 3600),
    (purge_old_alerts, 3600),
]


class JobRunner:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="els-jobs", daemon=True)
        self._last = {fn.__name__: 0.0 for fn, _ in JOBS}

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)

    def run_once(self, force: bool = False) -> None:
        now = time.monotonic()
        for fn, every in JOBS:
            if not force and now - self._last[fn.__name__] < every:
                continue
            self._last[fn.__name__] = now
            try:
                with SessionLocal() as db:
                    n = fn(db)
                if n:
                    log.info("job %s: %d rows", fn.__name__, n)
            except Exception:                       # never let one job kill the thread
                log.exception("job %s failed", fn.__name__)

    def _run(self) -> None:
        self._stop.wait(5)                          # let the server finish starting
        while not self._stop.is_set():
            self.run_once()
            self._stop.wait(15)
