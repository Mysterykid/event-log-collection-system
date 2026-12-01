"""Server health for the admin: resource use, and system alerts.

Checked every minute (jobs.py). A system alert is raised when
  * CPU or memory stays above its limit for 3 checks in a row,
  * the disk holding the database is fuller than its limit,
  * failed website logins in the last 10 minutes reach the limit,
  * requests with an invalid agent key in the last 10 minutes reach the limit.
The same kind of alert is not repeated within 30 minutes. Admins get them on
their own Telegram / e-mail (My Account). Limits are set on admin Settings.
"""

from __future__ import annotations

import os
import platform
import time
from datetime import timedelta
from typing import Dict, List

import psutil
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from . import config, store
from .db import engine
from .models import LoginAttempt, RequestLog, SystemAlert, utcnow

STARTED = time.time()
COOLDOWN = timedelta(minutes=30)
WINDOW = timedelta(minutes=10)
_high: Dict[str, int] = {"cpu": 0, "memory": 0}
psutil.cpu_percent(interval=None)               # first call starts the measurement


def data_path() -> str:
    if engine.dialect.name == "sqlite":
        return os.path.dirname(engine.url.database) or "."
    return str(config.BASE_DIR)


def db_size() -> int:
    try:
        if engine.dialect.name == "sqlite":
            base = engine.url.database
            return sum(os.path.getsize(p) for p in (base, base + "-wal") if os.path.exists(p))
        with engine.connect() as c:
            return int(c.execute(text("select pg_database_size(current_database())")).scalar() or 0)
    except Exception:
        return 0


def snapshot() -> dict:
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage(data_path())
    return {
        "cpu": psutil.cpu_percent(interval=None), "cpu_count": psutil.cpu_count(),
        "memory": mem.percent, "memory_used": mem.used, "memory_total": mem.total,
        "disk": disk.percent, "disk_used": disk.used, "disk_total": disk.total,
        "db_size": db_size(), "db_kind": "SQLite" if engine.dialect.name == "sqlite" else "PostgreSQL",
        "uptime": int(time.time() - STARTED), "boot_uptime": int(time.time() - psutil.boot_time()),
        "os": f"{platform.system()} {platform.release()}", "python": platform.python_version(),
        "host": platform.node(),
    }


def invalid_key_count(db: Session, since) -> int:
    return db.scalar(select(func.count()).select_from(RequestLog).where(
        RequestLog.ts >= since, RequestLog.status.in_((401, 403)))) or 0


def failed_login_count(db: Session, since) -> int:
    return db.scalar(select(func.count()).select_from(LoginAttempt).where(
        LoginAttempt.ts >= since, LoginAttempt.ok.is_(False))) or 0


def _recent(db: Session, kind: str) -> bool:
    return db.scalar(select(SystemAlert.id).where(SystemAlert.kind == kind,
                                                  SystemAlert.created_at >= utcnow() - COOLDOWN)
                     .limit(1)) is not None


def check(db: Session) -> List[int]:
    """Run the checks; returns ids of new system alerts."""
    snap = snapshot()
    found = []
    for kind, label in (("cpu", "CPU"), ("memory", "Memory")):
        limit = store.get_int(db, f"alert_{kind}_percent")
        _high[kind] = _high[kind] + 1 if snap[kind] >= limit else 0
        if _high[kind] >= 3:
            found.append((kind, "Critical" if snap[kind] >= 97 else "Error",
                          f"{label} use has been above {limit}% for 3 minutes (now {snap[kind]:.0f}%)."))
    if snap["disk"] >= store.get_int(db, "alert_disk_percent"):
        found.append(("disk", "Critical" if snap["disk"] >= 97 else "Error",
                      f"The disk with the database is {snap['disk']:.0f}% full "
                      f"({snap['disk_used'] / 1e9:.1f} of {snap['disk_total'] / 1e9:.1f} GB)."))
    since = utcnow() - WINDOW
    n = failed_login_count(db, since)
    if n >= store.get_int(db, "alert_failed_logins"):
        found.append(("logins", "Error", f"{n} failed website logins in the last 10 minutes "
                                         "(possible password guessing). See Traffic Monitor."))
    n = invalid_key_count(db, since)
    if n >= store.get_int(db, "alert_invalid_keys"):
        found.append(("keys", "Error", f"{n} agent requests with an invalid or revoked key in the last "
                                       "10 minutes. See Traffic Monitor."))
    new = []
    for kind, level, message in found:
        if not _recent(db, kind):
            a = SystemAlert(kind=kind, level=level, message=message)
            db.add(a)
            db.flush()
            new.append(a.id)
    db.commit()
    return new
