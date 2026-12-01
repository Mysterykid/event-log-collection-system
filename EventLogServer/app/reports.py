"""Reports for users (their own devices) and the admin (system, no log contents).

A report is: a title, a period, a few key numbers and some tables. The same
data is shown as a printable page (browser "Save as PDF") or downloaded as CSV.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from typing import List, Optional, Tuple

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from . import devices
from .models import (Agent, Alert, Event, LoginAttempt, NotificationLog, RequestLog, SystemAlert,
                     User, utcnow)

LEVELS = ["Critical", "Error", "Warning", "Information"]
CATEGORIES = ["Application", "System", "Security", "Network"]
PRESETS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


@dataclass
class Section:
    title: str
    columns: List[str]
    rows: List[list]
    note: str = ""
    times: List[int] = field(default_factory=list)     # column indexes holding UTC datetimes


@dataclass
class Report:
    title: str
    since: datetime
    until: datetime
    kpis: List[Tuple[str, object, str]]                 # label, value, css class
    sections: List[Section]
    subtitle: str = ""


def period(preset: str, start: str, end: str, tz: int) -> Tuple[datetime, datetime, str]:
    """UTC (since, until) from a preset or from local dates (YYYY-MM-DD) + the viewer's UTC offset."""
    now = utcnow()
    if preset in PRESETS:
        return now - PRESETS[preset], now, preset
    try:
        d1 = date.fromisoformat(start)
        d2 = date.fromisoformat(end) if end else d1
    except ValueError:
        return now - PRESETS["7d"], now, "7d"
    if d2 < d1:
        d1, d2 = d2, d1
    d1 = max(d1, d2 - timedelta(days=366))
    off = timedelta(minutes=tz)
    since = datetime.combine(d1, datetime.min.time()) - off
    until = min(datetime.combine(d2 + timedelta(days=1), datetime.min.time()) - off, now)
    return since, until, "custom"


def _iso(dt: Optional[datetime]) -> str:
    return dt.replace(tzinfo=timezone.utc).isoformat() if dt else ""


# ---------------------------------------------------------------- user report
def user_report(db: Session, user: User, since: datetime, until: datetime,
                agent_id: str = "") -> Report:
    agents = list(db.scalars(select(Agent).where(Agent.owner_id == user.id).order_by(Agent.name)))
    if agent_id:
        agents = [a for a in agents if a.id == agent_id]
    ids = [a.id for a in agents] or ["-"]
    w = (Event.agent_id.in_(ids), Event.timestamp >= since, Event.timestamp < until)

    per = {}                                   # (agent, level) -> n
    for aid, lvl, n in db.execute(select(Event.agent_id, Event.level, func.count()).where(*w)
                                  .group_by(Event.agent_id, Event.level)):
        per[(aid, lvl)] = n
    totals = {lvl: sum(per.get((a.id, lvl), 0) for a in agents) for lvl in LEVELS}

    aw = (Alert.agent_id.in_(ids), Alert.first_seen >= since, Alert.first_seen < until)
    opened = db.scalar(select(func.count()).select_from(Alert).where(*aw)) or 0
    resolved = db.scalar(select(func.count()).select_from(Alert).where(*aw, Alert.status == "resolved")) or 0
    offline = dict(db.execute(select(Alert.agent_id, func.count()).where(*aw, Alert.kind == "offline")
                              .group_by(Alert.agent_id)).all())

    now = utcnow()
    dev = Section("Devices", ["Device", "Device ID", "Platform", "Status now", *LEVELS, "Total",
                              "Times offline", "Last seen"], [], times=[11])
    for a in agents:
        counts = [per.get((a.id, lvl), 0) for lvl in LEVELS]
        dev.rows.append([a.name, a.id, a.platform, devices.state(a, now).label, *counts, sum(counts),
                         offline.get(a.id, 0), a.last_seen])

    cat = {}
    for c, lvl, n in db.execute(select(Event.category, Event.level, func.count()).where(*w)
                                .group_by(Event.category, Event.level)):
        cat[(c, lvl)] = n
    by_cat = Section("Events by log type", ["Log type", *LEVELS, "Total"],
                     [[c, *[cat.get((c, lvl), 0) for lvl in LEVELS],
                       sum(cat.get((c, lvl), 0) for lvl in LEVELS)] for c in CATEGORIES])

    top = Section("Most frequent problems (Critical and Error)",
                  ["Level", "Source", "Event ID", "Count", "Devices", "First", "Last"], [], times=[5, 6])
    for lvl, src, code, n, ndev, first, last in db.execute(
            select(Event.level, Event.source, Event.code, func.count(), func.count(func.distinct(Event.agent_id)),
                   func.min(Event.timestamp), func.max(Event.timestamp))
            .where(*w, Event.level.in_(("Critical", "Error")))
            .group_by(Event.level, Event.source, Event.code)
            .order_by(case((Event.level == "Critical", 0), else_=1), func.count().desc()).limit(20)):
        top.rows.append([lvl, src, code or "-", n, ndev, first, last])

    names = {a.id: a.name for a in agents}
    al = Section("Alerts in this period", ["Level", "Alert", "Device", "Count", "Status", "First seen"], [],
                 times=[5])
    for a in db.scalars(select(Alert).where(*aw).order_by(Alert.first_seen.desc()).limit(100)):
        al.rows.append(["Offline" if a.kind == "offline" else a.level, a.title, names.get(a.agent_id, a.agent_id),
                        a.count, a.status.capitalize(), a.first_seen])
    if opened > 100:
        al.note = f"Showing the latest 100 of {opened} alerts."

    total = sum(totals.values())
    kpis = [("Events", f"{total:,}", "")] + [(lvl, f"{totals[lvl]:,}", lvl.lower()) for lvl in LEVELS] + [
        ("Alerts opened", opened, ""), ("Alerts resolved", resolved, "")]
    sub = f"{len(agents)} device{'s' if len(agents) != 1 else ''}" + (f": {agents[0].name}" if agent_id and agents else "")
    return Report("Device log report", since, until, kpis, [dev, by_cat, top, al], subtitle=sub)


# --------------------------------------------------------------- admin report
def admin_report(db: Session, since: datetime, until: datetime) -> Report:
    rw = (RequestLog.ts >= since, RequestLog.ts < until)
    req = db.execute(select(func.count(), func.coalesce(func.sum(RequestLog.events), 0),
                            func.coalesce(func.sum(RequestLog.bytes_in), 0),
                            func.coalesce(func.sum(case((RequestLog.status.in_((401, 403)), 1), else_=0)), 0))
                     .where(*rw)).one()
    lw = (LoginAttempt.ts >= since, LoginAttempt.ts < until)
    logins_ok = db.scalar(select(func.count()).select_from(LoginAttempt).where(*lw, LoginAttempt.ok.is_(True))) or 0
    logins_bad = db.scalar(select(func.count()).select_from(LoginAttempt).where(*lw, LoginAttempt.ok.is_(False))) or 0
    new_users = list(db.scalars(select(User).where(User.created_at >= since, User.created_at < until)
                                .order_by(User.created_at)))
    new_agents = db.scalar(select(func.count()).select_from(Agent).where(
        Agent.registered_at >= since, Agent.registered_at < until)) or 0
    sys_alerts = list(db.scalars(select(SystemAlert).where(SystemAlert.created_at >= since,
                                                           SystemAlert.created_at < until)
                                 .order_by(SystemAlert.created_at.desc()).limit(100)))
    users_total = db.scalar(select(func.count()).select_from(User).where(User.role == "user")) or 0

    now = utcnow()
    per_agent = {aid: (n, ev, size) for aid, n, ev, size in db.execute(
        select(RequestLog.agent_id, func.count(), func.sum(RequestLog.events), func.sum(RequestLog.bytes_in))
        .where(*rw, RequestLog.agent_id != "").group_by(RequestLog.agent_id))}
    ag = Section("Agents", ["Agent ID", "Name", "Owner", "Platform", "Status now", "Requests", "Events received",
                            "Data (bytes)", "Last seen"], [], times=[8],
                 note="Traffic numbers cover at most the last 7 days (how long request history is kept).")
    for a, owner in db.execute(select(Agent, User.username).join(User, User.id == Agent.owner_id)
                               .order_by(User.username, Agent.name)):
        n, ev, size = per_agent.get(a.id, (0, 0, 0))
        ag.rows.append([a.id, a.name, owner, a.platform, devices.state(a, now).label, n, int(ev or 0),
                        int(size or 0), a.last_seen])

    dev_count = dict(db.execute(select(Agent.owner_id, func.count()).group_by(Agent.owner_id)).all())
    nu = Section("New accounts", ["Username", "Role", "Joined", "Devices", "Active"],
                 [[u.username, u.role, u.created_at, dev_count.get(u.id, 0), "yes" if u.is_active else "no"]
                  for u in new_users], times=[2])
    sa = Section("System alerts", ["Time", "Level", "Kind", "Message"],
                 [[a.created_at, a.level, a.kind, a.message] for a in sys_alerts], times=[0])
    nl = Section("Notifications sent", ["Channel", "Sent", "Failed"], [])
    for ch, ok, bad in db.execute(select(NotificationLog.channel,
                                         func.sum(case((NotificationLog.ok.is_(True), 1), else_=0)),
                                         func.sum(case((NotificationLog.ok.is_(False), 1), else_=0)))
                                  .where(NotificationLog.sent_at >= since, NotificationLog.sent_at < until)
                                  .group_by(NotificationLog.channel)):
        nl.rows.append(["Telegram" if ch == "telegram" else "E-mail", int(ok or 0), int(bad or 0)])
    fl = Section("Failed logins by IP address", ["IP address", "Failed logins", "Usernames tried", "Last"],
                 [[ip, n, users, last] for ip, n, users, last in db.execute(
                     select(LoginAttempt.ip, func.count(), func.count(func.distinct(LoginAttempt.username)),
                            func.max(LoginAttempt.ts)).where(*lw, LoginAttempt.ok.is_(False))
                     .group_by(LoginAttempt.ip).order_by(func.count().desc()).limit(15))], times=[3])
    kpis = [("Users", users_total, ""), ("New accounts", len(new_users), ""), ("Agents registered", new_agents, ""),
            ("Agent requests", f"{req[0]:,}", ""), ("Events received", f"{int(req[1]):,}", ""),
            ("Invalid keys", f"{int(req[3]):,}", "critical" if req[3] else ""),
            ("Logins OK / failed", f"{logins_ok} / {logins_bad}", "error" if logins_bad else ""),
            ("System alerts", len(sys_alerts), "critical" if sys_alerts else "")]
    return Report("System report", since, until, kpis, [ag, nu, sa, nl, fl],
                  subtitle="Users, agents, traffic and security. Contains no log contents.")


# ------------------------------------------------------------------------ CSV
def to_csv(rep: Report) -> str:
    out = io.StringIO()
    w = csv.writer(out)

    def cell(v):
        if isinstance(v, datetime):
            return v.strftime("%Y-%m-%d %H:%M:%S UTC")
        s = "" if v is None else str(v)
        return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not s.lstrip("-").isdigit() else s

    w.writerow([rep.title])
    w.writerow(["Period (UTC)", cell(rep.since), cell(rep.until)])
    w.writerow(["Generated", cell(utcnow())])
    w.writerow([])
    w.writerow(["Summary"])
    for label, value, _ in rep.kpis:
        w.writerow([label, cell(value)])
    for s in rep.sections:
        w.writerow([])
        w.writerow([s.title])
        w.writerow(s.columns)
        for r in s.rows:
            w.writerow([cell(v) for v in r])
    return "﻿" + out.getvalue()          # BOM so Excel opens UTF-8 correctly
