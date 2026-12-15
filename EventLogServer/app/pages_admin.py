"""Administrator pages. The admin runs the system - devices, keys, users,
traffic and settings - but never sees the contents of anyone's logs."""

from __future__ import annotations

import re
import secrets
from datetime import timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from . import config, devices, explain, notify, store, sysmon, telegram
from .db import engine, get_db
from .models import (Agent, Alert, Event, LoginAttempt, RequestLog, SystemAlert, User, utcnow)
from .pages_public import EMAIL_RE
from .security import api_admin, check_csrf, hash_password, page_admin
from .web import flash, redirect, render

router = APIRouter()
_PG = engine.dialect.name == "postgresql"


def _iso(dt):
    return dt.replace(tzinfo=timezone.utc).isoformat() if dt else None


def _counts(db: Session) -> dict:
    now = utcnow()
    agents = list(db.scalars(select(Agent)))
    states = {}
    for a in agents:
        k = devices.state(a, now).key
        states[k] = states.get(k, 0) + 1
    return {
        "users": db.scalar(select(func.count()).select_from(User).where(User.role == "user")) or 0,
        "users_disabled": db.scalar(select(func.count()).select_from(User).where(
            User.role == "user", User.is_active.is_(False))) or 0,
        "agents": len(agents), "states": states,
        "events": db.scalar(select(func.count()).select_from(Event)) or 0,
        "events_24h": db.scalar(select(func.count()).select_from(Event).where(
            Event.received_at >= now - timedelta(hours=24))) or 0,
        "requests_1h": db.scalar(select(func.count()).select_from(RequestLog).where(
            RequestLog.ts >= now - timedelta(hours=1))) or 0,
        "open_alerts": db.scalar(select(func.count()).select_from(Alert).where(
            Alert.status != "resolved")) or 0,
    }


# ------------------------------------------------------------ dashboard
@router.get("/admin", include_in_schema=False)
def dashboard(request: Request, user: User = Depends(page_admin), db: Session = Depends(get_db)):
    recent = list(db.scalars(select(SystemAlert).order_by(SystemAlert.created_at.desc()).limit(15)))
    return render(request, "admin/dashboard.html", user, title="System Dashboard",
                  s=sysmon.snapshot(), c=_counts(db), recent=recent,
                  settings_cpu=store.get_int(db, "alert_cpu_percent"),
                  settings_memory=store.get_int(db, "alert_memory_percent"),
                  settings_disk=store.get_int(db, "alert_disk_percent"))


@router.get("/api/v1/admin/system", tags=["admin"])
def system_status(user: User = Depends(api_admin), db: Session = Depends(get_db)):
    """Server resources and totals (refreshed on the System Dashboard)."""
    return {"system": sysmon.snapshot(), "counts": _counts(db)}


@router.get("/api/v1/admin/system/history", tags=["admin"])
def system_history(period: str = Query("24h", pattern="^(1h|24h|7d)$"),
                   user: User = Depends(api_admin), db: Session = Depends(get_db)):
    """CPU, memory and database size over time (one sample a minute, kept 7 days)."""
    return sysmon.history(db, period)


# ------------------------------------------------------------ agents & keys
@router.get("/admin/agents", include_in_schema=False)
def agents_page(request: Request, q: str = "", state: str = "", user: User = Depends(page_admin),
                db: Session = Depends(get_db)):
    now = utcnow()
    rows = []
    for a, owner in db.execute(select(Agent, User.username).join(User, User.id == Agent.owner_id)
                               .order_by(Agent.created_at.desc())):
        rows.append({"a": a, "owner": owner, "state": devices.state(a, now)})
    total = len(rows)
    needle = q.strip().lower()
    if needle:
        rows = [r for r in rows if needle in " ".join([r["a"].id, r["a"].name, r["owner"], r["a"].hostname,
                                                         r["a"].key_pointer, r["a"].ip_address,
                                                         r["a"].public_ip]).lower()]
    if state:
        rows = [r for r in rows if r["state"].key == state or (state == "pending" and r["state"].key == "expired")]
    return render(request, "admin/agents.html", user, title="Agents & Keys", rows=rows, total=total,
                  q=q, state=state)


@router.post("/admin/agents/{agent_id}/{action}", include_in_schema=False,
             dependencies=[Depends(check_csrf)])
def agent_action(agent_id: str, action: str, request: Request, user: User = Depends(page_admin),
                 db: Session = Depends(get_db)):
    a = db.get(Agent, agent_id)
    if a is None:
        raise HTTPException(404, "Agent not found")
    try:
        if action == "revoke":
            a.revoked = True
            db.commit()
            flash(request, f"{a.id} revoked. Its key stops working immediately.", "success")
        elif action == "restore":
            a.revoked = False
            db.commit()
            flash(request, f"{a.id} restored. Its key works again.", "success")
        elif action == "rotate":
            devices.rotate_key(db, a)
            flash(request, f"New key prepared for {a.id}; the agent switches at its next heartbeat.", "success")
        elif action == "delete":
            devices.remove(db, a)
            flash(request, f"{agent_id} and all its logs were deleted.", "success")
        else:
            raise HTTPException(404, "Unknown action")
    except devices.DeviceError as exc:
        flash(request, str(exc), "error")
    return redirect("/admin/agents")


# ------------------------------------------------------------------ users
@router.get("/admin/users", include_in_schema=False)
def users_page(request: Request, q: str = "", user: User = Depends(page_admin),
               db: Session = Depends(get_db)):
    dev = dict(db.execute(select(Agent.owner_id, func.count()).group_by(Agent.owner_id)).all())
    stmt = select(User).order_by(User.role, User.username)
    if q.strip():
        like = f"%{q.strip()[:100]}%"
        stmt = stmt.where(or_(User.username.ilike(like), User.email.ilike(like), User.full_name.ilike(like)))
    rows = list(db.scalars(stmt))
    return render(request, "admin/users.html", user, title="Users", rows=rows, devices=dev, q=q,
                  now=utcnow(), temp=None)


@router.post("/admin/users/{user_id}/{action}", include_in_schema=False,
             dependencies=[Depends(check_csrf)])
def user_action(user_id: int, action: str, request: Request, user: User = Depends(page_admin),
                db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(404, "User not found")
    if u.is_admin and action not in ("unlock",):
        flash(request, "Administrator accounts are managed with manage.py on the server.", "error")
        return redirect("/admin/users")
    if action == "disable":
        u.is_active = False                       # session_user() logs them out on the next click
        db.commit()
        flash(request, f"{u.username} disabled. They are signed out and cannot log in.", "success")
    elif action == "enable":
        u.is_active = True
        db.commit()
        flash(request, f"{u.username} enabled.", "success")
    elif action == "unlock":
        u.failed_logins, u.locked_until = 0, None
        db.commit()
        flash(request, f"{u.username} unlocked.", "success")
    elif action == "reset":
        temp = "Tmp-" + secrets.token_urlsafe(9) + "7#"
        u.password_hash = hash_password(temp)
        u.password_changed_at = utcnow()          # signs the user out everywhere
        u.failed_logins, u.locked_until = 0, None
        db.commit()
        # shown once on this page, never stored or put in a cookie
        return users_page_with_temp(request, user, db, u, temp)
    elif action == "delete":
        name = u.username
        db.delete(u)
        db.commit()
        flash(request, f"User {name} with all devices, logs and alerts deleted.", "success")
    else:
        raise HTTPException(404, "Unknown action")
    return redirect("/admin/users")


def users_page_with_temp(request: Request, user: User, db: Session, target: User, temp: str):
    dev = dict(db.execute(select(Agent.owner_id, func.count()).group_by(Agent.owner_id)).all())
    rows = list(db.scalars(select(User).order_by(User.role, User.username)))
    return render(request, "admin/users.html", user, title="Users", rows=rows, devices=dev, q="",
                  now=utcnow(), temp={"user": target.username, "password": temp})


# ---------------------------------------------------------------- traffic
@router.get("/admin/traffic", include_in_schema=False)
def traffic_page(request: Request, user: User = Depends(page_admin)):
    return render(request, "admin/traffic.html", user, title="Traffic Monitor")


DELAY_BANDS = (30, 60, 300)          # seconds: under 30 s, 30-60 s, 1-5 min, over 5 min


def _delay_seconds():
    """Seconds between when an event happened on the device and when the server got it."""
    if _PG:
        return func.extract("epoch", Event.received_at - Event.timestamp)
    return (func.julianday(Event.received_at) - func.julianday(Event.timestamp)) * 86400.0


def _bucket(col, unit: str, tz: int):
    if _PG:
        fmt = "YYYY-MM-DD HH24:MI" if unit == "minute" else "YYYY-MM-DD HH24:00"
        return func.to_char(col + timedelta(minutes=tz), fmt)
    fmt = "%Y-%m-%d %H:%M" if unit == "minute" else "%Y-%m-%d %H:00"
    return func.strftime(fmt, col, f"{tz:+d} minutes")


@router.get("/api/v1/admin/traffic", tags=["admin"])
def traffic(period: str = Query("1h", pattern="^(1h|24h|7d)$"), tz: int = Query(0, ge=-840, le=840),
            user: User = Depends(api_admin), db: Session = Depends(get_db)):
    """Agent API requests, events received, failed logins and invalid keys."""
    now = utcnow()
    unit, n, step = {"1h": ("minute", 60, timedelta(minutes=1)), "24h": ("hour", 24, timedelta(hours=1)),
                     "7d": ("hour", 168, timedelta(hours=1))}[period]
    local_now = now + timedelta(minutes=tz)
    first = local_now.replace(second=0, microsecond=0)
    if unit == "hour":
        first = first.replace(minute=0)
    first -= step * (n - 1)
    fmt = "%Y-%m-%d %H:%M" if unit == "minute" else "%Y-%m-%d %H:00"
    labels = [(first + step * i).strftime(fmt) for i in range(n)]
    index = {lab: i for i, lab in enumerate(labels)}
    since = first - timedelta(minutes=tz)

    ok, failed, events = [0] * n, [0] * n, [0] * n
    b = _bucket(RequestLog.ts, unit, tz)
    for bucket, good, bad, ev in db.execute(
            select(b, func.sum(case((RequestLog.status < 400, 1), else_=0)),
                   func.sum(case((RequestLog.status >= 400, 1), else_=0)), func.sum(RequestLog.events))
            .where(RequestLog.ts >= since).group_by(b)):
        if bucket in index:
            i = index[bucket]
            ok[i], failed[i], events[i] = int(good or 0), int(bad or 0), int(ev or 0)
    logins = [0] * n
    lb = _bucket(LoginAttempt.ts, unit, tz)
    for bucket, cnt in db.execute(select(lb, func.count()).where(
            LoginAttempt.ts >= since, LoginAttempt.ok.is_(False)).group_by(lb)):
        if bucket in index:
            logins[index[bucket]] = cnt

    # delivery delay: when each event arrived compared with when it happened
    d = _delay_seconds()
    band = [case((d < DELAY_BANDS[0], 1), else_=0),
            case(((d >= DELAY_BANDS[0]) & (d < DELAY_BANDS[1]), 1), else_=0),
            case(((d >= DELAY_BANDS[1]) & (d < DELAY_BANDS[2]), 1), else_=0),
            case((d >= DELAY_BANDS[2], 1), else_=0)]
    delay = [[0] * n for _ in band]
    eb = _bucket(Event.received_at, unit, tz)
    for row in db.execute(select(eb, *[func.sum(c) for c in band])
                          .where(Event.received_at >= since).group_by(eb)):
        if row[0] in index:
            for k in range(len(band)):
                delay[k][index[row[0]]] = int(row[k + 1] or 0)
    on_time = d < DELAY_BANDS[2]
    dtot = db.execute(select(func.count(), func.sum(case((d < DELAY_BANDS[1], 1), else_=0)),
                             func.avg(case((on_time, d), else_=None)),
                             func.max(case((on_time, d), else_=None)))
                      .where(Event.received_at >= since)).one()
    agent_delay = {aid: round(float(avg), 1) for aid, avg in db.execute(
        select(Event.agent_id, func.avg(d)).where(Event.received_at >= since, on_time)
        .group_by(Event.agent_id)) if avg is not None}

    w = RequestLog.ts >= since
    tot = db.execute(select(func.count(), func.coalesce(func.sum(RequestLog.events), 0),
                            func.coalesce(func.sum(RequestLog.bytes_in), 0),
                            func.coalesce(func.avg(RequestLog.duration_ms), 0),
                            func.coalesce(func.sum(case((RequestLog.status >= 400, 1), else_=0)), 0))
                     .where(w)).one()
    per_agent = []
    for agent_id, reqs, ev, size, bad, last in db.execute(
            select(RequestLog.agent_id, func.count(), func.sum(RequestLog.events), func.sum(RequestLog.bytes_in),
                   func.sum(case((RequestLog.status >= 400, 1), else_=0)), func.max(RequestLog.ts))
            .where(w, RequestLog.agent_id != "").group_by(RequestLog.agent_id)
            .order_by(func.sum(RequestLog.events).desc()).limit(50)):
        a = db.get(Agent, agent_id)
        per_agent.append({"agent_id": agent_id, "name": a.name if a else "(deleted)",
                          "owner": a.owner.username if a else "", "requests": reqs, "events": int(ev or 0),
                          "bytes": int(size or 0), "failed": int(bad or 0), "last": _iso(last),
                          "delay": agent_delay.get(agent_id)})
    bad_keys = [{"ip": ip, "count": cnt, "last": _iso(last), "path": path} for ip, cnt, last, path in db.execute(
        select(RequestLog.ip, func.count(), func.max(RequestLog.ts), func.max(RequestLog.path))
        .where(w, RequestLog.status.in_((401, 403))).group_by(RequestLog.ip)
        .order_by(func.count().desc()).limit(20))]
    bad_logins = [{"ip": ip, "count": cnt, "users": users, "last": _iso(last)} for ip, cnt, users, last in db.execute(
        select(LoginAttempt.ip, func.count(), func.count(func.distinct(LoginAttempt.username)),
               func.max(LoginAttempt.ts))
        .where(LoginAttempt.ts >= since, LoginAttempt.ok.is_(False)).group_by(LoginAttempt.ip)
        .order_by(func.count().desc()).limit(20))]
    recent_logins = [{"ts": _iso(x.ts), "username": x.username, "ip": x.ip, "ok": x.ok} for x in db.scalars(
        select(LoginAttempt).where(LoginAttempt.ts >= since).order_by(LoginAttempt.ts.desc()).limit(25))]
    return {"period": period, "unit": unit, "labels": labels,
            "series": {"ok": ok, "failed": failed, "events": events, "failed_logins": logins,
                       "delay": delay},
            "delay": {"events": dtot[0], "within_1min": int(dtot[1] or 0),
                      "avg": round(float(dtot[2]), 1) if dtot[2] is not None else None,
                      "max": round(float(dtot[3]), 1) if dtot[3] is not None else None},
            "totals": {"requests": tot[0], "events": int(tot[1]), "bytes": int(tot[2]),
                       "avg_ms": round(float(tot[3]), 1), "failed": int(tot[4]),
                       "failed_logins": sum(logins)},
            "per_agent": per_agent, "invalid_keys": bad_keys, "failed_logins": bad_logins,
            "recent_logins": recent_logins}


# --------------------------------------------------------------- settings
SECRET_FIELDS = {"ai_api_key", "telegram_bot_token", "smtp_password"}


@router.get("/admin/settings", include_in_schema=False)
def settings_page(request: Request, user: User = Depends(page_admin), db: Session = Depends(get_db)):
    values = store.all_settings(db)
    masked = {k: store.mask(values[k]) for k in SECRET_FIELDS}
    return render(request, "admin/settings.html", user, title="Settings", v=values, masked=masked,
                  telegram_mode=config.TELEGRAM_MODE, ai_using=explain.describe(db))


def _int(value: str, lo: int, hi: int, label: str) -> str:
    try:
        n = int(value)
    except ValueError:
        raise ValueError(f"{label} must be a whole number.")
    if not lo <= n <= hi:
        raise ValueError(f"{label} must be between {lo} and {hi}.")
    return str(n)


def _secret(db: Session, key: str, form: dict) -> Optional[str]:
    """New value for a secret field: None = keep the stored one."""
    if form.get(f"{key}_clear") == "on":
        return ""
    value = (form.get(key) or "").strip()
    return value or None


@router.post("/admin/settings/{section}", include_in_schema=False, dependencies=[Depends(check_csrf)])
async def save_settings(section: str, request: Request, user: User = Depends(page_admin),
                        db: Session = Depends(get_db)):
    form = {k: str(v) for k, v in (await request.form()).items()}
    # database and Telegram calls block, so they run in a worker thread
    return await run_in_threadpool(_save_settings, section, request, form, db)


def _save_settings(section: str, request: Request, form: dict, db: Session):
    changes = {}
    try:
        if section == "ai":
            # two forms post here: the on/off switch (part=switch) and the key (part=key)
            part = form.get("part", "all")
            enabled = (form.get("ai_enabled") == "on" if part != "key"
                       else store.get(db, "ai_enabled") == "1")
            changes = {"ai_enabled": "1" if enabled else "0"}
            key = _secret(db, "ai_api_key", form)
            model = (form.get("ai_model") or "").strip()
            if len(model) > 100 or not model.isprintable() or " " in model:
                raise ValueError("That does not look like a model name.")
            if key == "":                                   # Reset: forget key and model, AI off
                enabled = False
                changes.update(ai_api_key="", ai_service="", ai_model="", ai_enabled="0")
            elif key:
                if len(key) > 400 or not key.isprintable() or " " in key:
                    raise ValueError("That does not look like an API key.")
                try:                                        # asks the AI service (network)
                    service, model = explain.detect_service(key, model)
                except explain.AIError as exc:
                    raise ValueError(f"The key was not saved. {exc}")
                changes.update(ai_api_key=key, ai_service=service, ai_model=model)
            elif part == "key" and store.get(db, "ai_api_key") and model != store.get(db, "ai_model"):
                service = store.get(db, "ai_service")     # same key, different model
                try:
                    ids = explain.list_models(service, store.get(db, "ai_api_key"))
                    changes["ai_model"] = explain.choose_model(service, ids, model)
                except explain.AIError as exc:
                    raise ValueError(f"The model was not changed. {exc}")
            saved = changes.get("ai_api_key", store.get(db, "ai_api_key"))
            if enabled and not saved:
                raise ValueError("Enter an AI API key to turn the AI on.")
        elif section == "telegram":
            tok = _secret(db, "telegram_bot_token", form)
            if tok:
                if not re.match(r"^\d{5,}:[\w-]{20,}$", tok):
                    raise ValueError("That does not look like a bot token (e.g. 123456789:AAH...).")
            if tok is not None:
                changes = {"telegram_bot_token": tok, "telegram_bot_username": "",
                           "telegram_update_offset": "0"}
        elif section == "email":
            tls = form.get("smtp_tls", "starttls")
            if tls not in ("starttls", "ssl", "none"):
                raise ValueError("Choose the encryption.")
            sender = form.get("smtp_from", "").strip()
            if sender and not EMAIL_RE.match(sender.split("<")[-1].rstrip(">").strip()):
                raise ValueError("The sender must be an e-mail address.")
            host = form.get("smtp_host", "").strip()
            if host and not re.match(r"^[\w.-]{1,253}$", host):
                raise ValueError("Enter only the server name, e.g. smtp.gmail.com")
            changes = {"smtp_host": host, "smtp_port": _int(form.get("smtp_port", "587"), 1, 65535, "Port"),
                       "smtp_tls": tls, "smtp_user": form.get("smtp_user", "").strip()[:255],
                       "smtp_from": sender[:255]}
            pw = _secret(db, "smtp_password", form)
            if pw is not None:
                changes["smtp_password"] = pw
        elif section == "limits":
            changes = {"retention_days": _int(form.get("retention_days", ""), 1, 3650, "Keep logs for"),
                       "max_devices_per_user": _int(form.get("max_devices_per_user", ""), 1, 1000,
                                                    "Devices per user")}
        elif section == "thresholds":
            changes = {"alert_cpu_percent": _int(form.get("alert_cpu_percent", ""), 50, 100, "CPU limit"),
                       "alert_memory_percent": _int(form.get("alert_memory_percent", ""), 50, 100, "Memory limit"),
                       "alert_disk_percent": _int(form.get("alert_disk_percent", ""), 50, 100, "Disk limit"),
                       "alert_failed_logins": _int(form.get("alert_failed_logins", ""), 1, 10000, "Failed logins"),
                       "alert_invalid_keys": _int(form.get("alert_invalid_keys", ""), 1, 100000, "Invalid keys")}
        else:
            raise HTTPException(404, "Unknown section")
    except ValueError as exc:
        flash(request, str(exc), "error")
        return redirect(f"/admin/settings#{section}")
    old_bot = store.get(db, "telegram_bot_token") if section == "telegram" else ""
    for k, v in changes.items():
        store.set_(db, k, v)
    db.commit()
    webhook = config.TELEGRAM_MODE == "webhook"
    if section == "telegram" and webhook and old_bot and old_bot != changes.get("telegram_bot_token", old_bot):
        try:                                     # the old bot stops sending messages here
            telegram.call(old_bot, "deleteWebhook")
        except telegram.TelegramError:
            pass
    if section == "telegram" and changes.get("telegram_bot_token"):
        try:
            name = telegram.bot_username(db)
            if webhook:                          # AWS: Telegram sends bot messages to this server
                telegram.set_webhook(db)
            flash(request, f"Telegram bot @{name} saved.", "success")
        except telegram.TelegramError as exc:
            flash(request, f"Token saved, but Telegram did not accept it: {exc}", "warning")
    elif any(form.get(f"{k}_clear") == "on" for k in SECRET_FIELDS):
        flash(request, "Reset done: the AI key and model were removed and the AI is off."
              if section == "ai" else "Reset done: the saved value was removed.", "success")
    elif section == "ai" and form.get("part") == "switch":
        flash(request, f"AI turned {'on' if changes['ai_enabled'] == '1' else 'off'}.", "success")
    elif section == "ai" and (changes.get("ai_api_key") or changes.get("ai_model")):
        flash(request, f"Saved: {explain.describe(db)}. AI is "
                       f"{'on' if changes['ai_enabled'] == '1' else 'off'}.", "success")
    else:
        flash(request, "Settings saved.", "success")
    return redirect(f"/admin/settings#{section}")


@router.post("/admin/settings/test/{what}", include_in_schema=False, dependencies=[Depends(check_csrf)])
def test_setting(what: str, request: Request, user: User = Depends(page_admin),
                 db: Session = Depends(get_db)):
    try:
        if what == "ai":
            flash(request, "AI works. " + explain.test_provider(db)[:300], "success")
        elif what == "telegram":
            store.set_(db, "telegram_bot_username", "")
            flash(request, f"Telegram bot @{telegram.bot_username(db)} works.", "success")
        elif what == "email":
            notify.send_email(db, user.email, "[IT-BB] Test e-mail",
                              "E-mail sending from IT-BB works.\n")
            flash(request, f"Test e-mail sent to {user.email}.", "success")
        else:
            raise HTTPException(404, "Unknown test")
    except (explain.AIError, telegram.TelegramError, notify.NotifyError) as exc:
        flash(request, f"Test failed: {exc}", "error")
    anchor = {"ai": "ai", "telegram": "telegram", "email": "email"}[what]
    return redirect(f"/admin/settings#{anchor}")
