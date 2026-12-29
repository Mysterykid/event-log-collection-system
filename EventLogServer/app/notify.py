"""Sending alert notifications by Telegram and e-mail.

Which alerts go where is chosen by each user on My Account:
  * Telegram: on/off + which levels (default: Critical)
  * E-mail:   on/off + which levels (default: Critical and Error)
  * Device offline / back online: on/off (sent on both channels)
At most config.NOTIFY_PER_HOUR messages per user and channel are sent per
hour; the rest are skipped (the alerts are still on the Alerts page).
A Telegram message that fails because of a network fault is tried again.
The result of every message is written to the notification log.
"""

from __future__ import annotations

import html
import logging
import smtplib
import ssl
import time
from datetime import timedelta
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from typing import Iterable, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import config, store, telegram
from .db import SessionLocal
from .models import Agent, Alert, NotificationLog, User, utcnow

log = logging.getLogger("uvicorn.error")
TELEGRAM_RETRY_WAITS = (2, 5)          # seconds before the 2nd and 3rd try
LEVEL_ICON = {"Critical": "🔴", "Error": "🟠", "Warning": "🟡", "Information": "🔵"}


class NotifyError(Exception):
    """A problem the user/admin should see (not set up, wrong password, ...)."""


def _one_line(s: str, limit: int) -> str:
    return " ".join((s or "").split())[:limit]


# ------------------------------------------------------------------ e-mail
def email_ready(db: Session) -> bool:
    return bool(store.get(db, "smtp_host") and (store.get(db, "smtp_from") or store.get(db, "smtp_user")))


def send_email(db: Session, to: str, subject: str, text: str, html_body: Optional[str] = None) -> None:
    host = store.get(db, "smtp_host")
    if not email_ready(db):
        raise NotifyError("E-mail (SMTP) is not set up yet (administrator: Settings)")
    user, password = store.get(db, "smtp_user"), store.get(db, "smtp_password")
    mode = store.get(db, "smtp_tls")
    msg = EmailMessage()
    msg["From"] = store.get(db, "smtp_from") or user
    msg["To"] = to
    msg["Subject"] = _one_line(subject, 200)          # no line breaks -> no header injection
    msg["Date"] = formatdate()
    msg["Message-ID"] = make_msgid(domain="itbb")
    msg.set_content(text)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    try:
        ctx = ssl.create_default_context()
        if mode == "ssl":
            server = smtplib.SMTP_SSL(host, store.get_int(db, "smtp_port"), timeout=20, context=ctx)
        else:
            server = smtplib.SMTP(host, store.get_int(db, "smtp_port"), timeout=20)
        with server:
            if mode == "starttls":
                server.starttls(context=ctx)
            if user:
                try:
                    server.login(user, password)
                except smtplib.SMTPServerDisconnected:
                    # Gmail answers a wrong password with 535 and then hangs up while
                    # smtplib tries the next login method
                    raise smtplib.SMTPAuthenticationError(535, b"closed during login")
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError:
        raise NotifyError("E-mail server rejected the username or password "
                          "(Gmail: use your full address and an App Password)")
    except smtplib.SMTPServerDisconnected as exc:
        port = store.get_int(db, "smtp_port")
        if port == 465 and mode != "ssl":
            raise NotifyError("E-mail could not be sent: port 465 needs Encryption: SSL")
        if port == 587 and mode == "ssl":
            raise NotifyError("E-mail could not be sent: port 587 needs Encryption: STARTTLS")
        raise NotifyError(f"E-mail could not be sent: {exc}")
    except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
        raise NotifyError(f"E-mail could not be sent: {exc}")


# ---------------------------------------------------------------- messages
def _alert_texts(a: Alert, agent: Agent) -> dict:
    url = f"{config.PUBLIC_URL}/alerts?id={a.id}"
    when = a.last_seen.strftime("%Y-%m-%d %H:%M UTC")
    if a.kind == "offline":
        back = a.status == "resolved"
        head = f"{agent.name} is back online" if back else f"{agent.name} is offline"
        line = ("The agent is sending again." if back else
                f"No contact from the agent since {a.first_seen.strftime('%Y-%m-%d %H:%M UTC')}.")
        icon = "🟢" if back else "⚪"
        return {
            "subject": f"[IT-BB] {head}",
            "text": f"{head}\n\n{line}\nDevice ID: {agent.id}\n\nOpen: {url}\n",
            "telegram": f"{icon} <b>{html.escape(head)}</b>\n{html.escape(line)}\n"
                        f'<a href="{html.escape(url)}">Open in IT-BB</a>',
        }
    repeat = f"Repeated {a.count} times since {a.first_seen.strftime('%Y-%m-%d %H:%M UTC')}." if a.count > 1 else ""
    title = _one_line(a.title, 300)
    return {
        "subject": f"[IT-BB] {a.level} on {agent.name}: {_one_line(a.title, 90)}",
        "text": (f"{a.level} alert on {agent.name} ({agent.hostname or agent.id})\n\n{title}\n"
                 f"Time: {when}\n" + (f"{repeat}\n" if repeat else "") + f"\nOpen the alert: {url}\n"),
        "telegram": (f"{LEVEL_ICON.get(a.level, '')} <b>{a.level}</b> on <b>{html.escape(agent.name)}</b>\n"
                     f"{html.escape(title)}\n<i>{when}</i>"
                     + (f"\n{html.escape(repeat)}" if repeat else "")
                     + f'\n<a href="{html.escape(url)}">Open alert</a>'),
    }


def _over_limit(db: Session, user: User, channel: str) -> bool:
    sent = db.scalar(select(func.count()).select_from(NotificationLog).where(
        NotificationLog.user_id == user.id, NotificationLog.channel == channel,
        NotificationLog.ok.is_(True), NotificationLog.sent_at >= utcnow() - timedelta(hours=1)))
    return sent >= config.NOTIFY_PER_HOUR


def _send_telegram(db: Session, chat_id: str, text: str) -> None:
    """Send an alert, trying again after a temporary fault. If only Telegram's answer
    was lost, the message can arrive twice; that is better than losing an alert."""
    for wait in (*TELEGRAM_RETRY_WAITS, None):
        try:
            return telegram.send(db, chat_id, text)
        except telegram.TelegramError as exc:
            if wait is None or not exc.temporary:
                raise
            log.warning("telegram message failed, trying again in %s s: %s", wait, exc)
            time.sleep(wait)


def _deliver(db: Session, user: User, channel: str, texts: dict, alert_id: Optional[int]) -> bool:
    entry = NotificationLog(user_id=user.id, alert_id=alert_id, channel=channel,
                            subject=texts["subject"][:300])
    try:
        if _over_limit(db, user, channel):
            raise NotifyError(f"Skipped: more than {config.NOTIFY_PER_HOUR} messages in the last hour")
        if channel == "telegram":
            _send_telegram(db, user.telegram_chat_id, texts["telegram"])
        else:
            send_email(db, user.email, texts["subject"], texts["text"])
    except (NotifyError, telegram.TelegramError) as exc:
        entry.ok, entry.error = False, str(exc)[:500]
    db.add(entry)
    db.commit()
    return entry.ok


def channels_for(user: User, a: Alert) -> list:
    out = []
    if a.kind == "offline":
        if not user.notify_offline:
            return out
        wants_tg = wants_mail = True
    else:
        wants_tg = a.level in (user.telegram_levels or [])
        wants_mail = a.level in (user.email_levels or [])
    if user.notify_telegram and user.telegram_chat_id and wants_tg:
        out.append("telegram")
    if user.notify_email and user.email and wants_mail:
        out.append("email")
    return out


def send_alerts(alert_ids: Iterable[int]) -> None:
    """Notify the owners of these alerts. Runs after the upload response was
    sent (FastAPI background task) or in the job thread, never in a request."""
    ids = list(alert_ids)
    if not ids:
        return
    with SessionLocal() as db:
        for alert_id in ids:
            a = db.get(Alert, alert_id)
            if a is None:
                continue
            user, agent = db.get(User, a.owner_id), db.get(Agent, a.agent_id)
            if user is None or agent is None or not user.is_active:
                continue
            channels = channels_for(user, a)
            if not channels:
                continue
            texts = _alert_texts(a, agent)
            for ch in channels:
                try:
                    _deliver(db, user, ch, texts, a.id)
                except Exception:                    # a broken channel must not stop the others
                    db.rollback()
                    log.exception("notification %s for alert %s failed", ch, a.id)


def send_test(db: Session, user: User, channel: str) -> None:
    """'Send test message' button on My Account. Raises NotifyError on failure."""
    texts = {"subject": "[IT-BB] Test message",
             "text": f"Hello {user.full_name or user.username},\n\nThis is a test message from IT-BB. "
                     "Alerts will arrive like this.\n",
             "telegram": "✅ <b>Test message</b> from IT-BB. Alerts will arrive like this."}
    if channel == "telegram" and not user.telegram_chat_id:
        raise NotifyError("Connect Telegram first")
    if channel not in ("telegram", "email"):
        raise NotifyError("Unknown channel")
    entry = NotificationLog(user_id=user.id, channel=channel, subject=texts["subject"])
    try:
        if channel == "telegram":
            telegram.send(db, user.telegram_chat_id, texts["telegram"])
        else:
            send_email(db, user.email, texts["subject"], texts["text"])
    except telegram.TelegramError as exc:
        entry.ok, entry.error = False, str(exc)[:500]
    except NotifyError as exc:
        entry.ok, entry.error = False, str(exc)[:500]
    db.add(entry)
    db.commit()
    if not entry.ok:
        raise NotifyError(entry.error)


# ------------------------------------------------------------ system alerts
def send_system(alert_ids: Iterable[int]) -> None:
    """Send new system alerts to every active admin on their own channels."""
    from .models import SystemAlert
    ids = list(alert_ids)
    if not ids:
        return
    with SessionLocal() as db:
        admins = list(db.scalars(select(User).where(User.role == "admin", User.is_active.is_(True))))
        for alert_id in ids:
            a = db.get(SystemAlert, alert_id)
            if a is None:
                continue
            texts = {"subject": f"[IT-BB] System {a.level}: {a.kind}",
                     "text": f"System alert ({a.level})\n\n{a.message}\n\n"
                             f"Open: {config.PUBLIC_URL}/admin\n",
                     "telegram": f"{LEVEL_ICON.get(a.level, '')} <b>System {a.level}</b>\n"
                                 f"{html.escape(a.message)}\n"
                                 f'<a href="{html.escape(config.PUBLIC_URL)}/admin">Open System Dashboard</a>'}
            for admin in admins:
                channels = []
                if admin.notify_telegram and admin.telegram_chat_id:
                    channels.append("telegram")
                if admin.notify_email and admin.email:
                    channels.append("email")
                for ch in channels:
                    try:
                        _deliver(db, admin, ch, texts, None)
                    except Exception:
                        db.rollback()
                        log.exception("system notification %s failed", ch)
