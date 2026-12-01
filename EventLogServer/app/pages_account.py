"""My Account (users and admins): profile, password, alert channels."""

from __future__ import annotations

from datetime import timedelta
from typing import List

from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import notify, store, telegram
from .db import get_db
from .models import LoginAttempt, NotificationLog, User, utcnow
from .pages_public import EMAIL_RE
from .security import (api_user, check_csrf, client_ip, hash_password, login_session,
                       page_any, password_problem, verify_password)
from .web import flash, redirect, render

router = APIRouter(include_in_schema=False)
LEVELS = ("Critical", "Error")
MAX_WRONG_PASSWORD = 5          # wrong "current password" tries per 15 minutes


def _telegram_link(db: Session, user: User) -> str:
    """The pending one-time link, if the user started connecting less than 15 min ago."""
    if user.telegram_link_code and user.telegram_link_expires and user.telegram_link_expires > utcnow():
        name = store.get(db, "telegram_bot_username")
        if name:
            return f"https://t.me/{name}?start={user.telegram_link_code}"
    return ""


@router.get("/account")
def account_page(request: Request, user: User = Depends(page_any), db: Session = Depends(get_db)):
    history = list(db.scalars(select(NotificationLog).where(NotificationLog.user_id == user.id)
                              .order_by(NotificationLog.sent_at.desc()).limit(10)))
    return render(request, "app/account.html", user, title="My Account", history=history,
                  levels=LEVELS, tg_ready=bool(store.get(db, "telegram_bot_token")),
                  tg_link=_telegram_link(db, user), tg_bot=store.get(db, "telegram_bot_username"),
                  mail_ready=notify.email_ready(db))


# ------------------------------------------------------------------ helpers
def _check_current_password(request: Request, db: Session, user: User, password: str) -> str:
    """'' if the current password is right, else the error to show.
    Wrong guesses are limited, so a stolen open session cannot try many passwords."""
    since = utcnow() - timedelta(minutes=15)
    wrong = db.scalar(select(func.count()).select_from(LoginAttempt).where(
        LoginAttempt.username == f"{user.username} (account page)", LoginAttempt.ok.is_(False),
        LoginAttempt.ts >= since))
    if wrong >= MAX_WRONG_PASSWORD:
        return "Too many wrong passwords. Try again in 15 minutes."
    if not verify_password(password, user.password_hash):
        db.add(LoginAttempt(username=f"{user.username} (account page)", ip=client_ip(request), ok=False))
        db.commit()
        return "Your current password is not correct."
    return ""


# ------------------------------------------------------------------ profile
@router.post("/account/profile", dependencies=[Depends(check_csrf)])
def save_profile(request: Request, full_name: str = Form(""), email: str = Form(""),
                 password: str = Form(""), user: User = Depends(page_any),
                 db: Session = Depends(get_db)):
    full_name, email = full_name.strip()[:128], email.strip().lower()[:255]
    if email != user.email:
        # the e-mail address receives alerts, so changing it needs the password
        if not EMAIL_RE.match(email):
            flash(request, "Enter a valid e-mail address.", "error")
            return redirect("/account#profile")
        problem = _check_current_password(request, db, user, password)
        if problem:
            flash(request, problem + " (needed to change the e-mail address)", "error")
            return redirect("/account#profile")
        if db.scalar(select(User.id).where(func.lower(User.email) == email, User.id != user.id)):
            flash(request, "That e-mail address is already used by another account.", "error")
            return redirect("/account#profile")
        user.email = email
    user.full_name = full_name
    db.commit()
    flash(request, "Profile saved.", "success")
    return redirect("/account#profile")


@router.post("/account/password", dependencies=[Depends(check_csrf)])
def change_password(request: Request, current: str = Form(""), new: str = Form(""),
                    confirm: str = Form(""), user: User = Depends(page_any),
                    db: Session = Depends(get_db)):
    problem = _check_current_password(request, db, user, current)
    if not problem:
        if new != confirm:
            problem = "The new passwords do not match."
        elif new == current:
            problem = "The new password must be different from the current one."
        else:
            problem = password_problem(new, user.username)
    if problem:
        flash(request, problem, "error")
        return redirect("/account#password")
    user.password_hash = hash_password(new)
    user.password_changed_at = utcnow()          # signs out every other session
    db.commit()
    login_session(request, user)                 # ...but keeps this one
    flash(request, "Password changed. Other devices where you were logged in are signed out.", "success")
    return redirect("/account#password")


# ------------------------------------------------------------ notifications
def _levels(values: List[str]) -> list:
    return [lvl for lvl in LEVELS if lvl in values]


@router.post("/account/notify/{channel}", dependencies=[Depends(check_csrf)])
def save_channel(channel: str, request: Request, enabled: str = Form(""),
                 levels: List[str] = Form(default=[]), offline: str = Form(""),
                 user: User = Depends(page_any), db: Session = Depends(get_db)):
    if channel == "telegram":
        user.notify_telegram = enabled == "on"
        if not user.is_admin:
            user.telegram_levels = _levels(levels)
    elif channel == "email":
        user.notify_email = enabled == "on"
        if not user.is_admin:
            user.email_levels = _levels(levels)
    elif channel == "offline" and not user.is_admin:
        user.notify_offline = offline == "on"
    else:
        return redirect("/account")
    db.commit()
    flash(request, "Notification settings saved.", "success")
    if (channel in ("telegram", "email") and enabled == "on" and not user.is_admin
            and not _levels(levels)):
        flash(request, "No level is ticked, so no alerts will be sent on this channel.", "warning")
    return redirect("/account#notifications")


@router.post("/account/telegram/connect", dependencies=[Depends(check_csrf)])
def telegram_connect(request: Request, user: User = Depends(page_any), db: Session = Depends(get_db)):
    try:
        telegram.new_link(db, user)
    except telegram.TelegramError as exc:
        flash(request, str(exc), "error")
    return redirect("/account#notifications")


@router.post("/account/telegram/disconnect", dependencies=[Depends(check_csrf)])
def telegram_disconnect(request: Request, user: User = Depends(page_any), db: Session = Depends(get_db)):
    chat = user.telegram_chat_id
    user.telegram_chat_id, user.telegram_link_code, user.telegram_link_expires = "", "", None
    db.commit()
    if chat:
        try:
            telegram.send(db, chat, "Disconnected from EventLog on the website. No more alerts here.")
        except telegram.TelegramError:
            pass
    flash(request, "Telegram disconnected.", "success")
    return redirect("/account#notifications")


@router.post("/account/test/{channel}", dependencies=[Depends(check_csrf)])
def send_test(channel: str, request: Request, user: User = Depends(page_any),
              db: Session = Depends(get_db)):
    try:
        notify.send_test(db, user, channel)
        flash(request, "Test message sent to " + ("your Telegram." if channel == "telegram"
                                                  else user.email + "."), "success")
    except notify.NotifyError as exc:
        flash(request, str(exc), "error")
    return redirect("/account#notifications")


@router.get("/api/v1/me/telegram")
def telegram_status(user: User = Depends(api_user)):
    """Polled by My Account while the user is connecting Telegram."""
    return {"connected": bool(user.telegram_chat_id)}
