"""Telegram bot: sending alerts and connecting a user's Telegram chat.

Connecting: on My Account the user clicks "Connect Telegram" and opens
    https://t.me/<bot>?start=<one-time code>
Telegram then sends "/start <code>" to the bot; the server matches the code
(valid 15 minutes, works once) and stores that chat id for the user.

The server reads those messages either by polling (local PC) or through a
webhook (public HTTPS server, e.g. AWS) - see config.TELEGRAM_MODE.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import json
import logging
import secrets
import threading
import urllib.error
import urllib.request
from datetime import timedelta
from typing import Any, Optional

from fastapi import APIRouter, Header, HTTPException, Request
from sqlalchemy import select
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from . import config, store
from .db import SessionLocal
from .models import User, utcnow

log = logging.getLogger("uvicorn.error")
router = APIRouter(include_in_schema=False)


class TelegramError(Exception):
    """temporary=True: a network or Telegram fault, so the same call may work a moment later."""

    def __init__(self, message: str, temporary: bool = False):
        super().__init__(message)
        self.temporary = temporary


def call(token: str, method: str, payload: Optional[dict] = None, timeout: float = 15) -> Any:
    """Call a Telegram Bot API method and return its 'result'."""
    req = urllib.request.Request(f"{config.TELEGRAM_API}/bot{token}/{method}",
                                 data=json.dumps(payload or {}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read())
    except urllib.error.HTTPError as exc:
        try:
            data = json.loads(exc.read())
        except ValueError:
            raise TelegramError(f"Telegram answered HTTP {exc.code}", temporary=exc.code >= 500)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TelegramError(f"Cannot reach Telegram: {getattr(exc, 'reason', exc)}", temporary=True)
    except ValueError:
        raise TelegramError("Telegram sent an invalid answer")
    if not data.get("ok"):
        desc, code = data.get("description", "unknown error"), data.get("error_code") or 0
        if code == 401:
            desc = "the bot token is wrong"
        raise TelegramError(f"Telegram: {desc}", temporary=code == 429 or code >= 500)
    return data.get("result")


def token(db: Session) -> str:
    t = store.get(db, "telegram_bot_token")
    if not t:
        raise TelegramError("The Telegram bot is not set up yet (administrator: Settings)")
    return t


def bot_username(db: Session) -> str:
    """The bot's @username (asked from Telegram once, then remembered)."""
    name = store.get(db, "telegram_bot_username")
    if not name:
        name = call(token(db), "getMe").get("username", "")
        store.set_(db, "telegram_bot_username", name)
        db.commit()
    return name


def send(db: Session, chat_id: str, text_html: str) -> None:
    call(token(db), "sendMessage", {"chat_id": chat_id, "text": text_html[:4000],
                                    "parse_mode": "HTML", "disable_web_page_preview": True})


# ------------------------------------------------------------- connecting
def new_link(db: Session, user: User) -> str:
    """One-time link that connects the user's Telegram chat (valid 15 min)."""
    name = bot_username(db)
    user.telegram_link_code = secrets.token_urlsafe(12)          # 16 chars, A-Z a-z 0-9 _ -
    user.telegram_link_expires = utcnow() + timedelta(minutes=config.TELEGRAM_LINK_MINUTES)
    db.commit()
    return f"https://t.me/{name}?start={user.telegram_link_code}"


def _reply(db: Session, chat_id: int, text: str) -> None:
    try:
        send(db, str(chat_id), text)
    except TelegramError as exc:
        log.warning("telegram reply failed: %s", exc)


def handle_update(db: Session, update: dict) -> None:
    msg = update.get("message") or {}
    chat = msg.get("chat") or {}
    text = (msg.get("text") or "").strip()
    if chat.get("type") != "private" or "id" not in chat or not text.startswith("/"):
        return
    chat_id = chat["id"]
    parts = text.split(maxsplit=1)
    command = parts[0].split("@")[0].lower()
    arg = parts[1].strip() if len(parts) > 1 else ""

    if command == "/start" and arg:
        user = db.scalar(select(User).where(User.telegram_link_code == arg[:32]))
        if (user is None or not user.is_active or not user.telegram_link_expires
                or user.telegram_link_expires < utcnow()):
            _reply(db, chat_id, "This link is invalid or has expired.\nOpen <b>My Account</b> on the "
                                "IT-BB website and click <b>Connect Telegram</b> again.")
            return
        user.telegram_chat_id = str(chat_id)
        user.telegram_link_code, user.telegram_link_expires = "", None
        user.notify_telegram = True
        db.commit()
        _reply(db, chat_id, f"✅ Connected to IT-BB as <b>{html.escape(user.username)}</b>.\n"
                            "You will get your alerts here. Send /stop to disconnect.")
    elif command == "/stop":
        users = list(db.scalars(select(User).where(User.telegram_chat_id == str(chat_id))))
        for u in users:
            u.telegram_chat_id = ""
        db.commit()
        _reply(db, chat_id, "Disconnected. You will not get IT-BB alerts here any more."
               if users else "This chat is not connected to IT-BB.")
    else:
        _reply(db, chat_id, "Hi! I send alerts from the <b>IT-BB</b> (IT BlackBox) system.\n"
                            "To connect, open <b>My Account</b> on the website and click "
                            "<b>Connect Telegram</b>.")


# ---------------------------------------------------------------- polling
class Poller:
    """Reads bot messages with long polling (getUpdates) in a background thread."""

    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="els-telegram", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def poll_once(self, wait: int = 25) -> int:
        with SessionLocal() as db:
            tok = store.get(db, "telegram_bot_token")
            if not tok:
                return -1
            offset = store.get_int(db, "telegram_update_offset")
            updates = call(tok, "getUpdates", {"offset": offset, "timeout": wait,
                                               "allowed_updates": ["message"]}, timeout=wait + 10)
            for u in updates:
                try:
                    handle_update(db, u)
                except Exception:
                    db.rollback()
                    log.exception("telegram update failed")
                store.set_(db, "telegram_update_offset", str(u["update_id"] + 1))
                db.commit()
            return len(updates)

    def _run(self) -> None:
        self._stop.wait(3)
        while not self._stop.is_set():
            try:
                if self.poll_once() < 0:
                    self._stop.wait(20)          # no bot token yet
            except TelegramError as exc:
                log.warning("telegram polling: %s", exc)
                self._stop.wait(30)
            except Exception:
                log.exception("telegram polling failed")
                self._stop.wait(30)


# ---------------------------------------------------------------- webhook
def webhook_secret() -> str:
    return hashlib.sha256(("els-telegram-webhook:" + config.SECRET_KEY).encode()).hexdigest()[:48]


def set_webhook(db: Session) -> str:
    url = config.PUBLIC_URL + "/api/v1/telegram/webhook"
    if not url.startswith("https://"):
        raise TelegramError("Telegram webhooks need a public https:// address (set ELS_PUBLIC_URL)")
    call(token(db), "setWebhook", {"url": url, "secret_token": webhook_secret(),
                                   "allowed_updates": ["message"]})
    return url


@router.post("/api/v1/telegram/webhook")
async def webhook(request: Request,
                  secret: str = Header(default="", alias="X-Telegram-Bot-Api-Secret-Token")):
    if not hmac.compare_digest(secret, webhook_secret()):
        raise HTTPException(403, "Forbidden")
    try:
        update = json.loads(await request.body())
    except ValueError:
        raise HTTPException(400, "Bad request")
    await run_in_threadpool(_handle_in_thread, update)     # DB + reply must not block the loop
    return {"ok": True}


def _handle_in_thread(update: dict) -> None:
    with SessionLocal() as db:
        handle_update(db, update)
