"""Server command line (run on the server itself).

The administrator account can only be created here - the website sign-up
page creates normal users only.

  python manage.py create-admin admin --email admin@example.com
  python manage.py create-user ali --email ali@example.com
  python manage.py reset-password USERNAME
  python manage.py list-users
  python manage.py list-agents
  python manage.py revoke-agent AGENT_ID
  python manage.py purge [--days 90]      delete events older than the retention period
  python manage.py setting KEY [VALUE]    show / change an admin setting (secrets are asked for)
  python manage.py telegram-webhook [--remove]   use a webhook for the Telegram bot (AWS)
"""

from __future__ import annotations

import argparse
import getpass
import re
import sys
from datetime import timedelta

from sqlalchemy import delete, func, select

from app import config
from app.db import SessionLocal, init_db
from app.models import Agent, Event, User, utcnow
from app.security import hash_password, password_problem

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _ask_password(a, username: str) -> str:
    pw = a.password or getpass.getpass("Password: ")
    problem = password_problem(pw, username)
    if problem:
        sys.exit(problem)
    if not a.password and pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match")
    return pw


def _create(a, db, role: str):
    if not USERNAME_RE.match(a.username):
        sys.exit("Username: 3-32 characters, letters, numbers, _ . -")
    if db.scalar(select(User).where(func.lower(User.username) == a.username.lower())):
        sys.exit(f"User '{a.username}' already exists")
    email = (a.email or f"{a.username}@localhost").strip().lower()
    if db.scalar(select(User).where(User.email == email)):
        sys.exit(f"E-mail '{email}' is already used")
    pw = _ask_password(a, a.username)
    db.add(User(username=a.username, email=email, full_name=a.name or a.username,
                password_hash=hash_password(pw), role=role))
    db.commit()
    print(f"Created {role} '{a.username}'")


def create_admin(a, db):
    _create(a, db, "admin")


def create_user(a, db):
    _create(a, db, "user")


def reset_password(a, db):
    u = db.scalar(select(User).where(User.username == a.username))
    if not u:
        sys.exit("No such user")
    u.password_hash = hash_password(_ask_password(a, u.username))
    u.password_changed_at = utcnow()           # logs out existing sessions
    u.failed_logins, u.locked_until = 0, None
    db.commit()
    print(f"Password changed for '{u.username}'")


def list_users(a, db):
    for u in db.scalars(select(User).order_by(User.role, User.username)):
        n = db.scalar(select(func.count()).select_from(Agent).where(Agent.owner_id == u.id))
        print(f"{u.username:<20} {u.role:<6} {u.email:<30} devices {n:<3} "
              f"{'active' if u.is_active else 'DISABLED'}  last login {u.last_login or '-'}")


def list_agents(a, db):
    for ag in db.scalars(select(Agent).order_by(Agent.owner_id, Agent.name)):
        print(f"{ag.id}  {ag.key_pointer or '-':<10} owner {ag.owner.username:<14} {ag.name[:20]:<20} "
              f"{ag.status:<8} {ag.hostname[:18]:<18} events {ag.events_received:<7} "
              f"last seen {ag.last_seen or '-'}{'  [REVOKED]' if ag.revoked else ''}")


def revoke_agent(a, db):
    ag = db.get(Agent, a.agent_id)
    if not ag:
        sys.exit("No such agent")
    ag.revoked = True
    db.commit()
    print(f"Agent {ag.id} revoked - its key no longer works")


def purge(a, db):
    days = a.days or config.RETENTION_DAYS
    cutoff = utcnow() - timedelta(days=days)
    n = db.execute(delete(Event).where(Event.timestamp < cutoff)).rowcount
    db.commit()
    print(f"Deleted {n} events older than {days} days")


def setting(a, db):
    from app import store
    if a.key not in store.DEFAULTS:
        sys.exit("Unknown setting. Known: " + ", ".join(store.DEFAULTS))
    secret = store.DEFAULTS[a.key][1]
    if a.value is None and not secret:
        print(f"{a.key} = {store.get(db, a.key)!r}")
        return
    value = a.value if a.value is not None else getpass.getpass(f"{a.key} (hidden): ")
    store.set_(db, a.key, value)
    if a.key == "telegram_bot_token":        # new bot: forget the old name and position
        store.set_(db, "telegram_bot_username", "")
        store.set_(db, "telegram_update_offset", "0")
    db.commit()
    print(f"{a.key} saved" + (" (encrypted)" if secret else ""))


def telegram_webhook(a, db):
    from app import telegram
    try:
        if a.remove:
            telegram.call(telegram.token(db), "deleteWebhook")
            print("Webhook removed. Set ELS_TELEGRAM_MODE=polling to read messages by polling.")
        else:
            url = telegram.set_webhook(db)
            print(f"Telegram now sends bot messages to {url}")
            print("Set ELS_TELEGRAM_MODE=webhook on this server so it stops polling.")
    except telegram.TelegramError as exc:
        sys.exit(str(exc))


def main():
    p = argparse.ArgumentParser(description="Event Log Server admin tool")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn in (("create-admin", create_admin), ("create-user", create_user)):
        s = sub.add_parser(name)
        s.add_argument("username")
        s.add_argument("--email", default="")
        s.add_argument("--name", default="", help="full name")
        s.add_argument("--password", help="(avoid on shared machines; prompts if omitted)")
        s.set_defaults(fn=fn)
    s = sub.add_parser("reset-password"); s.add_argument("username")
    s.add_argument("--password"); s.set_defaults(fn=reset_password)
    sub.add_parser("list-users").set_defaults(fn=list_users)
    sub.add_parser("list-agents").set_defaults(fn=list_agents)
    s = sub.add_parser("revoke-agent"); s.add_argument("agent_id"); s.set_defaults(fn=revoke_agent)
    s = sub.add_parser("purge"); s.add_argument("--days", type=int); s.set_defaults(fn=purge)
    s = sub.add_parser("setting"); s.add_argument("key"); s.add_argument("value", nargs="?")
    s.set_defaults(fn=setting)
    s = sub.add_parser("telegram-webhook"); s.add_argument("--remove", action="store_true")
    s.set_defaults(fn=telegram_webhook)
    a = p.parse_args()

    init_db()
    with SessionLocal() as db:
        a.fn(a, db)


if __name__ == "__main__":
    main()
