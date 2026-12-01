"""Admin command line for the server.

  python manage.py create-user admin --role admin
  python manage.py create-token --label "Lab PCs" --uses 10 --days 7
  python manage.py list-tokens | revoke-token ID
  python manage.py list-agents | revoke-agent AGENT_ID
  python manage.py purge [--days 90]      delete events older than the retention period
"""

from __future__ import annotations

import argparse
import getpass
import sys
from datetime import timedelta

from sqlalchemy import delete, select

from app import config
from app.db import SessionLocal, init_db
from app.models import Agent, EnrollmentToken, Event, User, utcnow
from app.security import hash_password, new_enrollment_token, sha256


def create_user(a, db):
    if db.scalar(select(User).where(User.username == a.username)):
        sys.exit(f"User '{a.username}' already exists")
    pw = a.password or getpass.getpass("Password: ")
    if len(pw) < 8:
        sys.exit("Password must be at least 8 characters")
    if not a.password and pw != getpass.getpass("Repeat password: "):
        sys.exit("Passwords do not match")
    db.add(User(username=a.username, password_hash=hash_password(pw), role=a.role))
    db.commit()
    print(f"Created {a.role} user '{a.username}'")


def create_token(a, db):
    token = new_enrollment_token()
    expires = utcnow() + timedelta(days=a.days) if a.days else None
    db.add(EnrollmentToken(token_hash=sha256(token), label=a.label, max_uses=a.uses,
                           expires_at=expires))
    db.commit()
    print("Enrollment token (shown only once - copy it now):\n")
    print(f"    {token}\n")
    print(f"Uses: {'unlimited' if a.uses == 0 else a.uses}   "
          f"Expires: {expires:%Y-%m-%d %H:%M} UTC" if expires else
          f"Uses: {'unlimited' if a.uses == 0 else a.uses}   Expires: never")


def list_tokens(a, db):
    for t in db.scalars(select(EnrollmentToken).order_by(EnrollmentToken.id)):
        state = "usable" if t.usable() else ("revoked" if t.revoked else "expired/used up")
        print(f"#{t.id:<4} {t.label[:30]:<30} uses {t.uses}/{t.max_uses or 'unlimited'}  "
              f"expires {t.expires_at or 'never'}  [{state}]")


def revoke_token(a, db):
    t = db.get(EnrollmentToken, a.id)
    if not t:
        sys.exit("No such token")
    t.revoked = True
    db.commit()
    print(f"Token #{a.id} revoked")


def list_agents(a, db):
    for ag in db.scalars(select(Agent).order_by(Agent.hostname)):
        print(f"{ag.id}  key {ag.key_pointer}_...  {ag.hostname:<20} {ag.platform:<8} {ag.ip_address:<16} {ag.mac_address:<18} "
              f"events {ag.events_received:<7} last seen {ag.last_seen or '-'}"
              f"{'  [REVOKED]' if ag.revoked else ''}")


def revoke_agent(a, db):
    ag = db.get(Agent, a.agent_id)
    if not ag:
        sys.exit("No such agent")
    ag.revoked = True
    db.commit()
    print(f"Agent {ag.hostname} revoked - its key no longer works")


def purge(a, db):
    days = a.days or config.RETENTION_DAYS
    cutoff = utcnow() - timedelta(days=days)
    n = db.execute(delete(Event).where(Event.timestamp < cutoff)).rowcount
    db.commit()
    print(f"Deleted {n} events older than {days} days")


def main():
    p = argparse.ArgumentParser(description="Event Log Server admin tool")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("create-user"); s.add_argument("username")
    s.add_argument("--role", choices=["admin", "viewer"], default="viewer")
    s.add_argument("--password", help="(avoid on shared machines; prompts if omitted)")
    s.set_defaults(fn=create_user)
    s = sub.add_parser("create-token"); s.add_argument("--label", default="")
    s.add_argument("--uses", type=int, default=1, help="0 = unlimited")
    s.add_argument("--days", type=int, default=7, help="0 = never expires")
    s.set_defaults(fn=create_token)
    sub.add_parser("list-tokens").set_defaults(fn=list_tokens)
    s = sub.add_parser("revoke-token"); s.add_argument("id", type=int); s.set_defaults(fn=revoke_token)
    sub.add_parser("list-agents").set_defaults(fn=list_agents)
    s = sub.add_parser("revoke-agent"); s.add_argument("agent_id"); s.set_defaults(fn=revoke_agent)
    s = sub.add_parser("purge"); s.add_argument("--days", type=int); s.set_defaults(fn=purge)
    a = p.parse_args()

    init_db()
    with SessionLocal() as db:
        a.fn(a, db)


if __name__ == "__main__":
    main()
