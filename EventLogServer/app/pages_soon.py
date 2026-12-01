"""Temporary pages for menu items that are built in later phases.
Each route is removed from here when its real page is added."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from .models import User
from .security import page_admin, page_any, page_user
from .web import ADMIN_NAV, USER_NAV, render

router = APIRouter(include_in_schema=False)

PLANNED = {
    "/overview": "Summary cards, events over time, top problem devices and latest critical events.",
    "/devices": "Your devices, + Add device (Windows or Linux), enrollment tokens and setup steps.",
    "/logs": "All logs from all your devices with filters, possible cause / solution and CSV export.",
    "/alerts": "Critical and Error alerts, acknowledge / resolve, Telegram and e-mail notifications.",
    "/reports": "Reports per period and device, print to PDF or download CSV.",
    "/account": "Profile, change password and alert channels (Telegram, e-mail).",
    "/admin": "Server CPU, memory, disk, database size, uptime and system alerts.",
    "/admin/agents": "All agents with owner and key pointer: revoke, rotate key, delete.",
    "/admin/users": "All users: disable / enable, reset password, delete.",
    "/admin/traffic": "Requests and events per minute, uploads per agent, failed logins, invalid keys.",
    "/admin/settings": "AI provider, Telegram bot, e-mail (SMTP), retention and limits.",
    "/admin/reports": "System reports: users, agents, traffic and system alerts.",
}
TITLES = {url: label for url, label, _ in USER_NAV + ADMIN_NAV}
TITLES["/account"] = "My Account"


def _make(url: str, dep):
    def page(request: Request, user: User = Depends(dep)):
        return render(request, "app/soon.html", user, title=TITLES[url], planned=PLANNED[url])
    page.__name__ = "soon_" + url.strip("/").replace("/", "_")
    router.add_api_route(url, page, methods=["GET"])


for _url in PLANNED:
    _make(_url, page_any if _url == "/account" else page_admin if _url.startswith("/admin") else page_user)
