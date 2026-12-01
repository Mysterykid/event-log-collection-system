"""Shared helpers for the server-rendered website (Jinja2 templates)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import __version__, config
from .models import User
from .security import csrf_token

templates = Jinja2Templates(directory=str(config.BASE_DIR / "templates"))

# sidebar menus by role: (url, label, icon)
USER_NAV = [
    ("/overview", "Overview", "grid"),
    ("/devices", "Devices", "monitor"),
    ("/logs", "Log Explorer", "list"),
    ("/alerts", "Alerts", "bell"),
    ("/reports", "Reports", "file"),
]
ADMIN_NAV = [
    ("/admin", "System Dashboard", "activity"),
    ("/admin/agents", "Agents & Keys", "key"),
    ("/admin/users", "Users", "users"),
    ("/admin/traffic", "Traffic Monitor", "wave"),
    ("/admin/settings", "Settings", "settings"),
    ("/admin/reports", "Reports", "file"),
]


def home_for(user: User) -> str:
    return "/admin" if user.is_admin else "/overview"


def iso_utc(dt: Optional[datetime]) -> str:
    """Times are stored as naive UTC; the browser converts them to local time."""
    return dt.replace(tzinfo=timezone.utc).isoformat() if dt else ""


def duration(seconds: int) -> str:
    seconds = int(seconds or 0)
    d, h, m = seconds // 86400, seconds % 86400 // 3600, seconds % 3600 // 60
    return f"{d} d {h} h" if d else f"{h} h {m} min" if h else f"{m} min"


templates.env.filters["iso"] = iso_utc
templates.env.filters["duration"] = duration
def _asset_version() -> str:
    """Version string added to CSS/JS links (?v=...). It includes the newest file
    time under static/, so browsers fetch the new files after any change."""
    static = Path(__file__).resolve().parent.parent / "static"
    newest = max((f.stat().st_mtime for f in static.rglob("*") if f.is_file()), default=0)
    return f"{__version__}.{int(newest)}"


templates.env.globals["app_version"] = __version__
templates.env.globals.update(brand=config.BRAND, brand_long=config.BRAND_LONG, product=config.PRODUCT)
templates.env.globals["asset_version"] = _asset_version()


def flash(request: Request, message: str, kind: str = "info") -> None:
    request.session.setdefault("flash", []).append([kind, message])


def render(request: Request, name: str, user: Optional[User] = None, status_code: int = 200,
           **ctx: Any) -> HTMLResponse:
    messages = request.session.pop("flash", []) if "flash" in request.session else []
    nav = (ADMIN_NAV if user.is_admin else USER_NAV) if user else []
    badges = {}
    if user and not user.is_admin and name.startswith("app/"):
        badges["/alerts"] = new_alert_count(user.id)
    return templates.TemplateResponse(request, name, {
        "user": user, "nav": nav, "badges": badges, "path": request.url.path, "messages": messages,
        "csrf": csrf_token(request), **ctx}, status_code=status_code)


def new_alert_count(user_id: int) -> int:
    """Number shown next to "Alerts" in the menu."""
    from sqlalchemy import func, select
    from .db import SessionLocal
    from .models import Alert
    with SessionLocal() as db:
        return db.scalar(select(func.count()).select_from(Alert).where(
            Alert.owner_id == user_id, Alert.status == "new")) or 0


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def safe_next(url: Optional[str]) -> str:
    """Only allow redirects to pages on this site (blocks open-redirect tricks)."""
    if url and url.startswith("/") and not url.startswith("//") and "\\" not in url:
        return url
    return ""


class SecurityHeaders:
    """Adds browser security headers to every website response."""

    CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
           "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; "
           "form-action 'self'")

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path = scope.get("path", "")
        docs = path.startswith(("/docs", "/redoc", "/openapi"))

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers += [(b"x-content-type-options", b"nosniff"),
                            (b"referrer-policy", b"same-origin")]
                if not docs:          # Swagger UI loads its files from a CDN
                    headers += [(b"x-frame-options", b"DENY"),
                                (b"content-security-policy", self.CSP.encode())]
                if not path.startswith(("/static", "/api")):
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_wrapper)
