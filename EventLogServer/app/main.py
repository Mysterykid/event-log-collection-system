"""FastAPI application entry point.

Run locally:   .venv\\Scripts\\python -m uvicorn app.main:app --reload --port 8000
Website:       http://127.0.0.1:8000
API docs:      http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.exception_handlers import (http_exception_handler,
                                        request_validation_exception_handler)
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from . import __version__, config
from . import telegram
from .api_agents import router as agent_router
from .api_overview import router as overview_router
from .api_read import router as read_router
from .db import SessionLocal, init_db
from .gzip_request import GzipRequestMiddleware
from .jobs import JobRunner
from .pages_account import router as account_router
from .pages_admin import router as admin_router
from .pages_alerts import router as alerts_router
from .pages_devices import router as devices_router
from .pages_download import router as download_router
from .pages_logs import router as logs_router
from .pages_public import router as public_router
from .pages_reports import router as reports_router
from .security import LoginRequired, session_user
from .traffic import TrafficLog
from .web import SecurityHeaders, redirect, render

log = logging.getLogger("uvicorn.error")

SESSION_HOURS = 12


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if config.SECRET_KEY_FROM_FILE:
        log.warning("ELS_SECRET_KEY is not set - using data/secret.key (fine for development).")
    jobs = JobRunner()
    poller = telegram.Poller()
    if config.RUN_JOBS:
        jobs.start()
        if config.TELEGRAM_MODE == "polling":
            poller.start()
    yield
    if config.RUN_JOBS:
        jobs.stop()
        poller.stop()


app = FastAPI(title="IT-BB Event Log Collection Server", version=__version__, lifespan=lifespan)
app.add_middleware(GzipRequestMiddleware, max_bytes=config.MAX_BODY_BYTES)
app.add_middleware(SessionMiddleware, secret_key=config.SECRET_KEY, session_cookie="els_session",
                   max_age=SESSION_HOURS * 3600, same_site="lax", https_only=config.COOKIE_SECURE)
app.add_middleware(SecurityHeaders)
app.add_middleware(TrafficLog)          # outermost: sees the compressed upload size
app.mount("/static", StaticFiles(directory=str(config.BASE_DIR / "static")), name="static")

app.include_router(agent_router)
app.include_router(read_router)
app.include_router(overview_router)
app.include_router(public_router)
app.include_router(devices_router)
app.include_router(download_router)
app.include_router(logs_router)
app.include_router(alerts_router)
app.include_router(account_router)
app.include_router(telegram.router)
app.include_router(admin_router)
app.include_router(reports_router)


@app.get("/api/v1/health", tags=["system"])
def health():
    """Used by agents ('Test connection') and by AWS health checks."""
    return {"status": "ok", "version": __version__}


# ------------------------------------------------------------- error handling
def _wants_html(request: Request) -> bool:
    return (not request.url.path.startswith(("/api", "/static")) and
            "text/html" in request.headers.get("accept", ""))


@app.exception_handler(LoginRequired)
async def login_required(request: Request, exc: LoginRequired):
    return redirect(f"/login?next={exc.next_url}")


@app.exception_handler(StarletteHTTPException)
async def http_error(request: Request, exc: StarletteHTTPException):
    if not _wants_html(request):
        return await http_exception_handler(request, exc)
    with SessionLocal() as db:
        user = session_user(request, db)
        titles = {403: "Access denied", 404: "Page not found", 405: "Not allowed"}
        return render(request, "error.html", user, status_code=exc.status_code,
                      code=exc.status_code, title=titles.get(exc.status_code, "Something went wrong"),
                      detail=exc.detail if exc.status_code != 404 else
                      "The page you are looking for does not exist.")


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    if not _wants_html(request):
        return await request_validation_exception_handler(request, exc)
    with SessionLocal() as db:
        return render(request, "error.html", session_user(request, db), status_code=400, code=400,
                      title="Invalid request", detail="Some of the submitted values are not valid.")
