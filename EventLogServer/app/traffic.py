"""Records agent API traffic for the admin's Traffic Monitor.

Only request facts are stored (time, path, status, agent ID, IP, size,
number of events, duration) - never log contents. Kept for 7 days.
"""

from __future__ import annotations

import logging
import time

from starlette.concurrency import run_in_threadpool

from . import config
from .db import SessionLocal
from .models import RequestLog

log = logging.getLogger("uvicorn.error")
AGENT_PATHS = ("/api/v1/agents/register", "/api/v1/agents/heartbeat", "/api/v1/logs")


def _client_ip(scope) -> str:
    if config.BEHIND_PROXY:
        for name, value in scope.get("headers", []):
            if name == b"x-forwarded-for":
                return value.decode("latin-1").split(",")[0].strip()[:64]
    client = scope.get("client")
    return client[0] if client else ""


def _save(row: dict) -> None:
    try:
        with SessionLocal() as db:
            db.add(RequestLog(**row))
            db.commit()
    except Exception:                       # traffic stats must never break the API
        log.exception("could not record request")


class TrafficLog:
    """ASGI middleware (outermost, so it sees the compressed request size)."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("path") not in AGENT_PATHS:
            return await self.app(scope, receive, send)
        start = time.perf_counter()
        status = {"code": 500}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            state = scope.get("state") or {}
            size = 0
            for name, value in scope.get("headers", []):
                if name == b"content-length" and value.isdigit():
                    size = int(value)
            await run_in_threadpool(_save, {
                "method": scope.get("method", "")[:8], "path": scope["path"][:200],
                "status": status["code"], "agent_id": str(state.get("agent_id", ""))[:36],
                "ip": _client_ip(scope), "bytes_in": size, "events": int(state.get("events", 0)),
                "duration_ms": round((time.perf_counter() - start) * 1000, 1)})
