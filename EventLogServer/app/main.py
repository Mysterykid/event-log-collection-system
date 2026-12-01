"""FastAPI application entry point.

Run locally:   .venv\\Scripts\\python -m uvicorn app.main:app --reload --port 8000
API docs:      http://127.0.0.1:8000/docs
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__, config
from .api_agents import router as agent_router
from .api_read import router as read_router
from .db import init_db
from .gzip_request import GzipRequestMiddleware

log = logging.getLogger("uvicorn.error")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if config.SECRET_KEY_IS_RANDOM:
        log.warning("ELS_SECRET_KEY is not set - using a random key (fine for development).")
    yield


app = FastAPI(title="Event Log Collection Server", version=__version__, lifespan=lifespan)
app.add_middleware(GzipRequestMiddleware, max_bytes=config.MAX_BODY_BYTES)
app.include_router(agent_router)
app.include_router(read_router)


@app.get("/api/v1/health", tags=["system"])
def health():
    """Used by agents ('Test connection') and by AWS health checks."""
    return {"status": "ok", "version": __version__}
