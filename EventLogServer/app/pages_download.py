"""Agent downloads for the Add device page.

The files are built by build_agent.py into config.DOWNLOADS_DIR. They are public:
the agent code is not secret, only an enrollment token lets a device register."""

from __future__ import annotations

import json
import shlex
from pathlib import Path
from typing import Dict, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse

from . import config

router = APIRouter(include_in_schema=False)

PLATFORMS = {"windows": "IT-BB-Agent.exe", "linux": "itbb-agent-linux.tar.gz"}
MEDIA = {"windows": "application/vnd.microsoft.portable-executable", "linux": "application/gzip"}
INSTALL_SCRIPT = Path(__file__).with_name("install_agent.sh")


def available() -> Dict[str, Dict]:
    """{'windows': {'file', 'version', 'size', 'sha256', 'built', 'url', 'size_text'}, ...}
    for the downloads that exist on this server."""
    folder = Path(config.DOWNLOADS_DIR)
    try:
        manifest = json.loads((folder / "manifest.json").read_text())
    except (OSError, ValueError):
        manifest = {}
    out = {}
    for platform, name in PLATFORMS.items():
        path = folder / name
        if path.is_file():
            info = dict(manifest.get(platform) or {})
            size = path.stat().st_size
            info.update(file=name, size=size, url=f"/download/agent/{platform}",
                        size_text=f"{size / 1e6:.1f} MB" if size >= 1e6 else f"{size // 1000} KB")
            out[platform] = info
    return out


def _file(platform: str) -> Optional[Path]:
    path = Path(config.DOWNLOADS_DIR) / PLATFORMS[platform]
    return path if path.is_file() else None


@router.get("/download/agent/{platform}")
def download_agent(platform: str):
    if platform not in PLATFORMS:
        raise HTTPException(404, "Unknown platform")
    path = _file(platform)
    if path is None:
        raise HTTPException(404, "This download is not available on the server yet")
    return FileResponse(path, media_type=MEDIA[platform], filename=PLATFORMS[platform],
                        headers={"Cache-Control": "no-cache"})


@router.get("/install.sh")
def install_script():
    """Linux one-line installer: curl -fsSL <server>/install.sh | sudo sh -s -- TOKEN"""
    text = (INSTALL_SCRIPT.read_text(encoding="utf-8").replace("\r\n", "\n")
            .replace("__SERVER_QUOTED__", shlex.quote(config.PUBLIC_URL))
            .replace("__SERVER__", config.PUBLIC_URL))
    return PlainTextResponse(text, media_type="text/x-shellscript",
                             headers={"Cache-Control": "no-cache"})
