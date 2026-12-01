"""Cloud connection: send collected logs to the central Event Log Server.

  CloudSettings  server URL, agent ID and API key (key encrypted with Windows
                 DPAPI, or a 600-permission file on Linux)
  Spool          local SQLite queue - events wait here while the server is
                 unreachable, and already-sent events are remembered so they
                 are not sent twice
  CloudClient    HTTPS calls (stdlib urllib, gzip-compressed JSON)
  Uploader       background thread: collect -> queue -> upload -> heartbeat
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import os
import sqlite3
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional
from urllib.parse import urlparse

from . import __version__, get_collector, is_admin
from .models import ALL_CATEGORIES, ALL_LEVELS, PRIORITY_LEVELS, LogEntry

log = logging.getLogger("agent")
IS_WINDOWS = sys.platform.startswith("win")

BATCH_SIZE = 500
MAX_QUEUE = 200_000                   # oldest queued events are dropped beyond this
DEVICE_INFO_EVERY = 30 * 60           # seconds between full device-info uploads
SENT_MEMORY_DAYS = 40                 # how long to remember sent record keys


# ============================================================== storage paths
def data_dir() -> str:
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        path = os.path.join(base, "EventLogAgent")
    elif os.geteuid() == 0:
        path = "/var/lib/eventlogagent"
    else:
        path = os.path.join(os.path.expanduser("~/.local/state"), "EventLogAgent")
    os.makedirs(path, exist_ok=True)
    return path


# ======================================================= secret protection
def _protect(secret: str) -> str:
    """Encrypt with Windows DPAPI (only this Windows user can decrypt)."""
    if not IS_WINDOWS or not secret:
        return secret
    try:
        data = _dpapi(secret.encode("utf-8"), encrypt=True)
        return "dpapi:" + base64.b64encode(data).decode()
    except OSError:
        return secret


def _unprotect(value: str) -> str:
    if value.startswith("dpapi:"):
        try:
            return _dpapi(base64.b64decode(value[6:]), encrypt=False).decode("utf-8")
        except (OSError, ValueError):
            log.error("Could not decrypt the stored API key (different Windows user?)")
            return ""
    return value


def _dpapi(data: bytes, encrypt: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if encrypt else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(blob_in), None, None, None, None, 0x1, ctypes.byref(blob_out)):
        raise OSError("DPAPI call failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


# ================================================================== settings
@dataclass
class CloudSettings:
    server_url: str = ""
    agent_id: str = ""
    api_key: str = ""                       # plain text in memory only
    enabled: bool = True
    send_levels: List[str] = field(default_factory=lambda: list(PRIORITY_LEVELS))
    backfill_hours: int = 24                # history sent the first time
    interval: int = 30                      # seconds; the server may change it
    last_collect: str = ""                  # ISO time of the last collection

    @property
    def registered(self) -> bool:
        return bool(self.server_url and self.agent_id and self.api_key)

    @staticmethod
    def path() -> str:
        return os.path.join(data_dir(), "cloud.json")

    @classmethod
    def load(cls) -> "CloudSettings":
        try:
            with open(cls.path(), "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        except (OSError, ValueError):
            return cls()
        raw["api_key"] = _unprotect(raw.get("api_key", ""))
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in raw.items() if k in known})

    def save(self) -> None:
        raw = asdict(self)
        raw["api_key"] = _protect(self.api_key)
        tmp = self.path() + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=2)
        if not IS_WINDOWS:
            os.chmod(tmp, 0o600)
        os.replace(tmp, self.path())


# ===================================================================== spool
class Spool:
    """SQLite queue of events waiting to be uploaded. Use from ONE thread."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.db = sqlite3.connect(path or os.path.join(data_dir(), "spool.db"))
        self.db.execute("CREATE TABLE IF NOT EXISTS queue (record_key TEXT PRIMARY KEY, "
                        "payload TEXT NOT NULL, added REAL NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS sent (record_key TEXT PRIMARY KEY, "
                        "sent_at REAL NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS meta (name TEXT PRIMARY KEY, value TEXT)")
        self.db.commit()

    def owner(self) -> str:
        """Agent ID this queue belongs to."""
        row = self.db.execute("SELECT value FROM meta WHERE name = 'agent_id'").fetchone()
        return row[0] if row else ""

    def set_owner(self, agent_id: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta (name, value) VALUES ('agent_id', ?)", (agent_id,))
        self.db.commit()

    def add(self, entries: List[LogEntry]) -> int:
        """Queue events that were never sent. Returns how many were new."""
        now = time.time()
        before = self.count()
        rows = []
        for e in entries:
            key = record_key(e)
            payload = event_payload(e, key)
            rows.append((key, json.dumps(payload, ensure_ascii=False, default=str), now, key))
        self.db.executemany(
            "INSERT OR IGNORE INTO queue (record_key, payload, added) "
            "SELECT ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM sent WHERE record_key = ?)", rows)
        # keep the queue bounded (drop the oldest)
        excess = self.count() - MAX_QUEUE
        if excess > 0:
            self.db.execute("DELETE FROM queue WHERE record_key IN (SELECT record_key FROM queue "
                            "ORDER BY added LIMIT ?)", (excess,))
            log.warning("Offline queue full - dropped %d oldest events", excess)
        self.db.commit()
        return max(0, self.count() - before)

    def peek(self, n: int) -> List[dict]:
        cur = self.db.execute("SELECT payload FROM queue ORDER BY added LIMIT ?", (n,))
        return [json.loads(r[0]) for r in cur]

    def mark_sent(self, keys: List[str]) -> None:
        now = time.time()
        self.db.executemany("DELETE FROM queue WHERE record_key = ?", [(k,) for k in keys])
        self.db.executemany("INSERT OR REPLACE INTO sent (record_key, sent_at) VALUES (?, ?)",
                            [(k, now) for k in keys])
        self.db.commit()

    def count(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]

    def prune(self) -> None:
        cutoff = time.time() - SENT_MEMORY_DAYS * 86400
        self.db.execute("DELETE FROM sent WHERE sent_at < ?", (cutoff,))
        self.db.commit()

    def clear(self) -> None:
        self.db.execute("DELETE FROM queue")
        self.db.execute("DELETE FROM sent")
        self.db.commit()

    def close(self) -> None:
        self.db.close()


def record_key(e: LogEntry) -> str:
    """Stable unique id of an event on this device (same event -> same key)."""
    raw = "|".join(str(x) for x in e.key)
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:40]


def event_payload(e: LogEntry, key: str) -> dict:
    d = e.to_dict()
    d.pop("platform", None)
    d["record_key"] = key
    d["description"] = d["description"][:32000]
    return d


# ==================================================================== client
class CloudError(Exception):
    pass


class AuthError(CloudError):
    """The server rejected our key (revoked agent / wrong server)."""


class CloudClient:
    def __init__(self, server_url: str, api_key: str = "", timeout: int = 30) -> None:
        self.base = normalise_url(server_url)
        self.api_key = api_key
        self.timeout = timeout
        self.ctx = ssl.create_default_context()      # verifies HTTPS certificates

    def _call(self, method: str, path: str, body: Optional[dict] = None) -> dict:
        headers = {"User-Agent": f"EventLogAgent/{__version__}", "Accept": "application/json"}
        data = None
        if body is not None:
            data = gzip.compress(json.dumps(body, ensure_ascii=False, default=str).encode("utf-8"))
            headers["Content-Type"] = "application/json"
            headers["Content-Encoding"] = "gzip"
        if self.api_key:
            headers["X-Agent-Key"] = self.api_key
        req = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as resp:
                return json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = json.loads(exc.read() or b"{}").get("detail", "")
            except ValueError:
                pass
            if exc.code == 401:
                raise AuthError(detail or "Unauthorised") from None
            raise CloudError(f"HTTP {exc.code}: {detail or exc.reason}") from None
        except urllib.error.URLError as exc:
            raise CloudError(f"Cannot reach server: {exc.reason}") from None
        except (TimeoutError, OSError) as exc:
            raise CloudError(f"Network error: {exc}") from None

    def health(self) -> dict:
        return self._call("GET", "/api/v1/health")

    def register(self, token: str, info: dict) -> dict:
        return self._call("POST", "/api/v1/agents/register", {"enrollment_token": token, **info})

    def heartbeat(self, body: dict) -> dict:
        return self._call("POST", "/api/v1/agents/heartbeat", body)

    def upload(self, events: List[dict], queue_length: int) -> dict:
        return self._call("POST", "/api/v1/logs", {"events": events, "queue_length": queue_length})


def normalise_url(url: str) -> str:
    url = url.strip().rstrip("/")
    if url and "://" not in url:
        url = "https://" + url
    return url


def is_insecure_url(url: str) -> bool:
    """Plain http is only acceptable for local testing."""
    p = urlparse(normalise_url(url))
    return p.scheme == "http" and p.hostname not in ("localhost", "127.0.0.1", "::1")


def device_summary(full: bool = False) -> dict:
    from .device_info import collect_device_info
    info = collect_device_info()
    prim = info.primary_adapter
    summary = {
        "hostname": info.system.get("Hostname", ""),
        "os_name": info.system.get("Operating system", ""),
        "ip_address": ", ".join(prim.ipv4) if prim else "",
        "mac_address": prim.mac if prim else "",
        "agent_version": __version__,
        "is_admin": is_admin(),
    }
    if full:
        summary["device_info"] = info.to_dict()
    return summary


def register_agent(server_url: str, token: str) -> CloudSettings:
    """Register this device with the server and save the credentials."""
    import platform as _platform
    client = CloudClient(server_url)
    client.health()                                   # clear error if the URL is wrong
    info = device_summary(full=True)
    info["platform"] = _platform.system()
    resp = client.register(token.strip(), info)
    settings = CloudSettings.load()
    settings.server_url = client.base
    settings.agent_id = resp["agent_id"]
    settings.api_key = resp["api_key"]
    settings.interval = int(resp.get("upload_interval", 30))
    settings.last_collect = ""                        # start with a fresh backfill
    settings.save()
    log.info("Registered with %s as agent %s", client.base, settings.agent_id)
    return settings


# ================================================================== uploader
class Uploader:
    """Background thread that keeps the server up to date."""

    def __init__(self, on_change: Optional[Callable[[], None]] = None) -> None:
        self.on_change = on_change
        self.settings = CloudSettings.load()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._reload = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.status: Dict[str, object] = {
            "state": "not registered", "last_heartbeat": None, "last_upload": None,
            "sent_session": 0, "queued": 0, "last_error": "",
        }

    # ------------------------------------------------------------ control
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, name="cloud-uploader", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def send_now(self) -> None:
        self._wake.set()

    def reload_settings(self) -> None:
        """Call after new credentials were saved (e.g. after registering)."""
        self._reload.set()
        self._wake.set()

    def update_settings(self, **changes) -> None:
        """Change options (enabled, send_levels, backfill_hours) safely from the GUI."""
        with self._lock:
            for k, v in changes.items():
                setattr(self.settings, k, v)
            self.settings.save()
        self._wake.set()

    def forget(self) -> None:
        """Disconnect from the server and delete local credentials + queue."""
        s = CloudSettings.load()
        s.server_url = s.agent_id = s.api_key = ""
        s.last_collect = ""
        s.save()
        self._clear_spool = True
        self.reload_settings()

    def snapshot(self) -> dict:
        with self._lock:
            key = self.settings.api_key
            # Only the readable pointer (e.g. AK4831-01) is ever shown, never the secret.
            pointer = key.split("_", 1)[0] + "_••••••" if "_" in key else ""
            return dict(self.status, registered=self.settings.registered,
                        enabled=self.settings.enabled, server_url=self.settings.server_url,
                        agent_id=self.settings.agent_id, key_pointer=pointer)

    def _set(self, **kw) -> None:
        with self._lock:
            self.status.update(kw)
        if self.on_change:
            try:
                self.on_change()
            except Exception:
                pass

    # ---------------------------------------------------------------- loop
    def _run(self) -> None:
        spool = Spool()
        self._clear_spool = False
        collector = get_collector()
        backoff = 0
        last_device_info = 0.0
        self._set(queued=spool.count())
        log.info("Cloud uploader started")
        while not self._stop.is_set():
            if self._reload.is_set():
                self._reload.clear()
                self.settings = CloudSettings.load()
                if self._clear_spool:
                    spool.clear()
                    self._clear_spool = False
                last_device_info = 0.0
                backoff = 0
            s = self.settings
            if s.registered and spool.owner() != s.agent_id:
                # New identity (new server or re-issued ID): the server has none of our
                # events yet, so forget what was "already sent" and re-send history.
                log.info("Upload queue belongs to %s, agent is now %s; resetting it",
                         spool.owner() or "-", s.agent_id)
                spool.clear()
                spool.set_owner(s.agent_id)
            if not s.registered:
                self._set(state="not registered", queued=spool.count())
            elif not s.enabled:
                self._set(state="paused", queued=spool.count())
            else:
                try:
                    self._cycle(s, spool, collector, time.time() - last_device_info > DEVICE_INFO_EVERY)
                    if time.time() - last_device_info > DEVICE_INFO_EVERY:
                        last_device_info = time.time()
                    backoff = 0
                    self._set(state="online", last_error="")
                except AuthError as exc:
                    log.error("Server rejected the agent key: %s", exc)
                    self._set(state="unauthorised", last_error=f"{exc} - register again")
                    s.enabled = False             # stop hammering the server
                except CloudError as exc:
                    backoff = min(300, max(15, backoff * 2 or 15))
                    log.warning("Upload failed (%s); retrying in %ss", exc, backoff)
                    self._set(state="offline", last_error=str(exc), queued=spool.count())
                except Exception as exc:          # never let the thread die
                    backoff = 60
                    log.exception("Uploader error")
                    self._set(state="error", last_error=str(exc))
            self._wake.wait(backoff or max(10, s.interval))
            self._wake.clear()
        spool.close()
        log.info("Cloud uploader stopped")

    def _cycle(self, s: CloudSettings, spool: Spool, collector, send_device_info: bool) -> None:
        # 1) collect new events since the last run (with 10 min overlap; dupes are skipped)
        now = datetime.now(timezone.utc)
        try:
            last = datetime.fromisoformat(s.last_collect) if s.last_collect else None
        except ValueError:
            last = None
        since = (last - timedelta(minutes=10)) if last else now - timedelta(hours=s.backfill_hours)
        hours = max(0.05, (now - since).total_seconds() / 3600)
        levels = [l for l in s.send_levels if l in ALL_LEVELS] or list(PRIORITY_LEVELS)
        res = collector.collect(ALL_CATEGORIES, levels, hours, max_per_source=5000)
        added = spool.add(res.entries)
        if added:
            log.info("Queued %d new events for upload", added)
        with self._lock:
            s.last_collect = now.isoformat()
            s.save()

        # 2) upload the queue in batches
        client = CloudClient(s.server_url, s.api_key)
        while not self._stop.is_set():
            batch = spool.peek(BATCH_SIZE)
            if not batch:
                break
            resp = client.upload(batch, spool.count())
            spool.mark_sent([e["record_key"] for e in batch])
            with self._lock:
                self.status["sent_session"] = int(self.status["sent_session"]) + resp.get("accepted", 0)
            self._set(last_upload=datetime.now(), queued=spool.count())

        # 3) heartbeat (full device info every 30 minutes)
        if send_device_info:
            hb = device_summary(full=True)
            self._cached_summary = {k: v for k, v in hb.items() if k != "device_info"}
        else:
            hb = self._light_summary()
        hb.pop("hostname", None)
        hb["queue_length"] = spool.count()
        resp = client.heartbeat(hb)
        s.interval = int(resp.get("upload_interval", s.interval))
        new_key = resp.get("new_api_key")
        if new_key and new_key != s.api_key and new_key.startswith("AK"):
            # the owner rotated the key on the website: switch to it now (the
            # server drops the old key as soon as this one is used)
            with self._lock:
                s.api_key = new_key
                s.save()
            log.info("API key rotated by the server - new key saved")
        spool.prune()
        self._set(last_heartbeat=datetime.now(), queued=spool.count())

    _cached_summary: Optional[dict] = None

    def _light_summary(self) -> dict:
        if self._cached_summary is None:
            self._cached_summary = device_summary(full=False)
        return dict(self._cached_summary)
