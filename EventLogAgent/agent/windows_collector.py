"""Windows collector.

Reads the Windows Event Log with the built-in `wevtutil` tool, so no extra
Python packages are needed. Uses the RenderedXml format so every event comes
with its human-readable description.
"""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Tuple

from .base import BaseCollector
from .models import (ALL_CATEGORIES, ALL_LEVELS, APPLICATION, CRITICAL, ERROR, INFO,
                     LEVEL_RANK, NETWORK, PRIORITY_LEVELS, SECURITY, SYSTEM, WARNING,
                     CollectionResult, LogEntry)

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
CREATE_NO_WINDOW = 0x08000000   # stop a console window flashing when run from the GUI

# Windows "Level" field -> our priority level
WIN_LEVELS = {1: CRITICAL, 2: ERROR, 3: WARNING, 0: INFO, 4: INFO, 5: INFO}
LEVEL_XPATH = {
    CRITICAL: ["Level=1"],
    ERROR: ["Level=2"],
    WARNING: ["Level=3"],
    INFO: ["Level=0", "Level=4", "Level=5"],
}

# Which event-log channels feed each category.
CHANNELS: Dict[str, List[str]] = {
    APPLICATION: ["Application"],
    SYSTEM: ["System"],
    SECURITY: ["Security"],
    NETWORK: [
        "Microsoft-Windows-NetworkProfile/Operational",
        "Microsoft-Windows-Dhcp-Client/Admin",
        "Microsoft-Windows-Dhcpv6-Client/Admin",
        "Microsoft-Windows-DNS-Client/Operational",
        "Microsoft-Windows-WLAN-AutoConfig/Operational",
        "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    ],
}

# Network-related providers that write into the System log. Those events are
# shown under the Network category instead of System.
NETWORK_PROVIDER_RE = re.compile(
    r"tcpip|dhcp|dns|netbt|ndis|nlasvc|network|wlan|wifi|wcmsvc|netwtw|iphlpsvc|"
    r"e1[a-z]?express|rtwlan|rt640|lanman|smb|firewall|mpssvc|\bbfe\b|ipsec|"
    r"rasman|remoteaccess|vpn",
    re.IGNORECASE)

# Security events have Level 0 ("Information") even when they matter, so the
# agent raises the priority of these known-important ones.
AUDIT_FAILURE_KEYWORD = 0x10000000000000
SECURITY_EVENT_LEVELS = {
    "1102": CRITICAL,   # The audit log was cleared
    "4740": ERROR,      # A user account was locked out
    "4719": WARNING,    # System audit policy was changed
    "4720": WARNING,    # A user account was created
    "4724": WARNING,    # Attempt to reset an account's password
    "4726": WARNING,    # A user account was deleted
    "4732": WARNING,    # Member added to a security-enabled local group
    "4625": WARNING,    # An account failed to log on
    "4771": WARNING,    # Kerberos pre-authentication failed
}


class WindowsCollector(BaseCollector):
    platform_name = "Windows"

    # ------------------------------------------------------------------ API
    def collect(self,
                categories: Iterable[str] = ALL_CATEGORIES,
                levels: Iterable[str] = PRIORITY_LEVELS,
                hours: Optional[float] = 24,
                max_per_source: int = 500) -> CollectionResult:
        categories = set(categories)
        levels = set(levels)
        result = CollectionResult()

        # (channel, default category, optional?)
        jobs: List[Tuple[str, str, bool]] = []
        for cat in (APPLICATION, SYSTEM, SECURITY):
            if cat in categories:
                jobs += [(ch, cat, False) for ch in CHANNELS[cat]]
        if NETWORK in categories:
            if SYSTEM not in categories:          # network events also live in System
                jobs.append(("System", SYSTEM, False))
            jobs += [(ch, NETWORK, True) for ch in CHANNELS[NETWORK]]

        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(self._read_channel, ch, cat, levels, hours, max_per_source)
                       for ch, cat, _ in jobs]
            for (ch, _cat, optional), fut in zip(jobs, futures):
                entries, warning = fut.result()
                if warning and not (optional and "could not be found" in warning.lower()):
                    result.warnings.append(f"{ch}: {warning}")
                result.entries.extend(entries)

        result.entries = [e for e in result.entries
                          if e.category in categories and e.level in levels]
        return result

    # ------------------------------------------------------------- internals
    def _build_query(self, channel: str, levels: set, hours: Optional[float]) -> str:
        conditions = []
        if set(levels) != set(ALL_LEVELS):
            terms = [t for lvl in levels for t in LEVEL_XPATH[lvl]]
            if channel == "Security":
                terms.append(f"band(Keywords,{AUDIT_FAILURE_KEYWORD})")
                terms += [f"EventID={i}" for i in SECURITY_EVENT_LEVELS]
            conditions.append("(" + " or ".join(terms) + ")")
        if hours:
            conditions.append(f"TimeCreated[timediff(@SystemTime) <= {int(hours * 3600 * 1000)}]")
        if not conditions:
            return "*"
        return "*[System[" + " and ".join(conditions) + "]]"

    def _read_channel(self, channel: str, category: str, levels: set,
                      hours: Optional[float], limit: int) -> Tuple[List[LogEntry], str]:
        cmd = ["wevtutil", "qe", channel, f"/q:{self._build_query(channel, levels, hours)}",
               f"/c:{int(limit)}", "/rd:true", "/f:RenderedXml"]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=120,
                                  creationflags=CREATE_NO_WINDOW)
        except FileNotFoundError:
            return [], "wevtutil.exe was not found"
        except subprocess.TimeoutExpired:
            return [], "timed out while reading the log"

        if proc.returncode != 0:
            msg = _decode(proc.stderr).strip() or f"wevtutil exit code {proc.returncode}"
            if "access is denied" in msg.lower():
                msg = "Access is denied - run the agent as Administrator to read this log."
            return [], msg

        text = _decode(proc.stdout)
        entries = []
        for chunk in text.split("</Event>"):
            chunk = chunk.strip()
            if not chunk.startswith("<Event"):
                continue
            entry = self._parse_event(chunk + "</Event>", channel, category)
            if entry:
                entries.append(entry)
        return entries, ""

    def _parse_event(self, xml_text: str, channel: str, category: str) -> Optional[LogEntry]:
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            return None

        sys_el = root.find("e:System", NS)
        if sys_el is None:
            return None

        def sys_text(tag: str) -> str:
            el = sys_el.find(f"e:{tag}", NS)
            return (el.text or "").strip() if el is not None else ""

        provider_el = sys_el.find("e:Provider", NS)
        provider = ""
        if provider_el is not None:
            provider = provider_el.get("EventSourceName") or provider_el.get("Name") or ""

        event_id = sys_text("EventID")
        try:
            raw_level = int(sys_text("Level") or 4)
        except ValueError:
            raw_level = 4
        level = WIN_LEVELS.get(raw_level, INFO)

        try:
            keywords = int(sys_text("Keywords") or "0", 16)
        except ValueError:
            keywords = 0

        # Raise the priority of important security events.
        if channel == "Security":
            if event_id in SECURITY_EVENT_LEVELS:
                level = _higher(level, SECURITY_EVENT_LEVELS[event_id])
            elif keywords & AUDIT_FAILURE_KEYWORD:
                level = _higher(level, WARNING)

        # Network providers inside the System log become "Network".
        if category == SYSTEM and NETWORK_PROVIDER_RE.search(provider):
            category = NETWORK

        time_el = sys_el.find("e:TimeCreated", NS)
        timestamp = _parse_time(time_el.get("SystemTime") if time_el is not None else "")

        # Description: rendered message if Windows could render it, else raw data.
        msg_el = root.find("e:RenderingInfo/e:Message", NS)
        description = (msg_el.text or "").strip() if msg_el is not None else ""
        event_data = {}
        for i, d in enumerate(root.findall("e:EventData/e:Data", NS)):
            event_data[d.get("Name") or f"Data{i + 1}"] = (d.text or "").strip()
        for i, d in enumerate(root.findall("e:UserData//*", NS)):
            if d.text and d.text.strip():
                event_data[_local(d.tag) or f"User{i + 1}"] = d.text.strip()
        if not description:
            description = "; ".join(f"{k}={v}" for k, v in event_data.items() if v) \
                          or "(no description available)"

        details = {
            "Channel": channel,
            "Provider": provider_el.get("Name") if provider_el is not None else "",
            "Windows Level": raw_level,
            "Keywords": sys_text("Keywords"),
            "Task": sys_text("Task"),
            "Opcode": sys_text("Opcode"),
            "Computer": sys_text("Computer"),
        }
        exec_el = sys_el.find("e:Execution", NS)
        if exec_el is not None:
            details["Process ID"] = exec_el.get("ProcessID", "")
            details["Thread ID"] = exec_el.get("ThreadID", "")
        sec_el = sys_el.find("e:Security", NS)
        if sec_el is not None and sec_el.get("UserID"):
            details["User SID"] = sec_el.get("UserID")
        if event_data:
            details["Event Data"] = event_data

        return LogEntry(
            timestamp=timestamp,
            level=level,
            category=category,
            source=provider or channel,
            code=event_id,
            description=description,
            host=sys_text("Computer") or self.host,
            platform=self.platform_name,
            record_id=sys_text("EventRecordID"),
            log_name=channel,
            details=details,
        )


# ---------------------------------------------------------------- helpers
def _decode(data: bytes) -> str:
    for enc in ("utf-8", "mbcs"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _parse_time(value: str) -> datetime:
    """'2026-11-23T09:35:50.9126294Z' -> local aware datetime."""
    if not value:
        return datetime.now().astimezone()
    m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?", value)
    if not m:
        return datetime.now().astimezone()
    frac = (m.group(2) or ".0")[1:7].ljust(6, "0")
    dt = datetime.strptime(f"{m.group(1)}.{frac}", "%Y-%m-%dT%H:%M:%S.%f")
    return dt.replace(tzinfo=timezone.utc).astimezone()


def _higher(a: str, b: str) -> str:
    return a if LEVEL_RANK[a] <= LEVEL_RANK[b] else b


def _local(tag: str) -> str:
    return tag.split("}", 1)[-1]
