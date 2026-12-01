"""Linux collector.

Primary source: the systemd journal (`journalctl -o json`), which every modern
distribution (Ubuntu, Debian, Fedora, RHEL, Arch, Kali...) has.
Fallback: classic text files in /var/log (syslog, messages, auth.log, secure,
kern.log) for systems without systemd.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections import deque
from datetime import datetime, timedelta
from typing import Iterable, List, Optional, Tuple

from .base import BaseCollector
from .models import (ALL_CATEGORIES, APPLICATION, CRITICAL, ERROR, INFO, LEVEL_RANK,
                     NETWORK, PRIORITY_LEVELS, SECURITY, SYSTEM, WARNING,
                     CollectionResult, LogEntry)

# syslog priority (0-7) -> our level
SYSLOG_LEVELS = {0: CRITICAL, 1: CRITICAL, 2: CRITICAL,   # emerg, alert, crit
                 3: ERROR,                                 # err
                 4: WARNING,                               # warning
                 5: INFO, 6: INFO, 7: INFO}                # notice, info, debug
SYSLOG_NAMES = {0: "emerg", 1: "alert", 2: "crit", 3: "err",
                4: "warning", 5: "notice", 6: "info", 7: "debug"}
FACILITY_NAMES = {0: "kern", 1: "user", 2: "mail", 3: "daemon", 4: "auth", 5: "syslog",
                  6: "lpr", 7: "news", 8: "uucp", 9: "cron", 10: "authpriv", 11: "ftp"}

SECURITY_FACILITIES = {4, 10}                      # auth, authpriv
SYSTEM_FACILITIES = {0, 3, 5, 9}                   # kern, daemon, syslog, cron

SECURITY_IDENTS = {
    "sshd", "sudo", "su", "login", "passwd", "polkitd", "polkit-agent-helper-1",
    "audit", "auditd", "apparmor", "setroubleshoot", "systemd-logind", "gdm-password",
    "lightdm", "pam", "unix_chkpwd", "fail2ban", "fail2ban-server", "chage", "useradd",
    "userdel", "usermod", "groupadd", "gpasswd", "pkexec", "sssd", "clamd",
}
NETWORK_IDENTS = {
    "NetworkManager", "systemd-networkd", "systemd-resolved", "dhclient", "dhcpcd",
    "wpa_supplicant", "avahi-daemon", "ModemManager", "dnsmasq", "named", "ufw",
    "firewalld", "nftables", "iptables", "openvpn", "wg-quick", "nm-dispatcher",
    "chronyd", "ntpd", "systemd-timesyncd", "connmand", "networking", "ifup", "ifdown",
}
SYSTEM_IDENTS = {"kernel", "systemd", "init", "udevd", "systemd-udevd", "cron", "CRON",
                 "crond", "rsyslogd", "systemd-journald", "anacron", "smartd", "upowerd",
                 "thermald", "systemd-coredump", "kdump", "snapd", "packagekitd"}

# Messages that look like network activity even if the program is generic (e.g. kernel)
NETWORK_MSG_RE = re.compile(
    r"\b(eth\d|en[ops]\w+|wl\w+|wlan\d|link is (up|down)|carrier|dhcp|dns|"
    r"\[UFW |iptables|nf_conntrack|IN=\S* OUT=)", re.IGNORECASE)
# Authentication failures are usually logged at "info" - raise them to Warning.
SECURITY_ALERT_RE = re.compile(
    r"failed password|authentication failure|invalid user|failed su|bad password|"
    r"incorrect password|account locked|maximum authentication attempts|"
    r"possible break-in|refused connect|denied", re.IGNORECASE)

# Rough level detection for plain-text log lines (no priority information)
TEXT_LEVEL_RULES = [
    (re.compile(r"\b(panic|emerg|emergency|alert|critical|crit|fatal|segfault|"
                r"kernel bug|oops)\b", re.I), CRITICAL),
    (re.compile(r"\b(error|err|failed|failure|cannot|unable)\b", re.I), ERROR),
    (re.compile(r"\b(warn|warning|deprecated|timeout|timed out|retry)\b", re.I), WARNING),
]


class LinuxCollector(BaseCollector):
    platform_name = "Linux"

    def collect(self,
                categories: Iterable[str] = ALL_CATEGORIES,
                levels: Iterable[str] = PRIORITY_LEVELS,
                hours: Optional[float] = 24,
                max_per_source: int = 500) -> CollectionResult:
        categories = set(categories)
        levels = set(levels)
        result = CollectionResult()

        if shutil.which("journalctl"):
            self._collect_journal(categories, levels, hours, max_per_source, result)
        else:
            result.warnings.append("journalctl not found - reading text files in /var/log.")
            self._collect_text_files(hours, max_per_source, result)

        result.entries = [e for e in result.entries
                          if e.category in categories and e.level in levels]
        return result

    # ============================================================ journald
    def _collect_journal(self, categories, levels, hours, limit, result):
        base = ["journalctl", "-o", "json", "--no-pager", "-r", "-n", str(int(limit))]
        if hours:
            since = datetime.now() - timedelta(hours=hours)
            base.append("--since=" + since.strftime("%Y-%m-%d %H:%M:%S"))
        # Only ask journald for priorities we actually need.
        # Auth failures are logged at info level, so Security always reads 0..6.
        max_prio = 7 if INFO in levels else 4

        queries: List[Tuple[str, List[str]]] = [
            ("journal", base + ["-p", f"0..{max_prio}"]),
        ]
        if SECURITY in categories:
            queries.append(("journal:security", base + ["-p", "0..6",
                                                        "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]))
        if NETWORK in categories:
            net = base + ["-p", f"0..{max_prio}"]
            for ident in sorted(NETWORK_IDENTS):
                net += ["-t", ident]
            queries.append(("journal:network", net))

        seen = set()
        for name, cmd in queries:
            out, err = _run(cmd)
            if err:
                result.warnings.append(f"{name}: {err}")
            for line in out.splitlines():
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                cursor = rec.get("__CURSOR")
                if cursor in seen:
                    continue
                seen.add(cursor)
                entry = self._parse_journal(rec)
                if entry:
                    result.entries.append(entry)

    def _parse_journal(self, rec: dict) -> Optional[LogEntry]:
        message = _field(rec, "MESSAGE")
        if not message:
            return None
        try:
            prio = int(_field(rec, "PRIORITY") or 6)
        except ValueError:
            prio = 6
        try:
            facility = int(_field(rec, "SYSLOG_FACILITY") or -1)
        except ValueError:
            facility = -1

        ident = (_field(rec, "SYSLOG_IDENTIFIER") or _field(rec, "_COMM") or
                 ("kernel" if _field(rec, "_TRANSPORT") == "kernel" else "unknown"))
        unit = _field(rec, "_SYSTEMD_UNIT")

        category = classify(ident, facility, message, unit)
        level = SYSLOG_LEVELS.get(prio, INFO)
        if category == SECURITY and SECURITY_ALERT_RE.search(message):
            level = _higher(level, WARNING)

        try:
            ts = datetime.fromtimestamp(int(_field(rec, "__REALTIME_TIMESTAMP")) / 1e6).astimezone()
        except (TypeError, ValueError):
            ts = datetime.now().astimezone()

        msg_id = _field(rec, "MESSAGE_ID")
        code = msg_id[:8] if msg_id else f"{prio} ({SYSLOG_NAMES.get(prio, '?')})"

        details = {
            "Syslog priority": f"{prio} ({SYSLOG_NAMES.get(prio, '?')})",
            "Facility": FACILITY_NAMES.get(facility, str(facility) if facility >= 0 else "-"),
            "Identifier": ident,
            "PID": _field(rec, "_PID") or _field(rec, "SYSLOG_PID"),
            "UID": _field(rec, "_UID"),
            "Command line": _field(rec, "_CMDLINE"),
            "Executable": _field(rec, "_EXE"),
            "Systemd unit": unit,
            "Boot ID": _field(rec, "_BOOT_ID"),
            "Transport": _field(rec, "_TRANSPORT"),
        }
        if msg_id:
            details["MESSAGE_ID"] = msg_id
        details = {k: v for k, v in details.items() if v}

        return LogEntry(
            timestamp=ts, level=level, category=category, source=ident, code=code,
            description=message, host=_field(rec, "_HOSTNAME") or self.host,
            platform=self.platform_name, record_id=_field(rec, "__CURSOR")[-40:],
            log_name="systemd-journal", details=details)

    # ========================================================== text files
    TEXT_FILES = [
        ("/var/log/syslog", None), ("/var/log/messages", None),
        ("/var/log/auth.log", SECURITY), ("/var/log/secure", SECURITY),
        ("/var/log/kern.log", SYSTEM),
    ]
    LINE_RE = re.compile(
        r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?|"
        r"[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
        r"(?P<ident>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")

    def _collect_text_files(self, hours, limit, result):
        cutoff = datetime.now().astimezone() - timedelta(hours=hours) if hours else None
        for path, forced_cat in self.TEXT_FILES:
            if not os.path.exists(path):
                continue
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    lines = deque(fh, maxlen=limit * 4)
            except PermissionError:
                result.warnings.append(f"{path}: permission denied - run with sudo.")
                continue
            for n, line in enumerate(lines):
                m = self.LINE_RE.match(line.rstrip("\n"))
                if not m:
                    continue
                ts = _parse_text_time(m.group("ts"))
                if cutoff and ts < cutoff:
                    continue
                ident, msg = m.group("ident"), m.group("msg")
                category = forced_cat or classify(ident, -1, msg)
                level = INFO
                for rx, lvl in TEXT_LEVEL_RULES:
                    if rx.search(msg):
                        level = lvl
                        break
                if category == SECURITY and SECURITY_ALERT_RE.search(msg):
                    level = _higher(level, WARNING)
                result.entries.append(LogEntry(
                    timestamp=ts, level=level, category=category, source=ident,
                    code=m.group("pid") or "-", description=msg, host=m.group("host"),
                    platform=self.platform_name, record_id=f"{path}:{n}",
                    log_name=path, details={"File": path, "PID": m.group("pid") or ""}))


# ================================================================ helpers
def classify(ident: str, facility: int, message: str, unit: str = "") -> str:
    """Decide which of the four categories a Linux log line belongs to."""
    name = ident.split("/")[-1]
    unit_name = unit.replace(".service", "") if unit else ""
    if facility in SECURITY_FACILITIES or name in SECURITY_IDENTS or unit_name in SECURITY_IDENTS:
        return SECURITY
    if name in NETWORK_IDENTS or unit_name in NETWORK_IDENTS:
        return NETWORK
    if name == "kernel" and NETWORK_MSG_RE.search(message):
        return NETWORK
    if facility in SYSTEM_FACILITIES or name in SYSTEM_IDENTS or name.startswith("systemd"):
        return SYSTEM
    return APPLICATION


def _field(rec: dict, key: str) -> str:
    """journald fields can be str, list (repeated field) or list of bytes."""
    v = rec.get(key)
    if v is None:
        return ""
    if isinstance(v, list):
        if v and all(isinstance(x, int) for x in v):
            return bytes(v).decode("utf-8", errors="replace")
        v = v[0] if v else ""
        if isinstance(v, list):
            return bytes(v).decode("utf-8", errors="replace")
    return str(v)


def _run(cmd: List[str]) -> Tuple[str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return "", str(exc)
    err = proc.stderr.decode("utf-8", errors="replace").strip()
    if "not seeing messages" in err or "insufficient permissions" in err.lower():
        err = ("Limited access: run with sudo, or add your user to the 'systemd-journal' "
               "or 'adm' group, to see system and security logs.")
    elif proc.returncode == 0:
        err = ""   # informational stderr only
    return proc.stdout.decode("utf-8", errors="replace"), err


def _parse_text_time(value: str) -> datetime:
    try:
        if value[0].isdigit():
            return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone()
        now = datetime.now()
        dt = datetime.strptime(f"{now.year} {value}", "%Y %b %d %H:%M:%S")
        if dt > now + timedelta(days=1):         # log line from last December
            dt = dt.replace(year=now.year - 1)
        return dt.astimezone()
    except ValueError:
        return datetime.now().astimezone()


def _higher(a: str, b: str) -> str:
    return a if LEVEL_RANK[a] <= LEVEL_RANK[b] else b
