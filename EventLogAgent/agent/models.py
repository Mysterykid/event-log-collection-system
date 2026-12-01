"""Shared data model used by every collector and by the GUI."""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Iterable, List

# ---- Priority levels -------------------------------------------------------
CRITICAL = "Critical"
ERROR = "Error"
WARNING = "Warning"
INFO = "Information"

ALL_LEVELS = (CRITICAL, ERROR, WARNING, INFO)
PRIORITY_LEVELS = (CRITICAL, ERROR, WARNING)   # the ones that go to the top

# Lower rank = shown higher in the list.
LEVEL_RANK = {CRITICAL: 0, ERROR: 1, WARNING: 2, INFO: 3}

# ---- Log categories --------------------------------------------------------
APPLICATION = "Application"
SYSTEM = "System"
SECURITY = "Security"
NETWORK = "Network"

ALL_CATEGORIES = (APPLICATION, SYSTEM, SECURITY, NETWORK)


@dataclass
class LogEntry:
    timestamp: datetime          # timezone-aware, local time
    level: str                   # one of ALL_LEVELS
    category: str                # one of ALL_CATEGORIES
    source: str                  # provider / program that wrote the event
    code: str                    # Windows Event ID, or Linux MESSAGE_ID / syslog code
    description: str             # full message text
    host: str
    platform: str                # "Windows" or "Linux"
    record_id: str = ""          # unique id inside the source log
    log_name: str = ""           # channel / journal / file the event came from
    details: dict = field(default_factory=dict)  # extra raw fields

    @property
    def key(self) -> tuple:
        """Identity used to detect events we have already seen."""
        return (self.platform, self.log_name, self.record_id,
                self.timestamp.isoformat(), self.code, self.source)

    @property
    def is_priority(self) -> bool:
        return self.level in PRIORITY_LEVELS

    @property
    def short_description(self) -> str:
        text = " ".join(self.description.split())
        return text if len(text) <= 220 else text[:217] + "..."

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "level": self.level,
            "category": self.category,
            "source": self.source,
            "code": self.code,
            "description": self.description,
            "host": self.host,
            "platform": self.platform,
            "record_id": self.record_id,
            "log_name": self.log_name,
            "details": self.details,
        }


def sort_by_priority(entries: Iterable[LogEntry]) -> List[LogEntry]:
    """Critical first, then Error, then Warning, then the rest.
    Inside each priority group the newest event comes first."""
    return sorted(entries,
                  key=lambda e: (LEVEL_RANK.get(e.level, 9), -e.timestamp.timestamp()))


def export_csv(entries: Iterable[LogEntry], path: str) -> None:
    cols = ["timestamp", "level", "category", "source", "code",
            "description", "host", "platform", "log_name", "record_id"]
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        writer = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        writer.writeheader()
        for e in entries:
            writer.writerow(e.to_dict())


def export_json(entries: Iterable[LogEntry], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([e.to_dict() for e in entries], fh, indent=2, ensure_ascii=False)


@dataclass
class CollectionResult:
    entries: List[LogEntry] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
