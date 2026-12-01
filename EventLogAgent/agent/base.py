"""Common interface every OS collector implements."""

from __future__ import annotations

import socket
from abc import ABC, abstractmethod
from typing import Iterable, Optional

from .models import ALL_CATEGORIES, PRIORITY_LEVELS, CollectionResult


class BaseCollector(ABC):
    platform_name = "Unknown"

    def __init__(self) -> None:
        self.host = socket.gethostname()

    @abstractmethod
    def collect(self,
                categories: Iterable[str] = ALL_CATEGORIES,
                levels: Iterable[str] = PRIORITY_LEVELS,
                hours: Optional[float] = 24,
                max_per_source: int = 500) -> CollectionResult:
        """Read logs from the OS.

        categories      which of Application/System/Security/Network to return
        levels          which of Critical/Error/Warning/Information to return
        hours           only events from the last N hours (None = everything)
        max_per_source  newest N events read from each log source
        """
