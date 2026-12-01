"""IT-BB Agent - Multi-Platform Event Log Collection Agent."""

import os
import platform
import sys

__version__ = "1.1.0"


def get_collector():
    """Return the collector for the operating system we are running on."""
    if sys.platform.startswith("win"):
        from .windows_collector import WindowsCollector
        return WindowsCollector()
    if sys.platform.startswith("linux"):
        from .linux_collector import LinuxCollector
        return LinuxCollector()
    raise RuntimeError(f"Unsupported operating system: {platform.system()}")


def is_admin() -> bool:
    """True when the agent runs with Administrator (Windows) or root (Linux) rights."""
    try:
        if sys.platform.startswith("win"):
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False
