"""System-tray icon (Windows notification area / Linux AppIndicator or X tray).

Needs the `pystray` and `Pillow` packages. If they are missing the agent still
works, it just has no tray icon.
"""

from __future__ import annotations

from typing import Callable, Dict, Optional

try:
    from PIL import Image, ImageDraw
    HAS_PIL = True
except ImportError:          # pragma: no cover
    HAS_PIL = False

STATUS_COLORS = {
    "ok": (47, 133, 90),          # green  - no critical / error events
    "warning": (214, 158, 46),    # amber  - warnings only
    "error": (197, 48, 48),       # red    - errors
    "critical": (139, 26, 26),    # dark red - critical events
    "idle": (100, 116, 139),      # grey   - not collected yet / paused
}


def make_icon_image(status: str = "idle", size: int = 64):
    """Draw the agent icon: a log page with a coloured status badge."""
    if not HAS_PIL:
        return None
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 64
    # page
    d.rounded_rectangle([6 * s, 4 * s, 46 * s, 58 * s], radius=6 * s,
                        fill=(30, 41, 59), outline=(226, 232, 240), width=max(1, int(2 * s)))
    for i, y in enumerate((16, 26, 36, 46)):
        d.line([13 * s, y * s, (38 if i % 2 else 32) * s, y * s], fill=(203, 213, 225),
               width=max(1, int(4 * s)))
    # status badge
    color = STATUS_COLORS.get(status, STATUS_COLORS["idle"])
    d.ellipse([32 * s, 32 * s, 62 * s, 62 * s], fill=color, outline=(255, 255, 255),
              width=max(1, int(3 * s)))
    mark = {"ok": "✓", "warning": "!", "error": "!", "critical": "!"}.get(status, "")
    if mark:
        cx, cy = 47 * s, 47 * s
        if mark == "!":
            d.line([cx, cy - 8 * s, cx, cy + 2 * s], fill="white", width=max(1, int(4 * s)))
            d.ellipse([cx - 2.5 * s, cy + 5 * s, cx + 2.5 * s, cy + 10 * s], fill="white")
        else:
            d.line([cx - 7 * s, cy, cx - 2 * s, cy + 6 * s, cx + 8 * s, cy - 6 * s],
                   fill="white", width=max(1, int(4 * s)))
    return img


def _install_help() -> str:
    """How to get the tray packages, for the way this agent was started."""
    import sys
    if getattr(sys, "frozen", False):            # a PyInstaller build (.exe / binary)
        return ("This build of the agent was made without the tray packages. Rebuild it with "
                "pystray and Pillow installed, or download the agent again from the website.")
    if sys.platform.startswith("linux"):
        return ("Install them with:\n  sudo apt install python3-pystray python3-pil   (Debian, Ubuntu, Kali)\n"
                "or:\n  python3 -m pip install --user pystray pillow")
    exe = sys.executable.replace("pythonw.exe", "python.exe")
    return f'Install them with:\n"{exe}" -m pip install pystray pillow'


class TrayIcon:
    """Thin wrapper around pystray. All callbacks are passed to `dispatch`,
    which must hand them to the Tk main thread (Tk is not thread-safe)."""

    def __init__(self, title: str, dispatch: Callable[[Callable], None],
                 actions: Dict[str, Callable], checks: Dict[str, Callable[[], bool]]):
        self.available = False
        self.error = ""
        self.icon = None
        self._status = "idle"
        try:
            import pystray
        except Exception as exc:                 # not installed / no tray backend
            self.error = f"Tray icon unavailable ({exc}). {_install_help()}"
            return
        if not HAS_PIL:
            self.error = f"Tray icon unavailable: Pillow is not installed. {_install_help()}"
            return

        def act(name):
            return lambda icon, item: dispatch(actions[name])

        def checked(name):
            return lambda item: checks[name]()

        menu = pystray.Menu(
            pystray.MenuItem("Open IT-BB Agent", act("show"), default=True),
            pystray.MenuItem("Collect logs now", act("collect")),
            pystray.MenuItem("Device information", act("device")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Pause monitoring", act("pause"), checked=checked("paused")),
            pystray.MenuItem("Pop-up alerts", act("alerts"), checked=checked("alerts")),
            pystray.MenuItem("Start at login", act("autostart"), checked=checked("autostart")),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Exit", act("exit")),
        )
        try:
            self.icon = pystray.Icon("EventLogAgent", make_icon_image("idle"), title, menu)
            self.icon.run_detached()
            self.available = True
        except Exception as exc:
            self.error = f"Tray icon could not start: {exc}"

    def set_status(self, status: str, tooltip: str) -> None:
        if not self.available:
            return
        try:
            if status != self._status:
                self.icon.icon = make_icon_image(status)
                self._status = status
            self.icon.title = tooltip[:120]          # Windows limit is 128 chars
        except Exception:
            pass

    def notify(self, title: str, message: str) -> None:
        if not self.available:
            return
        try:
            if getattr(self.icon, "HAS_NOTIFICATION", False):
                self.icon.notify(message[:250], title[:60])
        except Exception:
            pass

    def refresh_menu(self) -> None:
        if self.available:
            try:
                self.icon.update_menu()
            except Exception:
                pass

    def stop(self) -> None:
        if self.available:
            try:
                self.icon.stop()
            except Exception:
                pass
