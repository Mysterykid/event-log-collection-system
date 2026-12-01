"""OS helpers: run as Administrator/root, single instance, start at login."""

from __future__ import annotations

import logging
import os
import shutil
import socket
import subprocess
import sys
import threading
from logging.handlers import RotatingFileHandler
from typing import Callable, List, Optional

from . import is_admin

APP_ID = "EventLogAgent"
INSTANCE_PORT = 47653          # localhost-only port used to detect a running agent
CREATE_NO_WINDOW = 0x08000000
IS_WINDOWS = sys.platform.startswith("win")

log = logging.getLogger("agent")


# ================================================================== logging
def log_file_path() -> str:
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        return os.path.join(base, APP_ID, "agent.log")
    if os.geteuid() == 0:
        return f"/var/log/{APP_ID.lower()}.log"
    return os.path.join(os.path.expanduser("~/.local/state"), APP_ID, "agent.log")


def setup_logging() -> str:
    """Write a log file so problems are visible even when running hidden
    (pythonw / tray mode has no console). Also records crashes."""
    path = log_file_path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        handler = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    except OSError:
        return ""
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)

    # pythonw has no console: give print()/tracebacks somewhere harmless to go
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w")

    def excepthook(exc_type, exc, tb):
        log.critical("Unhandled error", exc_info=(exc_type, exc, tb))
    sys.excepthook = excepthook
    threading.excepthook = lambda a: log.error(
        "Error in thread %s", a.thread.name if a.thread else "?",
        exc_info=(a.exc_type, a.exc_value, a.exc_traceback))
    return path


# ============================================================ launch command
def launch_command(extra_args: List[str], gui: bool = True) -> List[str]:
    """Command line that starts this agent again (works for .py and packaged .exe)."""
    if getattr(sys, "frozen", False):
        return [sys.executable] + extra_args
    exe = sys.executable
    if IS_WINDOWS and gui:
        w = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(w):
            exe = w                 # no console window
    main = os.path.abspath(sys.modules["__main__"].__file__)
    return [exe, main] + extra_args


# ================================================================ elevation
def relaunch_elevated(args: List[str]) -> bool:
    """Start a new copy of the agent with Administrator/root rights.

    Returns True when the elevated copy was started (the caller should exit),
    False when the user cancelled or elevation is not possible.
    """
    args = [a for a in args if a != "--elevated"] + ["--elevated"]
    if IS_WINDOWS:
        import ctypes
        cmd = launch_command(args)
        params = subprocess.list2cmdline(cmd[1:])
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", cmd[0], params, None, 1)
        return rc > 32                      # <= 32 means error / UAC cancelled

    # ---- Linux: graphical prompt via pkexec, or sudo in a terminal
    cmd = launch_command(args, gui=False)
    env_vars = []
    for var in ("DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS", "XDG_CURRENT_DESKTOP", "LANG"):
        val = os.environ.get(var)
        if var == "XAUTHORITY" and not val:
            guess = os.path.expanduser("~/.Xauthority")
            val = guess if os.path.exists(guess) else None
        if val:
            env_vars.append(f"{var}={val}")

    pkexec, env_bin = shutil.which("pkexec"), shutil.which("env") or "/usr/bin/env"
    if pkexec and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        full = [pkexec, env_bin] + env_vars + cmd
    elif shutil.which("sudo") and sys.stdin and sys.stdin.isatty():
        full = ["sudo", "-E"] + cmd
    else:
        return False
    try:
        rc = subprocess.call(full)
    except OSError:
        return False
    if rc in (126, 127):                   # pkexec: cancelled / not authorised
        return False
    sys.exit(rc)                           # elevated copy ran and finished


def ensure_admin(args: List[str]) -> Optional[str]:
    """Called at start-up. Re-launches the agent elevated if needed.
    Returns a warning message when the agent has to continue without rights."""
    if is_admin():
        return None
    if "--elevated" in args:               # we already tried once - don't loop
        log.warning("Started with --elevated but still not admin")
        return "Elevation did not give Administrator/root rights."
    if relaunch_elevated(args):
        log.info("Elevated copy started; this unelevated process exits")
        sys.exit(0)                        # the elevated copy takes over
    log.warning("Elevation prompt cancelled or unavailable; running with limited rights")
    return ("The agent is running without Administrator/root rights because the "
            "permission prompt was cancelled. Security logs will not be readable.")


# =========================================================== single instance
class SingleInstance:
    """Allows only one running agent. A second launch asks the first one to
    show its window and then exits."""

    def __init__(self) -> None:
        self.sock: Optional[socket.socket] = None
        self.on_show: Optional[Callable[[], None]] = None   # set once the GUI exists

    def acquire(self, on_show: Optional[Callable[[], None]] = None) -> bool:
        if on_show:
            self.on_show = on_show
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if IS_WINDOWS:
            s.setsockopt(socket.SOL_SOCKET, getattr(socket, "SO_EXCLUSIVEADDRUSE", 0xFFFFFFFB), 1)
        try:
            s.bind(("127.0.0.1", INSTANCE_PORT))
            s.listen(5)
        except OSError:
            s.close()
            return False
        self.sock = s

        def serve():
            while True:
                try:
                    conn, _ = s.accept()
                except OSError:
                    return
                with conn:
                    try:
                        if conn.recv(16).startswith(b"SHOW") and self.on_show:
                            self.on_show()
                    except OSError:
                        pass

        threading.Thread(target=serve, daemon=True).start()
        return True

    @staticmethod
    def signal_existing() -> bool:
        try:
            with socket.create_connection(("127.0.0.1", INSTANCE_PORT), timeout=2) as c:
                c.sendall(b"SHOW")
            return True
        except OSError:
            return False

    def release(self) -> None:
        if self.sock:
            self.sock.close()
            self.sock = None


# ============================================================ start at login
def _linux_autostart_path() -> str:
    home = os.path.expanduser("~")
    user = os.environ.get("SUDO_USER")
    uid = os.environ.get("PKEXEC_UID")
    try:
        import pwd
        if user:
            home = pwd.getpwnam(user).pw_dir
        elif uid:
            home = pwd.getpwuid(int(uid)).pw_dir
    except Exception:
        pass
    return os.path.join(home, ".config", "autostart", f"{APP_ID}.desktop")


def autostart_enabled() -> bool:
    if IS_WINDOWS:
        r = subprocess.run(["schtasks", "/Query", "/TN", APP_ID], capture_output=True,
                           creationflags=CREATE_NO_WINDOW)
        return r.returncode == 0
    return os.path.exists(_linux_autostart_path())


def set_autostart(enable: bool) -> str:
    """Start the agent (hidden, in the tray) when the user logs in.
    Windows uses a Task Scheduler task with 'highest privileges', so it starts
    as Administrator without a UAC prompt. Returns an error message or ''."""
    cmd = launch_command(["--background"])
    if IS_WINDOWS:
        if not enable:
            r = subprocess.run(["schtasks", "/Delete", "/TN", APP_ID, "/F"], capture_output=True,
                               creationflags=CREATE_NO_WINDOW)
            return "" if r.returncode == 0 else r.stderr.decode(errors="replace").strip()
        if not is_admin():
            return "Administrator rights are needed to register the start-up task."
        exe = cmd[0].replace("'", "''")
        args = subprocess.list2cmdline(cmd[1:]).replace("'", "''")
        workdir = os.path.dirname(os.path.abspath(cmd[1] if len(cmd) > 1 else cmd[0])).replace("'", "''")
        err =_register_windows_task(APP_ID, exe, args, workdir, "Highest")
        log.info("Start-at-login task %s: %s", "registered" if not err else "FAILED", err or "ok")
        return err

    path = _linux_autostart_path()
    try:
        if not enable:
            if os.path.exists(path):
                os.remove(path)
            return ""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("[Desktop Entry]\nType=Application\nName=Event Log Collection Agent\n"
                     f"Exec={' '.join(_shell_quote(c) for c in cmd)}\n"
                     "X-GNOME-Autostart-enabled=true\nTerminal=false\n")
        _chown_to_real_user(path)
        return ""
    except OSError as exc:
        return str(exc)


def _register_windows_task(name: str, exe: str, args: str, workdir: str, run_level: str) -> str:
    """Create a Task Scheduler task that starts at logon. Returns '' or an error message."""
    ps = (
        "$ErrorActionPreference = 'Stop';"
        "try {"
        # Fully-qualified account (COMPUTER\user or DOMAIN\user). A bare user name is
        # rejected when the PC has the same name as the user ('parameter is incorrect').
        " $u = [Security.Principal.WindowsIdentity]::GetCurrent().Name;"
        f" $a = New-ScheduledTaskAction -Execute '{exe}' -Argument '{args}' -WorkingDirectory '{workdir}';"
        " $t = New-ScheduledTaskTrigger -AtLogOn -User $u;"
        f" $p = New-ScheduledTaskPrincipal -UserId $u -LogonType Interactive -RunLevel {run_level};"
        " $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries"
        " -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew;"
        f" Register-ScheduledTask -TaskName '{name}' -Action $a -Trigger $t -Principal $p"
        " -Settings $s -Force | Out-Null"
        "} catch { [Console]::Error.WriteLine($_.Exception.Message.Trim()); exit 1 }")
    r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                       capture_output=True, creationflags=CREATE_NO_WINDOW)
    if r.returncode == 0:
        return ""
    return r.stderr.decode(errors="replace").strip() or f"PowerShell exit code {r.returncode}"


def _shell_quote(s: str) -> str:
    return f'"{s}"' if " " in s else s


def _chown_to_real_user(path: str) -> None:
    """When running under sudo/pkexec, give the file back to the real user."""
    try:
        import pwd
        user = os.environ.get("SUDO_USER")
        uid = os.environ.get("PKEXEC_UID")
        pw = pwd.getpwnam(user) if user else (pwd.getpwuid(int(uid)) if uid else None)
        if pw:
            for p in (os.path.dirname(path), path):
                os.chown(p, pw.pw_uid, pw.pw_gid)
    except Exception:
        pass
