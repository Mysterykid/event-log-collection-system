"""Builds the IT-BB Agent downloads that the website offers on the Add device page.

    py build_agent.py              (or: <python with PyInstaller> build_agent.py)

Creates, in ./downloads (or ELS_DOWNLOADS_DIR):
  IT-BB-Agent.exe             Windows, one file, no Python needed (needs PyInstaller,
                              pystray and Pillow in the Python that runs this script;
                              only possible on Windows)
  itbb-agent-linux.tar.gz     Linux, the agent's Python files + run_linux.sh
  manifest.json               version, size, SHA-256 and build time of each file

Run it on your Windows PC, then publish the files with publish_agent.py. The server
gets them from GitHub Releases (deploy/get-agent.sh).
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENT = HERE.parent / "EventLogAgent"
OUT = Path(os.environ.get("ELS_DOWNLOADS_DIR", HERE / "downloads"))
WINDOWS_FILE = "IT-BB-Agent.exe"
LINUX_FILE = "itbb-agent-linux.tar.gz"
LINUX_FILES = ["main.py", "requirements.txt", "run_linux.sh", "README.md"]


def agent_version() -> str:
    text = (AGENT / "agent" / "__init__.py").read_text(encoding="utf-8-sig")
    return re.search(r'__version__\s*=\s*"([^"]+)"', text).group(1)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def build_linux(target: Path) -> None:
    """A .tar.gz with an itbb-agent/ folder. Files get Unix line endings and modes."""
    files = [AGENT / f for f in LINUX_FILES]
    files += sorted(p for p in (AGENT / "agent").glob("*.py"))
    with tarfile.open(target, "w:gz") as tar:
        for path in files:
            data = path.read_bytes().replace(b"\r\n", b"\n")
            info = tarfile.TarInfo("itbb-agent/" + path.relative_to(AGENT).as_posix())
            info.size = len(data)
            info.mode = 0o755 if path.suffix == ".sh" else 0o644
            info.mtime = int(path.stat().st_mtime)
            info.uname = info.gname = "root"
            tar.addfile(info, io.BytesIO(data))
    print(f"  {target.name}: {len(files)} files")


def build_windows(target: Path) -> bool:
    if os.name != "nt":
        print("  skipped Windows .exe (it can only be built on Windows)")
        return False
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print("  skipped Windows .exe: PyInstaller is not installed for this Python "
              f"({sys.executable}). Install it with: python -m pip install pyinstaller pystray Pillow")
        return False
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile",
               "--windowed", "--uac-admin", "--name", target.stem,
               "--hidden-import", "pystray._win32",
               "--distpath", str(Path(tmp) / "dist"), "--workpath", str(Path(tmp) / "build"),
               "--specpath", tmp, str(AGENT / "main.py")]
        print("  running PyInstaller (takes a minute)...")
        res = subprocess.run(cmd, cwd=AGENT, capture_output=True, text=True)
        if res.returncode != 0:
            print(res.stdout[-3000:], res.stderr[-3000:], sep="\n")
            raise SystemExit("PyInstaller failed")
        try:
            shutil.copyfile(Path(tmp) / "dist" / target.name, target)
        except PermissionError:
            raise SystemExit(f"Cannot replace {target} - it is in use. Close the IT-BB Agent "
                             "(tray icon > Exit) and run this script again.")
    print(f"  {target.name}: {target.stat().st_size / 1e6:.1f} MB")
    return True


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    version = agent_version()
    print(f"Building IT-BB Agent {version} into {OUT}")
    manifest_path = OUT / "manifest.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {}

    built = {"linux": LINUX_FILE}
    build_linux(OUT / LINUX_FILE)
    if build_windows(OUT / WINDOWS_FILE):
        built["windows"] = WINDOWS_FILE

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    for platform, name in built.items():
        path = OUT / name
        manifest[platform] = {"file": name, "version": version, "size": path.stat().st_size,
                              "sha256": sha256(path), "built": now}
    manifest_path.write_text(json.dumps(manifest, indent=2))
    print("Done. Publish the files with: py publish_agent.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
