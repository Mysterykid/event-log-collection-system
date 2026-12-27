"""Publishes the built IT-BB Agent files as a GitHub release (tag agent-vX.Y.Z).

    py build_agent.py
    py publish_agent.py            (--replace to overwrite a version already published)

Needs the GitHub CLI (gh), signed in. Servers get the newest release with
`sudo itbb-update`; new servers get it from deploy/setup.sh.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys

from build_agent import LINUX_FILE, OUT, WINDOWS_FILE, agent_version, sha256

REPO = "Mysterykid/event-log-collection-system"


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish the agent files on GitHub Releases")
    parser.add_argument("--replace", action="store_true",
                        help="overwrite the files if this version is already published")
    args = parser.parse_args()

    version = agent_version()
    manifest_path = OUT / "manifest.json"
    if not manifest_path.exists():
        raise SystemExit("No built files found. Run build_agent.py first.")
    manifest = json.loads(manifest_path.read_text())
    for platform, name in (("windows", WINDOWS_FILE), ("linux", LINUX_FILE)):
        entry, path = manifest.get(platform) or {}, OUT / name
        if entry.get("version") != version:
            raise SystemExit(f"{name} was built as {entry.get('version')}, but the agent code is "
                             f"{version}. Run build_agent.py first.")
        if not path.exists() or sha256(path) != entry.get("sha256"):
            raise SystemExit(f"{name} does not match manifest.json. Run build_agent.py again.")

    tag = f"agent-v{version}"
    files = [str(OUT / WINDOWS_FILE), str(OUT / LINUX_FILE), str(manifest_path)]
    exists = subprocess.run(["gh", "release", "view", tag, "--repo", REPO],
                            capture_output=True).returncode == 0
    if exists and not args.replace:
        raise SystemExit(f"{tag} is already published. Raise __version__ in EventLogAgent/agent/"
                         "__init__.py and build again, or use --replace.")
    if exists:
        cmd = ["gh", "release", "upload", tag, *files, "--clobber", "--repo", REPO]
    else:
        notes = (f"IT-BB Agent {version} for Windows and Linux. To add a device, sign in to your "
                 "IT-BB website and follow the Add device page.")
        cmd = ["gh", "release", "create", tag, *files, "--repo", REPO, "--target", "main",
               "--latest", "--title", f"IT-BB Agent {version}", "--notes", notes]
    print(f"Publishing {tag} ...")
    if subprocess.run(cmd).returncode != 0:
        raise SystemExit("gh could not publish the release (see the message above).")
    print("Done. On the server, run: sudo itbb-update")
    return 0


if __name__ == "__main__":
    sys.exit(main())
