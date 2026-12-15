"""IT-BB Agent (Multi-Platform Event Log Collection Agent) - entry point.

    python main.py                 open the GUI
    python main.py --cli           print events in the terminal (no GUI)
    python main.py --cli --json out.json --hours 24 --all-levels
    python main.py --register https://SERVER TOKEN     register this device and exit
    python main.py --autostart on|off                  start at login (in the tray) or not
"""

import argparse
import sys

from agent import get_collector, is_admin
from agent.models import (ALL_CATEGORIES, ALL_LEVELS, PRIORITY_LEVELS, export_csv,
                          export_json, sort_by_priority)


def run_cli(args) -> int:
    collector = get_collector()
    levels = ALL_LEVELS if args.all_levels else PRIORITY_LEVELS
    cats = args.category or ALL_CATEGORIES
    res = collector.collect(cats, levels, args.hours or None, args.max)
    entries = sort_by_priority(res.entries)

    print(f"Host: {collector.host}  OS: {collector.platform_name}  Admin/root: {is_admin()}")
    for w in res.warnings:
        print(f"WARNING: {w}", file=sys.stderr)
    print(f"{'PRIORITY':<12}{'TIMESTAMP':<21}{'CATEGORY':<13}{'SOURCE':<32}{'CODE':<12}DESCRIPTION")
    for e in entries[: args.limit]:
        print(f"{e.level:<12}{e.timestamp:%Y-%m-%d %H:%M:%S}  {e.category:<13}"
              f"{e.source[:30]:<32}{e.code[:10]:<12}{e.short_description[:100]}")
    print(f"\n{len(entries)} events")

    if args.json:
        export_json(entries, args.json)
        print(f"Saved JSON to {args.json}")
    if args.csv:
        export_csv(entries, args.csv)
        print(f"Saved CSV to {args.csv}")
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="IT-BB Agent - Multi-Platform Event Log Collection Agent")
    p.add_argument("--cli", action="store_true", help="run without the GUI")
    p.add_argument("--hours", type=float, default=24, help="look back N hours (0 = all)")
    p.add_argument("--max", type=int, default=500, help="max events per log source")
    p.add_argument("--category", action="append", choices=ALL_CATEGORIES,
                   help="limit to a category (repeatable)")
    p.add_argument("--all-levels", action="store_true", help="include Information events")
    p.add_argument("--limit", type=int, default=50, help="rows to print in CLI mode")
    p.add_argument("--json", help="save results to a JSON file (CLI mode)")
    p.add_argument("--csv", help="save results to a CSV file (CLI mode)")
    p.add_argument("--device", action="store_true", help="print device information (CLI mode)")
    p.add_argument("--background", action="store_true",
                   help="start hidden in the system tray and keep monitoring")
    p.add_argument("--no-elevate", action="store_true",
                   help="do not ask for Administrator/root rights at start-up")
    p.add_argument("--elevated", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--register", nargs=2, metavar=("SERVER_URL", "TOKEN"),
                   help="register this device with the cloud server and exit")
    p.add_argument("--autostart", choices=("on", "off"),
                   help="turn 'start at login' on or off and exit (used by the Windows installer)")
    p.add_argument("--headless", action="store_true",
                   help="no GUI: only collect and upload to the cloud (for servers / services)")
    args = p.parse_args()

    if args.register:
        return run_register(*args.register)
    if args.autostart:
        return run_autostart(args.autostart == "on")
    if args.headless:
        return run_headless()
    if args.cli or args.device:
        if args.device:
            return run_device_cli()
        return run_cli(args)

    from agent import is_admin
    from agent.platform_utils import SingleInstance, ensure_admin, log, setup_logging

    setup_logging()
    log.info("Starting agent: args=%s admin=%s python=%s", sys.argv[1:], is_admin(), sys.executable)

    # Already running? Bring the existing window to the front instead.
    if SingleInstance.signal_existing():
        log.info("Another instance is running; asked it to show its window")
        return 0
    # Run as Administrator / root by default.
    warning = None if args.no_elevate else ensure_admin(sys.argv[1:])
    instance = SingleInstance()
    if not instance.acquire():
        log.info("Could not take the single-instance lock; another instance owns it")
        SingleInstance.signal_existing()
        return 0

    from agent.gui import run
    try:
        run(start_hidden=args.background, startup_warning=warning, instance=instance)
    except Exception:
        log.exception("GUI crashed")
        raise
    log.info("Agent exited normally")
    return 0


def run_register(url: str, token: str) -> int:
    from agent.cloud import CloudError, is_insecure_url, register_agent
    from agent.platform_utils import setup_logging
    setup_logging()
    if is_insecure_url(url):
        print("WARNING: plain http:// sends logs unencrypted. Use https:// for a real server.")
    try:
        s = register_agent(url, token)
    except CloudError as exc:
        print(f"Registration failed: {exc}", file=sys.stderr)
        return 1
    print(f"Registered with {s.server_url}\nAgent ID: {s.agent_id}")
    return 0


def run_autostart(enable: bool) -> int:
    from agent.platform_utils import log, set_autostart, setup_logging
    setup_logging()
    err = set_autostart(enable)
    log.info("--autostart %s: %s", "on" if enable else "off", err or "ok")
    if err:
        print(f"Start at login: {err}", file=sys.stderr)
        return 1
    print("Start at login " + ("enabled" if enable else "disabled"))
    return 0


def run_headless() -> int:
    """Upload-only mode for machines without a desktop (run it as a service)."""
    import signal
    import threading
    from agent import is_admin
    from agent.cloud import Uploader
    from agent.platform_utils import log, setup_logging

    path = setup_logging()
    log.addHandler(__import__("logging").StreamHandler())
    log.info("Headless agent starting (admin=%s, log file %s)", is_admin(), path)
    up = Uploader()
    if not up.settings.registered:
        log.error("Not registered. Run: main.py --register https://SERVER TOKEN")
        return 1
    done = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: done.set())
    up.start()
    while not done.wait(1):
        pass
    up.stop()
    log.info("Headless agent stopped")
    return 0


def run_device_cli() -> int:
    from agent.device_info import collect_device_info
    info = collect_device_info()
    for k, v in info.system.items():
        print(f"{k:<30}{v}")
    print("\nNetwork adapters")
    for a in info.adapters:
        print(f"  {a.name} [{a.status}]  MAC {a.mac}  IPv4 {', '.join(a.ipv4) or '-'}  "
              f"Gateway {', '.join(a.gateway) or '-'}  DNS {', '.join(a.dns) or '-'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
