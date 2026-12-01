"""Tkinter GUI for the event log agent (same window on Windows and Linux).

Tabs:   Event Logs  |  Device Information
Tray:   closing the window hides it to the system tray; the agent keeps
        collecting in the background and pops up alerts for new
        Critical/Error events.
"""

from __future__ import annotations

import json
import platform
import queue
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
from typing import Callable, List, Optional

from . import __version__, get_collector, is_admin
from .device_info import DeviceInfo, collect_device_info
from .models import (ALL_CATEGORIES, ALL_LEVELS, CRITICAL, ERROR, INFO,
                     PRIORITY_LEVELS, WARNING, LogEntry, export_csv, export_json,
                     sort_by_priority)
from .platform_utils import (IS_WINDOWS, SingleInstance, autostart_enabled, log,
                             log_file_path, relaunch_elevated, set_autostart)
from .cloud import Uploader
from .cloud_tab import CloudTab
from .tray import TrayIcon, make_icon_image

TIME_RANGES = {"Last 1 hour": 1, "Last 24 hours": 24, "Last 7 days": 24 * 7,
               "Last 30 days": 24 * 30, "All time": None}
AUTO_INTERVALS = {"30 seconds": 30, "1 minute": 60, "5 minutes": 300, "15 minutes": 900}

LEVEL_LABEL = {CRITICAL: "⛔ Critical", ERROR: "✖ Error",
               WARNING: "⚠ Warning", INFO: "ℹ Information"}
LEVEL_COLORS = {   # (background, foreground)
    CRITICAL: ("#8b1a1a", "#ffffff"),
    ERROR: ("#fde2e2", "#9b1c1c"),
    WARNING: ("#fff4cc", "#7a5b00"),
    INFO: ("#ffffff", "#1f2937"),
}
BADGE_COLORS = {CRITICAL: "#8b1a1a", ERROR: "#c53030", WARNING: "#d69e2e", INFO: "#4a5568"}

COLUMNS = [  # id, heading, width, stretch
    ("level", "Priority", 120, False),
    ("time", "Timestamp", 160, False),
    ("category", "Category", 95, False),
    ("source", "Source", 190, False),
    ("code", "Event ID / Code", 140, False),
    ("description", "Description", 600, True),
]

ADAPTER_COLUMNS = [  # id, heading, width
    ("name", "Adapter", 150), ("status", "Status", 95), ("mac", "MAC Address", 150),
    ("ipv4", "IPv4 Address", 130), ("subnet", "Subnet Mask", 115),
    ("gateway", "Default Gateway", 150), ("dns", "DNS Servers", 150),
    ("dhcp", "DHCP", 160), ("speed", "Speed", 85), ("desc", "Description", 260),
    ("ipv6", "IPv6 Address(es)", 330),
]
DISK_COLUMNS = ["Drive", "Label", "File system", "Size", "Free", "Used %"]


class EventLogApp:
    def __init__(self, root: tk.Tk, start_hidden: bool = False,
                 startup_warning: Optional[str] = None,
                 instance: Optional[SingleInstance] = None) -> None:
        self.root = root
        self.instance = instance
        self.collector = get_collector()
        self.admin = is_admin()
        self.entries: List[LogEntry] = []
        self.visible: List[LogEntry] = []
        self.seen_keys: set = set()
        self.first_load = True
        self.collecting = False
        self.loading_device = False
        self.device: Optional[DeviceInfo] = None
        self.results: "queue.Queue" = queue.Queue()     # worker/tray -> Tk thread
        self.sort_col = None          # None = priority order
        self.sort_reverse = False
        self.auto_job = None
        self.hidden_hint_shown = False
        # plain copies of settings, safe to read from the tray thread
        self.flags = {"paused": False, "alerts": True, "autostart": False}

        root.title(f"Event Log Collection Agent v{__version__} - {self.collector.platform_name}")
        root.geometry("1400x860")
        root.minsize(1000, 620)
        self._set_window_icon()

        self._init_style()
        self._build_menu()
        self._build_header()
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=8, pady=(6, 0))
        self.logs_tab = ttk.Frame(self.notebook)
        self.device_tab = ttk.Frame(self.notebook)
        self.cloud_tab_frame = ttk.Frame(self.notebook)
        self.notebook.add(self.logs_tab, text="  Event Logs  ")
        self.notebook.add(self.device_tab, text="  Device Information  ")
        self.notebook.add(self.cloud_tab_frame, text="  Cloud  ")
        self._build_filters(self.logs_tab)
        self._build_summary(self.logs_tab)
        self._build_main(self.logs_tab)
        self._build_device_tab(self.device_tab)
        self._build_statusbar()

        # ---- cloud upload (runs in its own thread, independent of the view filters)
        self.uploader = Uploader()
        self.cloud = CloudTab(self.cloud_tab_frame, self, self.uploader)
        self.uploader.start()
        self.root.after(2000, self._poll_cloud)

        # ---- background / tray
        self.tray = TrayIcon(
            "Event Log Collection Agent", self.dispatch,
            actions={"show": self.show_window, "collect": self.refresh,
                     "device": self.show_device_tab, "pause": self.toggle_pause,
                     "alerts": self.toggle_alerts, "autostart": self.toggle_autostart,
                     "exit": self.exit_app},
            checks={"paused": lambda: self.flags["paused"],
                    "alerts": lambda: self.flags["alerts"],
                    "autostart": lambda: self.flags["autostart"]})
        self.root.protocol("WM_DELETE_WINDOW", self.hide_to_tray)
        self.root.report_callback_exception = lambda *exc: log.error(
            "Error in GUI callback", exc_info=exc)
        log.info("GUI started (admin=%s). Tray: %s", self.admin,
                 "OK" if self.tray.available else self.tray.error)
        if start_hidden and self.tray.available:
            self.root.withdraw()
            log.info("Started hidden in the tray (--background)")
        elif start_hidden:
            log.warning("--background requested but no tray icon; showing the window instead")

        self.root.after(100, self._poll_results)
        self.refresh()
        self.refresh_device_info()
        self._run_bg(lambda: autostart_enabled(), self._on_autostart_state)

        warnings = [w for w in (startup_warning, self.tray.error) if w]
        if warnings:
            self.root.after(1500, lambda: self.status_var.set("⚠ " + "   ".join(warnings)))
        if startup_warning and not start_hidden:
            self.root.after(800, lambda: messagebox.showwarning("Limited access", startup_warning))

    # ============================================================ threading
    def dispatch(self, fn: Callable) -> None:
        """Run `fn` on the Tk thread (safe to call from any thread)."""
        self.results.put(("call", fn))

    def _run_bg(self, work: Callable, done: Callable) -> None:
        def runner():
            try:
                res = work()
            except Exception as exc:
                res = exc
            self.results.put(("call", lambda: done(res)))
        threading.Thread(target=runner, daemon=True).start()

    def _poll_results(self) -> None:
        try:
            while True:
                kind, payload = self.results.get_nowait()
                try:
                    if kind == "call":
                        payload()
                    else:
                        self._on_collected(kind, payload)
                except Exception as exc:          # never let one error kill the loop
                    log.exception("Error while handling a background result")
                    self.status_var.set(f"Error: {exc}")
        except queue.Empty:
            pass
        self.root.after(150, self._poll_results)

    # =============================================================== layout
    def _set_window_icon(self) -> None:
        try:
            from PIL import ImageTk
            self._icon_img = ImageTk.PhotoImage(make_icon_image("idle", 64))
            self.root.iconphoto(True, self._icon_img)
        except Exception:
            pass

    def _init_style(self) -> None:
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        base = tkfont.nametofont("TkDefaultFont")
        base.configure(size=10)
        self.bold = base.copy()
        self.bold.configure(weight="bold")
        self.title_font = base.copy()
        self.title_font.configure(size=15, weight="bold")
        self.mono = "Consolas" if IS_WINDOWS else "DejaVu Sans Mono"
        rowh = int(tkfont.Font(font=base).metrics("linespace") * 1.6)
        style.configure("Treeview", rowheight=rowh, font=base)
        style.configure("Treeview.Heading", font=self.bold, padding=(4, 4))
        style.configure("Header.TFrame", background="#1e293b")
        style.configure("Header.TLabel", background="#1e293b", foreground="#ffffff")
        style.configure("Sub.TLabel", background="#1e293b", foreground="#cbd5e1")
        style.configure("Accent.TButton", font=self.bold)
        style.configure("TNotebook.Tab", font=self.bold, padding=(10, 5))

    def _build_menu(self) -> None:
        bar = tk.Menu(self.root)
        f = tk.Menu(bar, tearoff=False)
        f.add_command(label="Collect logs now", command=self.refresh, accelerator="F5")
        f.add_command(label="Export logs...", command=self._export)
        f.add_command(label="Export device information...", command=self._export_device)
        f.add_separator()
        f.add_command(label="Hide to tray", command=self.hide_to_tray)
        f.add_command(label="Exit", command=self.exit_app)
        bar.add_cascade(label="File", menu=f)

        v = tk.Menu(bar, tearoff=False)
        v.add_command(label="Event Logs", command=lambda: self.notebook.select(0))
        v.add_command(label="Device Information", command=self.show_device_tab)
        bar.add_cascade(label="View", menu=v)

        o = tk.Menu(bar, tearoff=False)
        self.autostart_var = tk.BooleanVar(value=False)
        self.alert_var = tk.BooleanVar(value=True)
        o.add_checkbutton(label="Start at login (in background)", variable=self.autostart_var,
                          command=lambda: self.toggle_autostart(self.autostart_var.get()))
        o.add_checkbutton(label="Pop-up alert on new Critical/Error", variable=self.alert_var,
                          command=self._sync_flags)
        bar.add_cascade(label="Options", menu=o)

        h = tk.Menu(bar, tearoff=False)
        h.add_command(label="Open agent log file", command=self._open_log)
        bar.add_cascade(label="Help", menu=h)
        self.root.config(menu=bar)
        self.root.bind("<F5>", lambda e: self.refresh())

    def _build_header(self) -> None:
        hdr = ttk.Frame(self.root, style="Header.TFrame", padding=(12, 6))
        hdr.pack(fill="x")
        left = ttk.Frame(hdr, style="Header.TFrame")
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, text="Multi-Platform Event Log Collection Agent",
                  style="Header.TLabel", font=self.title_font).pack(anchor="w")
        rights = "Administrator" if IS_WINDOWS else "root"
        priv = f"✔ Running as {rights}" if self.admin else f"⚠ Not running as {rights}"
        self.header_var = tk.StringVar()
        self._header_base = (f"Host: {self.collector.host}   |   OS: {platform.system()} "
                             f"{platform.release()}   |   {priv}")
        self.header_var.set(self._header_base)
        ttk.Label(left, textvariable=self.header_var, style="Sub.TLabel").pack(anchor="w")
        if not self.admin:
            ttk.Button(hdr, text=f"Restart as {rights}",
                       command=self._restart_as_admin).pack(side="right")

    def _build_filters(self, parent) -> None:
        box = ttk.LabelFrame(parent, text="Filters", padding=(10, 6))
        box.pack(fill="x", padx=4, pady=(6, 4))

        row1 = ttk.Frame(box)
        row1.pack(fill="x")
        ttk.Label(row1, text="Log type:", font=self.bold).pack(side="left")
        self.cat_vars = {}
        for cat in ALL_CATEGORIES:
            v = tk.BooleanVar(value=True)
            ttk.Checkbutton(row1, text=cat, variable=v, command=self.refresh).pack(side="left", padx=6)
            self.cat_vars[cat] = v
        ttk.Separator(row1, orient="vertical").pack(side="left", fill="y", padx=14)
        ttk.Label(row1, text="Priority:", font=self.bold).pack(side="left")
        self.level_vars = {}
        for lvl in ALL_LEVELS:
            v = tk.BooleanVar(value=lvl in PRIORITY_LEVELS)
            ttk.Checkbutton(row1, text=lvl, variable=v, command=self.refresh).pack(side="left", padx=6)
            self.level_vars[lvl] = v
        ttk.Checkbutton(row1, text="Pop-up alert on new Critical/Error",
                        variable=self.alert_var, command=self._sync_flags).pack(side="right", padx=8)

        row2 = ttk.Frame(box)
        row2.pack(fill="x", pady=(6, 0))
        ttk.Label(row2, text="Time range:").pack(side="left")
        self.range_var = tk.StringVar(value="Last 7 days")
        cb = ttk.Combobox(row2, textvariable=self.range_var, values=list(TIME_RANGES),
                          state="readonly", width=13)
        cb.pack(side="left", padx=(4, 12))
        cb.bind("<<ComboboxSelected>>", lambda e: self.refresh())

        ttk.Label(row2, text="Max events per log:").pack(side="left")
        self.limit_var = tk.IntVar(value=500)
        ttk.Spinbox(row2, from_=50, to=10000, increment=50, textvariable=self.limit_var,
                    width=7).pack(side="left", padx=(4, 12))

        ttk.Label(row2, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *a: self._apply_view())
        ttk.Entry(row2, textvariable=self.search_var, width=28).pack(side="left", padx=(4, 12))

        self.refresh_btn = ttk.Button(row2, text="↻ Collect Logs", style="Accent.TButton",
                                      command=self.refresh)
        self.refresh_btn.pack(side="left", padx=4)
        ttk.Button(row2, text="Export...", command=self._export).pack(side="left", padx=4)

        ttk.Separator(row2, orient="vertical").pack(side="left", fill="y", padx=12)
        self.auto_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="Auto-refresh every", variable=self.auto_var,
                        command=self._on_auto_toggle).pack(side="left")
        self.interval_var = tk.StringVar(value="1 minute")
        icb = ttk.Combobox(row2, textvariable=self.interval_var, values=list(AUTO_INTERVALS),
                           state="readonly", width=10)
        icb.pack(side="left", padx=4)
        icb.bind("<<ComboboxSelected>>", lambda e: self._schedule_auto())

    def _build_summary(self, parent) -> None:
        bar = ttk.Frame(parent, padding=(4, 2))
        bar.pack(fill="x")
        self.badges = {}
        for lvl in ALL_LEVELS:
            lbl = tk.Label(bar, text=f"{lvl}: 0", bg=BADGE_COLORS[lvl], fg="white",
                           font=self.bold, padx=10, pady=3)
            lbl.pack(side="left", padx=(0, 6))
            self.badges[lvl] = lbl
        self.total_lbl = ttk.Label(bar, text="Total shown: 0", font=self.bold)
        self.total_lbl.pack(side="left", padx=10)
        self.banner = tk.Label(bar, text="", fg="white", bg=self.root.cget("bg"),
                               font=self.bold, padx=10, pady=3)
        self.banner.pack(side="right")

    def _build_main(self, parent) -> None:
        paned = ttk.PanedWindow(parent, orient="vertical")
        paned.pack(fill="both", expand=True, padx=4, pady=4)

        table = ttk.Frame(paned)
        self.tree = ttk.Treeview(table, columns=[c[0] for c in COLUMNS], show="headings",
                                 selectmode="browse")
        for cid, heading, width, stretch in COLUMNS:
            self.tree.heading(cid, text=heading, command=lambda c=cid: self._sort_by(c))
            self.tree.column(cid, width=width, minwidth=60, stretch=stretch, anchor="w")
        for lvl, (bg, fg) in LEVEL_COLORS.items():
            self.tree.tag_configure(lvl, background=bg, foreground=fg)
        _grid_with_scrollbars(table, self.tree)
        self.tree.bind("<<TreeviewSelect>>", self._show_details)
        paned.add(table, weight=3)

        detail = ttk.LabelFrame(paned, text="Event details", padding=4)
        self.detail = self._make_text(detail, height=10)
        paned.add(detail, weight=1)

    def _make_text(self, parent, height: int) -> tk.Text:
        txt = tk.Text(parent, wrap="word", height=height, font=(self.mono, 10),
                      relief="flat", bg="#f8fafc", padx=8, pady=6)
        sb = ttk.Scrollbar(parent, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set, state="disabled")
        txt.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        txt.tag_configure("key", font=(self.mono, 10, "bold"))
        return txt

    def _build_statusbar(self) -> None:
        self.status_var = tk.StringVar(value="Ready")
        bar = ttk.Frame(self.root, relief="sunken", padding=(8, 2))
        bar.pack(fill="x", side="bottom")
        ttk.Label(bar, textvariable=self.status_var).pack(side="left")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=140)
        self.progress.pack(side="right")

    # ========================================================= device tab
    def _build_device_tab(self, parent) -> None:
        top = ttk.Frame(parent, padding=(4, 6))
        top.pack(fill="x")
        self.dev_refresh_btn = ttk.Button(top, text="↻ Refresh", style="Accent.TButton",
                                          command=self.refresh_device_info)
        self.dev_refresh_btn.pack(side="left")
        ttk.Button(top, text="Copy to clipboard", command=self._copy_device).pack(side="left", padx=6)
        ttk.Button(top, text="Export JSON...", command=self._export_device).pack(side="left")
        self.dev_status = ttk.Label(top, text="")
        self.dev_status.pack(side="left", padx=12)

        # Big "at a glance" line with IP + MAC
        self.dev_glance = tk.Label(parent, text="", anchor="w", justify="left", font=self.bold,
                                   bg="#e0f2fe", fg="#0c4a6e", padx=12, pady=8)
        self.dev_glance.pack(fill="x", padx=4, pady=(0, 6))

        paned = ttk.PanedWindow(parent, orient="vertical")
        paned.pack(fill="both", expand=True, padx=4, pady=(0, 4))

        upper = ttk.PanedWindow(paned, orient="horizontal")
        sysbox = ttk.LabelFrame(upper, text="System", padding=4)
        self.sys_tree = ttk.Treeview(sysbox, columns=("k", "v"), show="headings", height=7)
        self.sys_tree.heading("k", text="Property")
        self.sys_tree.heading("v", text="Value")
        self.sys_tree.column("k", width=210, stretch=False)
        self.sys_tree.column("v", width=480, stretch=True)
        self.sys_tree.tag_configure("hi", background="#dcfce7", font=self.bold)
        _grid_with_scrollbars(sysbox, self.sys_tree)
        upper.add(sysbox, weight=3)

        diskbox = ttk.LabelFrame(upper, text="Storage", padding=4)
        self.disk_tree = ttk.Treeview(diskbox, columns=DISK_COLUMNS, show="headings", height=7)
        for c in DISK_COLUMNS:
            self.disk_tree.heading(c, text=c)
            self.disk_tree.column(c, width=90, anchor="w")
        _grid_with_scrollbars(diskbox, self.disk_tree)
        upper.add(diskbox, weight=2)
        paned.add(upper, weight=1)

        netbox = ttk.LabelFrame(paned, text="Network adapters  (★ = primary adapter, the one with "
                                           "the default gateway)", padding=4)
        dbox = ttk.Frame(netbox, height=120)
        dbox.pack(side="bottom", fill="x", pady=(4, 0))
        dbox.pack_propagate(False)
        self.net_detail = self._make_text(dbox, height=5)
        nettable = ttk.Frame(netbox)
        nettable.pack(fill="both", expand=True)
        self.net_tree = ttk.Treeview(nettable, columns=[c[0] for c in ADAPTER_COLUMNS],
                                     show="headings", height=6, selectmode="browse")
        for cid, heading, width in ADAPTER_COLUMNS:
            self.net_tree.heading(cid, text=heading)
            self.net_tree.column(cid, width=width, minwidth=60, stretch=False, anchor="w")
        self.net_tree.tag_configure("primary", background="#dcfce7", font=self.bold)
        self.net_tree.tag_configure("down", foreground="#94a3b8")
        _grid_with_scrollbars(nettable, self.net_tree)
        self.net_tree.bind("<<TreeviewSelect>>", self._show_adapter)
        paned.add(netbox, weight=1)

    def show_device_tab(self) -> None:
        self.show_window()
        self.notebook.select(self.device_tab)

    def refresh_device_info(self) -> None:
        if self.loading_device:
            return
        self.loading_device = True
        self.dev_refresh_btn.state(["disabled"])
        self.dev_status.configure(text="Reading device information...")
        self._run_bg(collect_device_info, self._on_device_info)

    def _on_device_info(self, info) -> None:
        self.loading_device = False
        self.dev_refresh_btn.state(["!disabled"])
        if isinstance(info, Exception):
            self.dev_status.configure(text=f"Failed: {info}")
            return
        self.device = info
        prim = info.primary_adapter

        self.sys_tree.delete(*self.sys_tree.get_children())
        highlight = {"Primary IPv4 address", "Primary MAC address", "Hostname"}
        for k, v in info.system.items():
            self.sys_tree.insert("", "end", values=(k, v), tags=("hi",) if k in highlight else ())

        self.disk_tree.delete(*self.disk_tree.get_children())
        for d in info.disks:
            self.disk_tree.insert("", "end", values=[d.get(c, "") for c in DISK_COLUMNS])

        self.net_tree.delete(*self.net_tree.get_children())
        for i, a in enumerate(info.adapters):
            tags = ("primary",) if a is prim else (("down",) if a.status.lower() != "up" else ())
            self.net_tree.insert("", "end", iid=str(i), tags=tags, values=(
                ("★ " if a is prim else "") + a.name, a.status, a.mac or "-",
                ", ".join(a.ipv4) or "-", ", ".join(a.subnet) or "-",
                ", ".join(a.gateway) or "-", ", ".join(a.dns) or "-", a.dhcp or "-",
                a.speed or "-", a.description, ", ".join(a.ipv6) or "-"))
        if info.adapters:
            sel = str(info.adapters.index(prim)) if prim else "0"
            self.net_tree.selection_set(sel)

        if prim:
            glance = (f"Hostname: {info.system.get('Hostname', '')}      IP address: "
                      f"{', '.join(prim.ipv4)}      MAC address: {prim.mac}      "
                      f"Adapter: {prim.name}      Gateway: {', '.join(prim.gateway) or '-'}")
            self.header_var.set(f"{self._header_base}   |   IP: {', '.join(prim.ipv4)}   |   "
                                f"MAC: {prim.mac}")
        else:
            glance = "No connected network adapter found."
        self.dev_glance.configure(text=glance)
        msg = f"Updated {datetime.now():%H:%M:%S}"
        if info.errors:
            msg += "   ⚠ " + "; ".join(info.errors)
        self.dev_status.configure(text=msg)

    def _show_adapter(self, _e=None) -> None:
        sel = self.net_tree.selection()
        if not self.device or not sel:
            return
        a = self.device.adapters[int(sel[0])]
        rows = [("Adapter", a.name), ("Description", a.description), ("Status", a.status),
                ("MAC address", a.mac), ("IPv4", ", ".join(a.ipv4)),
                ("Subnet mask", ", ".join(a.subnet)), ("Gateway", ", ".join(a.gateway)),
                ("DNS servers", ", ".join(a.dns)), ("DHCP", a.dhcp), ("Speed", a.speed),
                ("IPv6", ", ".join(a.ipv6))]
        self._fill_text(self.net_detail, rows)

    def _device_text(self) -> str:
        d = self.device
        lines = ["== System =="] + [f"{k}: {v}" for k, v in d.system.items()]
        lines.append("\n== Network adapters ==")
        for a in d.adapters:
            lines += [f"[{a.name}] {a.description}", f"  Status: {a.status}", f"  MAC: {a.mac}",
                      f"  IPv4: {', '.join(a.ipv4)}  Subnet: {', '.join(a.subnet)}",
                      f"  Gateway: {', '.join(a.gateway)}  DNS: {', '.join(a.dns)}",
                      f"  IPv6: {', '.join(a.ipv6)}", ""]
        lines.append("== Storage ==")
        lines += [", ".join(f"{k}: {v}" for k, v in disk.items()) for disk in d.disks]
        return "\n".join(lines)

    def _copy_device(self) -> None:
        if not self.device:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._device_text())
        self.dev_status.configure(text="Copied to clipboard")

    def _export_device(self) -> None:
        if not self.device:
            messagebox.showinfo("Export", "Device information is still loading.")
            return
        path = filedialog.asksaveasfilename(
            title="Export device information", defaultextension=".json",
            initialfile=f"device_{self.collector.host}_{datetime.now():%Y%m%d_%H%M%S}",
            filetypes=[("JSON file", "*.json"), ("Text file", "*.txt")])
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                if path.lower().endswith(".txt"):
                    fh.write(self._device_text())
                else:
                    json.dump(self.device.to_dict(), fh, indent=2, ensure_ascii=False)
            self.status_var.set(f"Device information saved to {path}")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    # ============================================================ collection
    def refresh(self) -> None:
        if self.collecting:
            return
        cats = [c for c, v in self.cat_vars.items() if v.get()]
        levels = [l for l, v in self.level_vars.items() if v.get()]
        if not cats or not levels:
            self.entries = []
            self._apply_view()
            self.status_var.set("Select at least one log type and one priority.")
            return
        try:
            limit = max(10, int(self.limit_var.get()))
        except (tk.TclError, ValueError):
            limit = 500
        hours = TIME_RANGES.get(self.range_var.get(), 24)

        self.collecting = True
        self.refresh_btn.state(["disabled"])
        self.progress.start(12)
        self.status_var.set("Collecting logs from the operating system...")

        def worker():
            try:
                self.results.put(("ok", self.collector.collect(cats, levels, hours, limit)))
            except Exception as exc:
                self.results.put(("error", exc))

        threading.Thread(target=worker, daemon=True).start()

    def _on_collected(self, kind, payload) -> None:
        self.collecting = False
        self.refresh_btn.state(["!disabled"])
        self.progress.stop()
        if kind == "error":
            log.error("Collection failed: %r", payload)
            self.status_var.set(f"Collection failed: {payload}")
            self._schedule_auto()
            return

        self.entries = payload.entries
        new_alerts = [e for e in self.entries
                      if e.level in (CRITICAL, ERROR) and e.key not in self.seen_keys]
        self.seen_keys.update(e.key for e in self.entries)

        self._apply_view()
        msg = f"Collected {len(self.entries)} events at {datetime.now():%H:%M:%S}"
        if payload.warnings:
            msg += "   |   ⚠ " + "   ".join(payload.warnings)
        self.status_var.set(msg)
        log.info("Collected %d events, %d new critical/error%s", len(self.entries), len(new_alerts),
                 ("; warnings: " + " | ".join(payload.warnings)) if payload.warnings else "")
        self._update_tray()

        if new_alerts and not self.first_load and self.flags["alerts"]:
            self._show_alert(sort_by_priority(new_alerts))
        self.first_load = False
        self._schedule_auto()

    def _schedule_auto(self) -> None:
        if self.auto_job:
            self.root.after_cancel(self.auto_job)
            self.auto_job = None
        if self.auto_var.get():
            secs = AUTO_INTERVALS.get(self.interval_var.get(), 60)
            self.auto_job = self.root.after(secs * 1000, self.refresh)

    def _on_auto_toggle(self) -> None:
        self._sync_flags()
        self._schedule_auto()
        self._update_tray()

    def _sync_flags(self) -> None:
        self.flags["paused"] = not self.auto_var.get()
        self.flags["alerts"] = self.alert_var.get()
        self.tray.refresh_menu()

    # ================================================================ tray
    def _update_tray(self) -> None:
        counts = {lvl: 0 for lvl in ALL_LEVELS}
        for e in self.entries:
            counts[e.level] = counts.get(e.level, 0) + 1
        if self.flags["paused"]:
            status = "idle"
        elif counts[CRITICAL]:
            status = "critical"
        elif counts[ERROR]:
            status = "error"
        elif counts[WARNING]:
            status = "warning"
        else:
            status = "ok"
        tip = (f"Event Log Agent{' (paused)' if self.flags['paused'] else ''}\n"
               f"{counts[CRITICAL]} critical, {counts[ERROR]} errors, {counts[WARNING]} warnings\n"
               f"{self.cloud.state_text()}")
        self.tray.set_status(status, tip)

    def _poll_cloud(self) -> None:
        try:
            self.cloud.refresh()
        finally:
            self.root.after(2000, self._poll_cloud)

    def show_window(self) -> None:
        self.root.deiconify()
        self.root.state("normal")
        self.root.lift()
        self.root.attributes("-topmost", True)
        self.root.after(300, lambda: self.root.attributes("-topmost", False))
        self.root.focus_force()

    def hide_to_tray(self) -> None:
        if not self.tray.available:
            if messagebox.askyesno("Exit", "The tray icon is not available, so closing the "
                                           "window stops the agent.\n\n"
                                           f"{self.tray.error}\n\nExit now?"):
                self.exit_app()
            return
        self.root.withdraw()
        log.info("Window hidden; agent keeps running in the tray")
        if not self.hidden_hint_shown:
            self.hidden_hint_shown = True
            self.tray.notify("Still running in the background",
                             "The Event Log Agent keeps monitoring. Use the tray icon to "
                             "open it or exit.")

    def toggle_pause(self) -> None:
        self.auto_var.set(not self.auto_var.get())
        self._on_auto_toggle()
        if self.auto_var.get():
            self.refresh()

    def toggle_alerts(self) -> None:
        self.alert_var.set(not self.alert_var.get())
        self._sync_flags()

    def toggle_autostart(self, enable: Optional[bool] = None) -> None:
        if enable is None:
            enable = not self.flags["autostart"]
        self.status_var.set(("Enabling" if enable else "Disabling") + " start at login...")
        self._run_bg(lambda: set_autostart(enable), lambda err: self._on_autostart_set(enable, err))

    def _on_autostart_set(self, enable: bool, err) -> None:
        if err:
            messagebox.showerror("Start at login", str(err))
            self._run_bg(autostart_enabled, self._on_autostart_state)
            return
        self._on_autostart_state(enable)
        self.status_var.set("Start at login " + ("enabled" if enable else "disabled") +
                            (" (runs as Administrator, hidden in the tray)" if enable and IS_WINDOWS else ""))

    def _on_autostart_state(self, state) -> None:
        state = bool(state) if not isinstance(state, Exception) else False
        self.flags["autostart"] = state
        self.autostart_var.set(state)
        self.tray.refresh_menu()

    def exit_app(self) -> None:
        log.info("Exit requested from the menu/tray")
        self.uploader.stop()
        self.tray.stop()
        if self.instance:
            self.instance.release()
        self.root.after(50, self.root.destroy)

    # ================================================================== view
    def _apply_view(self) -> None:
        term = self.search_var.get().strip().lower()
        rows = self.entries
        if term:
            rows = [e for e in rows if term in e.description.lower() or term in e.source.lower()
                    or term in e.code.lower() or term in e.category.lower()]
        rows = sort_by_priority(rows)            # priority events always on top...
        if self.sort_col:                        # ...unless the user clicks a column
            keyf = {
                "time": lambda e: e.timestamp,
                "category": lambda e: e.category,
                "source": lambda e: e.source.lower(),
                "code": lambda e: (len(e.code), e.code),
                "description": lambda e: e.description.lower(),
            }[self.sort_col]
            rows = sorted(rows, key=keyf, reverse=self.sort_reverse)
        self.visible = rows

        self.tree.delete(*self.tree.get_children())
        for i, e in enumerate(rows):
            self.tree.insert("", "end", iid=str(i), tags=(e.level,), values=(
                LEVEL_LABEL.get(e.level, e.level),
                e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                e.category, e.source, e.code, e.short_description))

        counts = {lvl: 0 for lvl in ALL_LEVELS}
        for e in rows:
            counts[e.level] = counts.get(e.level, 0) + 1
        for lvl, lbl in self.badges.items():
            lbl.configure(text=f"{lvl}: {counts[lvl]}")
        self.total_lbl.configure(text=f"Total shown: {len(rows)}")
        if counts[CRITICAL]:
            self.banner.configure(text=f"⛔ {counts[CRITICAL]} CRITICAL event(s) need attention",
                                  bg=BADGE_COLORS[CRITICAL])
        elif counts[ERROR]:
            self.banner.configure(text=f"✖ {counts[ERROR]} error(s) found", bg=BADGE_COLORS[ERROR])
        else:
            self.banner.configure(text="✔ No critical or error events", bg="#2f855a")

        self._update_heading_arrows()
        self._show_details()

    def _sort_by(self, col: str) -> None:
        if col == "level":                       # back to priority order
            self.sort_col, self.sort_reverse = None, False
        elif self.sort_col == col:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_col, self.sort_reverse = col, col == "time"
        self._apply_view()

    def _update_heading_arrows(self) -> None:
        for cid, heading, *_ in COLUMNS:
            arrow = ""
            if self.sort_col is None and cid == "level":
                arrow = " ▲"
            elif cid == self.sort_col:
                arrow = " ▼" if self.sort_reverse else " ▲"
            self.tree.heading(cid, text=heading + arrow)

    def _fill_text(self, widget: tk.Text, rows, extra: Callable[[tk.Text], None] = None) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        for k, v in rows:
            widget.insert("end", f"{k:<17}", "key")
            widget.insert("end", f"{v}\n")
        if extra:
            extra(widget)
        widget.configure(state="disabled")

    def _show_details(self, _event=None) -> None:
        sel = self.tree.selection()
        if not (sel and int(sel[0]) < len(self.visible)):
            self._fill_text(self.detail, [], lambda w: w.insert("end", "Select an event to see its full details."))
            return
        e = self.visible[int(sel[0])]
        rows = [("Priority", e.level), ("Timestamp", e.timestamp.strftime("%Y-%m-%d %H:%M:%S %Z")),
                ("Category", e.category), ("Source", e.source), ("Event ID / Code", e.code),
                ("Log", e.log_name), ("Host", e.host), ("Platform", e.platform),
                ("Record ID", e.record_id)]

        def extra(w: tk.Text):
            w.insert("end", "\nDescription\n", "key")
            w.insert("end", e.description.strip() + "\n")
            if e.details:
                w.insert("end", "\nAdditional details\n", "key")
                for k, v in e.details.items():
                    if isinstance(v, dict):
                        w.insert("end", f"  {k}:\n")
                        for k2, v2 in v.items():
                            w.insert("end", f"      {k2}: {v2}\n")
                    else:
                        w.insert("end", f"  {k}: {v}\n")

        self._fill_text(self.detail, rows, extra)

    # ================================================================ alerts
    def _show_alert(self, alerts: List[LogEntry]) -> None:
        """Always-on-top pop-up in the bottom-right corner (shown even when the
        main window is hidden in the tray) plus a tray notification."""
        worst = alerts[0].level
        self.tray.notify(f"{len(alerts)} new {worst.lower()} event(s)",
                         "\n".join(f"[{e.level}] {e.source} ({e.code})" for e in alerts[:3]))
        self.root.bell()
        top = tk.Toplevel(self.root)
        top.overrideredirect(True)
        top.attributes("-topmost", True)
        bg = BADGE_COLORS[worst]
        frame = tk.Frame(top, bg=bg, padx=14, pady=10)
        frame.pack(fill="both", expand=True)
        tk.Label(frame, text=f"⛔ {len(alerts)} new critical/error event(s) detected",
                 bg=bg, fg="white", font=self.bold).pack(anchor="w")
        for e in alerts[:5]:
            tk.Label(frame, text=f"[{e.level}] {e.timestamp:%H:%M:%S}  {e.source} ({e.code})",
                     bg=bg, fg="white", anchor="w", justify="left",
                     wraplength=420).pack(anchor="w", pady=(4, 0))
        if len(alerts) > 5:
            tk.Label(frame, text=f"... and {len(alerts) - 5} more", bg=bg, fg="white").pack(anchor="w")
        tk.Label(frame, text="Click to view", bg=bg, fg="#fde68a").pack(anchor="e", pady=(6, 0))

        def open_main(_e=None):
            top.destroy()
            self.show_window()
            self.notebook.select(self.logs_tab)
            self._sort_by("level")
            if self.tree.get_children():
                self.tree.selection_set("0")
                self.tree.see("0")

        for w in [top, frame] + list(frame.winfo_children()):
            w.bind("<Button-1>", open_main)
        top.update_idletasks()
        w, h = top.winfo_reqwidth(), top.winfo_reqheight()
        x = top.winfo_screenwidth() - w - 24
        y = top.winfo_screenheight() - h - 70
        top.geometry(f"+{x}+{y}")
        top.after(10000, lambda: top.winfo_exists() and top.destroy())

    # ================================================================ misc
    def _export(self) -> None:
        if not self.visible:
            messagebox.showinfo("Export", "There are no events to export.")
            return
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Export events", defaultextension=".csv",
            initialfile=f"eventlog_{self.collector.host}_{stamp}",
            filetypes=[("CSV file", "*.csv"), ("JSON file", "*.json")])
        if not path:
            return
        try:
            if path.lower().endswith(".json"):
                export_json(self.visible, path)
            else:
                export_csv(self.visible, path)
            self.status_var.set(f"Exported {len(self.visible)} events to {path}")
        except OSError as exc:
            messagebox.showerror("Export failed", str(exc))

    def _open_log(self) -> None:
        path = log_file_path()
        try:
            if IS_WINDOWS:
                import os
                os.startfile(path)
            else:
                import subprocess
                subprocess.Popen(["xdg-open", path])
        except OSError:
            messagebox.showinfo("Agent log", f"Log file:\n{path}")

    def _restart_as_admin(self) -> None:
        # Free the single-instance lock so the elevated copy can start.
        self.uploader.stop()
        self.tray.stop()
        if self.instance:
            self.instance.release()
        self.root.withdraw()
        args = [a for a in sys.argv[1:] if a not in ("--elevated", "--background")]
        if relaunch_elevated(args):
            self.root.destroy()
            return
        # cancelled: carry on as before
        if self.instance:
            self.instance.acquire(lambda: self.dispatch(self.show_window))
        self.uploader = self.cloud.up = Uploader()
        self.uploader.start()
        self.root.deiconify()
        messagebox.showwarning("Not elevated", "The permission prompt was cancelled.")


def _grid_with_scrollbars(parent, tree: ttk.Treeview) -> None:
    vsb = ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
    hsb = ttk.Scrollbar(parent, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    parent.rowconfigure(0, weight=1)
    parent.columnconfigure(0, weight=1)


def run(start_hidden: bool = False, startup_warning: Optional[str] = None,
        instance: Optional[SingleInstance] = None) -> None:
    if IS_WINDOWS:
        try:                                     # crisp text on high-DPI screens
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("EventLogAgent")
        except Exception:
            pass
    root = tk.Tk()
    app = EventLogApp(root, start_hidden, startup_warning, instance)
    if instance:
        instance.on_show = lambda: app.dispatch(app.show_window)
    root.mainloop()
