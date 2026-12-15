"""'Cloud' tab of the agent GUI: connect this device to the Event Log Server
and show the upload status."""

from __future__ import annotations

import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from .cloud import (CloudClient, CloudError, CloudSettings, Uploader, is_insecure_url,
                    register_agent)
from .models import ALL_LEVELS, PRIORITY_LEVELS

STATE_STYLE = {   # state -> (label, background)
    "online": ("● Connected - logs are being sent", "#2f855a"),
    "offline": ("● Server unreachable - logs are queued and will be sent later", "#d69e2e"),
    "unauthorised": ("● Rejected by server - register this device again", "#c53030"),
    "error": ("● Error - see details below", "#c53030"),
    "paused": ("● Sending paused", "#64748b"),
    "not registered": ("● Not connected to a server", "#64748b"),
}
LEVEL_CHOICES = {"Critical, Error and Warning": list(PRIORITY_LEVELS),
                 "All levels (includes Information)": list(ALL_LEVELS)}
BACKFILL_CHOICES = {"Last 24 hours": 24, "Last 7 days": 168, "Last 30 days": 720}


class CloudTab:
    def __init__(self, parent, app, uploader: Uploader) -> None:
        self.app = app
        self.up = uploader
        self.busy = False
        bold = app.bold

        # ---------------------------------------------------------- status
        self.state_lbl = tk.Label(parent, text="", fg="white", font=bold, anchor="w",
                                  padx=12, pady=8)
        self.state_lbl.pack(fill="x", padx=4, pady=(8, 6))

        # ---------------------------------------------------- connect box
        self.conn = ttk.LabelFrame(parent, text="Connect to server", padding=10)
        self.conn.pack(fill="x", padx=4, pady=4)
        ttk.Label(self.conn, text="Server URL:").grid(row=0, column=0, sticky="w")
        self.url_var = tk.StringVar(value=uploader.settings.server_url or "https://")
        ttk.Entry(self.conn, textvariable=self.url_var, width=55).grid(row=0, column=1, sticky="we", padx=6)
        ttk.Button(self.conn, text="Test connection", command=self._test).grid(row=0, column=2, padx=4)
        ttk.Label(self.conn, text="Enrollment token:").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.token_var = tk.StringVar()
        ttk.Entry(self.conn, textvariable=self.token_var, width=55, show="•").grid(
            row=1, column=1, sticky="we", padx=6, pady=(6, 0))
        self.reg_btn = ttk.Button(self.conn, text="Register this device", style="Accent.TButton",
                                  command=self._register)
        self.reg_btn.grid(row=1, column=2, padx=4, pady=(6, 0))
        ttk.Label(self.conn, foreground="#475569",
                  text="Get the enrollment token on the website: "
                       "Devices > Add device (valid 48 hours, works once).").grid(row=2, column=1, sticky="w",
                                                                 padx=6, pady=(4, 0))
        self.conn.columnconfigure(1, weight=1)

        # -------------------------------------------------- registered box
        self.info = ttk.LabelFrame(parent, text="This device", padding=10)
        self.info.pack(fill="x", padx=4, pady=4)
        self.info_vars = {}
        rows = [("server", "Server"), ("agent_id", "Agent ID"), ("key_pointer", "API key"),
                ("last_heartbeat", "Last contact"),
                ("last_upload", "Last upload"), ("sent_session", "Events sent (this session)"),
                ("queued", "Waiting in offline queue"), ("last_error", "Last error")]
        for i, (key, label) in enumerate(rows):
            ttk.Label(self.info, text=label + ":", font=bold).grid(row=i, column=0, sticky="w", pady=1)
            v = tk.StringVar(value="-")
            ttk.Label(self.info, textvariable=v, wraplength=700).grid(row=i, column=1, sticky="w",
                                                                      padx=8, pady=1)
            self.info_vars[key] = v
        btns = ttk.Frame(self.info)
        btns.grid(row=len(rows), column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Button(btns, text="↻ Send now", command=self.up.send_now).pack(side="left")
        ttk.Button(btns, text="Disconnect from server", command=self._disconnect).pack(side="left", padx=8)
        # same variable as Options > Start at login, so both always agree
        ttk.Checkbutton(self.info, text="Start the agent automatically when I log in "
                                        "(runs hidden in the tray and keeps sending logs)",
                        variable=app.autostart_var,
                        command=lambda: app.toggle_autostart(app.autostart_var.get())).grid(
            row=len(rows) + 1, column=0, columnspan=2, sticky="w", pady=(8, 0))

        # ------------------------------------------------------- options
        opts = ttk.LabelFrame(parent, text="What to send", padding=10)
        opts.pack(fill="x", padx=4, pady=4)
        s = uploader.settings
        self.enabled_var = tk.BooleanVar(value=s.enabled)
        ttk.Checkbutton(opts, text="Send logs to the cloud server", variable=self.enabled_var,
                        command=self._save_options).grid(row=0, column=0, columnspan=2, sticky="w")
        ttk.Label(opts, text="Priority levels:").grid(row=1, column=0, sticky="w", pady=(6, 0))
        current = next((k for k, v in LEVEL_CHOICES.items() if set(v) == set(s.send_levels)),
                       "Critical, Error and Warning")
        self.levels_var = tk.StringVar(value=current)
        cb = ttk.Combobox(opts, textvariable=self.levels_var, values=list(LEVEL_CHOICES),
                          state="readonly", width=34)
        cb.grid(row=1, column=1, sticky="w", padx=6, pady=(6, 0))
        cb.bind("<<ComboboxSelected>>", lambda e: self._save_options())
        ttk.Label(opts, text="History sent on first connect:").grid(row=2, column=0, sticky="w", pady=(6, 0))
        bf = next((k for k, v in BACKFILL_CHOICES.items() if v == s.backfill_hours), "Last 24 hours")
        self.backfill_var = tk.StringVar(value=bf)
        cb2 = ttk.Combobox(opts, textvariable=self.backfill_var, values=list(BACKFILL_CHOICES),
                           state="readonly", width=34)
        cb2.grid(row=2, column=1, sticky="w", padx=6, pady=(6, 0))
        cb2.bind("<<ComboboxSelected>>", lambda e: self._save_options())
        ttk.Label(opts, foreground="#475569",
                  text="All four log types (Application, System, Security, Network) are sent. "
                       "Logs are sent over HTTPS, compressed, and kept in a local queue while "
                       "the server is unreachable.", wraplength=900).grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))

        self.refresh()

    # ------------------------------------------------------------ display
    def refresh(self) -> None:
        snap = self.up.snapshot()
        text, bg = STATE_STYLE.get(str(snap["state"]), (str(snap["state"]), "#64748b"))
        self.state_lbl.configure(text=text, bg=bg)

        if snap["registered"]:
            self.conn.configure(text="Connect to a different server (registers again)")
        fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S") if isinstance(d, datetime) else "-"
        self.info_vars["server"].set(snap["server_url"] or "-")
        self.info_vars["agent_id"].set(snap["agent_id"] or "-")
        self.info_vars["key_pointer"].set(snap["key_pointer"] or "-")
        self.info_vars["last_heartbeat"].set(fmt(snap["last_heartbeat"]))
        self.info_vars["last_upload"].set(fmt(snap["last_upload"]))
        self.info_vars["sent_session"].set(str(snap["sent_session"]))
        self.info_vars["queued"].set(str(snap["queued"]))
        self.info_vars["last_error"].set(snap["last_error"] or "-")

    def state_text(self) -> str:
        """Short text for the tray tooltip."""
        snap = self.up.snapshot()
        return {"online": "Cloud: connected", "offline": f"Cloud: offline ({snap['queued']} queued)",
                "unauthorised": "Cloud: rejected", "paused": "Cloud: paused"}.get(
            str(snap["state"]), "Cloud: not connected")

    # ------------------------------------------------------------ actions
    def _check_url(self) -> str:
        url = self.url_var.get().strip()
        if not url or url in ("https://", "http://"):
            messagebox.showwarning("Server URL", "Enter the server address, e.g. https://logs.example.com")
            return ""
        if is_insecure_url(url) and not messagebox.askyesno(
                "Insecure connection",
                "This address uses plain http://, so logs would travel unencrypted.\n"
                "Only use http:// for local testing.\n\nContinue anyway?"):
            return ""
        return url

    def _test(self) -> None:
        url = self._check_url()
        if not url:
            return
        self.app.status_var.set(f"Testing connection to {url} ...")
        self.app._run_bg(lambda: CloudClient(url, timeout=10).health(), self._on_test)

    def _on_test(self, res) -> None:
        if isinstance(res, Exception):
            self.app.status_var.set(f"Connection test failed: {res}")
            messagebox.showerror("Connection test", f"Could not reach the server:\n\n{res}")
        else:
            self.app.status_var.set(f"Server reachable (version {res.get('version', '?')})")
            messagebox.showinfo("Connection test", f"The server is reachable.\nVersion: {res.get('version', '?')}")

    def _register(self) -> None:
        url = self._check_url()
        token = self.token_var.get().strip()
        if not url:
            return
        if not token:
            messagebox.showwarning("Enrollment token", "Enter the enrollment token from the administrator.")
            return
        if self.busy:
            return
        self.busy = True
        self.reg_btn.state(["disabled"])
        self.app.status_var.set("Registering with the server ...")
        self.app._run_bg(lambda: register_agent(url, token), self._on_register)

    def _on_register(self, res) -> None:
        self.busy = False
        self.reg_btn.state(["!disabled"])
        if isinstance(res, Exception):
            msg = str(res) if isinstance(res, CloudError) else f"{type(res).__name__}: {res}"
            self.app.status_var.set(f"Registration failed: {msg}")
            messagebox.showerror("Registration failed", msg)
            return
        self.token_var.set("")
        self.url_var.set(res.server_url)
        self.up.reload_settings()
        self.app.status_var.set(f"Registered as agent {res.agent_id}; sending logs ...")
        if self.app.flags.get("autostart"):
            messagebox.showinfo("Registered", "This device is now connected to the server.\n"
                                              "Logs will be sent automatically in the background.")
        elif messagebox.askyesno(
                "Registered", "This device is now connected to the server.\n\n"
                              "Start the IT-BB Agent automatically when you log in to this computer?\n"
                              "It runs hidden in the tray and keeps sending logs, so you do not have to "
                              "open it again.\n\nYou can change this later: Cloud tab or Options menu."):
            self.app.toggle_autostart(True)
        self.refresh()

    def _disconnect(self) -> None:
        if not self.up.settings.registered:
            return
        if messagebox.askyesno("Disconnect", "Stop sending logs to this server and delete the saved "
                                             "key and offline queue on this PC?\n\n"
                                             "Logs already on the server are kept."):
            self.up.forget()
            self.app.status_var.set("Disconnected from the cloud server")
            self.app.root.after(500, self.refresh)

    def _save_options(self) -> None:
        self.up.update_settings(enabled=self.enabled_var.get(),
                                send_levels=LEVEL_CHOICES[self.levels_var.get()],
                                backfill_hours=BACKFILL_CHOICES[self.backfill_var.get()])
        self.app.status_var.set("Cloud options saved")
