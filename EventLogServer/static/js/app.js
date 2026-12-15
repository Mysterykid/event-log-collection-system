/* IT-BB (IT BlackBox) - shared page behaviour (no external libraries). */
"use strict";

const ELS = (() => {
  const csrf = () => document.querySelector('meta[name="csrf-token"]')?.content || "";

  /** fetch() wrapper: sends the CSRF token and JSON, throws on HTTP errors. */
  async function api(url, { method = "GET", body } = {}) {
    const opts = { method, headers: { "Accept": "application/json" }, credentials: "same-origin" };
    if (method !== "GET") opts.headers["X-CSRF-Token"] = csrf();
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = res.headers.get("content-type")?.includes("json") ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.detail) ? (typeof data.detail === "string" ? data.detail : "Invalid request") : res.statusText;
      throw new Error(msg);
    }
    return data;
  }

  /** Times come from the server in UTC; show them in the browser's local time. */
  function fmtTime(iso, withSeconds = false) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (isNaN(d)) return iso;
    return d.toLocaleString(undefined, {
      year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit",
      ...(withSeconds ? { second: "2-digit" } : {}),
    });
  }

  function fmtAgo(iso) {
    if (!iso) return "never";
    const s = Math.round((Date.now() - new Date(iso)) / 1000);
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
    return `${Math.floor(s / 86400)} d ago`;
  }

  function localizeTimes(root = document) {
    root.querySelectorAll("time[data-utc]").forEach(el => {
      const iso = el.dataset.utc;
      el.textContent = el.dataset.format === "ago" ? fmtAgo(iso) : fmtTime(iso, el.dataset.format === "seconds");
      el.title = fmtTime(iso, true);
    });
  }

  function escapeHtml(s) {
    return String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function toast(message, kind = "info") {
    const el = document.createElement("div");
    el.className = `flash flash-${kind} toast`;
    el.setAttribute("role", "status");
    el.textContent = message;
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 3500);
  }

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast("Copied to clipboard", "success"); }
    catch { toast("Could not copy - select the text and press Ctrl+C", "warning"); }
  }

  return { api, csrf, fmtTime, fmtAgo, localizeTimes, escapeHtml, toast, copy };
})();

document.addEventListener("DOMContentLoaded", () => {
  ELS.localizeTimes();

  document.addEventListener("click", e => {
    const t = e.target.closest("button, a");
    if (!t) return;
    if (t.classList.contains("flash-close")) t.parentElement.remove();
    if (t.classList.contains("pw-toggle")) {
      const input = t.parentElement.querySelector("input");
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      t.textContent = show ? "Hide" : "Show";
      t.setAttribute("aria-label", show ? "Hide password" : "Show password");
    }
    if (t.hasAttribute("data-toggle-sidebar")) {
      if (matchMedia("(max-width: 800px)").matches) {          // phone: slide the menu in and out
        document.getElementById("sidebar")?.classList.toggle("open");
      } else {                                                   // desktop: icons only, remembered
        const on = document.body.classList.toggle("side-collapsed");
        document.cookie = `itbb_sidebar=${on ? "collapsed" : "open"}; path=/; max-age=31536000; SameSite=Lax` +
          (location.protocol === "https:" ? "; Secure" : "");
        setTimeout(() => window.dispatchEvent(new Event("resize")), 180);   // charts redraw at the new width
      }
    }
    if (t.dataset.copy !== undefined) {
      const src = t.dataset.copyFrom ? document.querySelector(t.dataset.copyFrom) : null;
      ELS.copy(src ? (src.value || src.textContent).trim() : t.dataset.copy);
    }
  });

  // table rows with data-href open that page (links inside still work normally)
  document.addEventListener("click", e => {
    const row = e.target.closest("tr[data-href]");
    if (row && !e.target.closest("a, button, input, select")) window.location = row.dataset.href;
  });

  // <b data-countdown="ISO time"> shows the time left, e.g. "47 h 12 min"
  const countdowns = document.querySelectorAll("[data-countdown]");
  const tick = () => countdowns.forEach(el => {
    const ms = new Date(el.dataset.countdown) - Date.now();
    if (ms <= 0) { el.textContent = "expired"; return; }
    const m = Math.floor(ms / 60000), h = Math.floor(m / 60);
    el.textContent = h ? `${h} h ${m % 60} min` : `${m} min ${Math.floor(ms / 1000) % 60} s`;
  });
  if (countdowns.length) { tick(); setInterval(tick, 1000); }

  // <form data-confirm="Are you sure?"> (or a submit button with data-confirm) asks before submitting
  document.addEventListener("submit", e => {
    const msg = e.submitter?.dataset.confirm || e.target.dataset.confirm;
    if (msg && !confirm(msg)) e.preventDefault();
  });

  // <input data-autosubmit> (e.g. an on/off switch) saves its form as soon as it changes
  document.addEventListener("change", e => {
    if (e.target.matches("[data-autosubmit]")) e.target.form.requestSubmit();
  });
});
