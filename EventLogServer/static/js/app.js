/* Event Log Collection System - shared page behaviour (no external libraries). */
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
    if (t.hasAttribute("data-toggle-sidebar")) document.getElementById("sidebar")?.classList.toggle("open");
    if (t.dataset.copy !== undefined) {
      const src = t.dataset.copyFrom ? document.querySelector(t.dataset.copyFrom) : null;
      ELS.copy(src ? (src.value || src.textContent).trim() : t.dataset.copy);
    }
  });

  // <form data-confirm="Are you sure?"> asks before submitting
  document.addEventListener("submit", e => {
    const msg = e.target.dataset.confirm;
    if (msg && !confirm(msg)) e.preventDefault();
  });
});
