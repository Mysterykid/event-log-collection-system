/* Traffic Monitor: agent requests, events, invalid keys and failed logins. */
"use strict";

(() => {
  const esc = ELS.escapeHtml;
  const tz = -new Date().getTimezoneOffset();
  let period = new URLSearchParams(location.search).get("period") || "1h";
  let data = null;
  const size = b => {
    const u = ["bytes", "kB", "MB", "GB"]; let i = 0;
    while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return `${i ? b.toFixed(1) : b} ${u[i]}`;
  };
  const set = (k, v) => document.querySelectorAll(`[data-t="${k}"]`).forEach(el => el.textContent = v);
  const none = (cols, text) => `<tr><td colspan="${cols}" class="muted">${text}</td></tr>`;

  function tick(label, long) {               // "2026-12-01 14:05" in local time
    const [d, t] = label.split(" ");
    const [y, m, day] = d.split("-").map(Number);
    const ds = new Date(y, m - 1, day).toLocaleDateString(undefined, { month: "short", day: "numeric" });
    if (long) return `${ds}, ${t}`;
    return data.period === "7d" && t === "00:00" ? ds : t;
  }

  function draw() {
    if (!data) return;
    const t = data.totals;
    set("requests", t.requests.toLocaleString()); set("failed", t.failed.toLocaleString());
    set("avg_ms", t.avg_ms); set("events", t.events.toLocaleString()); set("bytes", size(t.bytes) + " uploaded (compressed)");
    set("invalid", data.invalid_keys.reduce((s, r) => s + r.count, 0).toLocaleString());
    set("failed_logins", t.failed_logins.toLocaleString());
    const unit = data.unit === "minute" ? "per minute, your local time" : "per hour, your local time";
    set("unit", unit); set("unit2", unit); set("unit3", unit);
    const secs = v => v === null ? "–" : v < 90 ? `${v.toFixed(v < 10 ? 1 : 0)} s` : `${(v / 60).toFixed(1)} min`;
    const dl = data.delay, late = data.series.delay[3].reduce((s, v) => s + v, 0);
    set("d_avg", secs(dl.avg)); set("d_max", secs(dl.max));
    set("d_pct", dl.events ? `${Math.round(100 * dl.within_1min / dl.events)}%` : "–");
    set("d_count", `${dl.within_1min.toLocaleString()} of ${dl.events.toLocaleString()} events`);
    set("d_late", late.toLocaleString());
    Charts.stacked(document.getElementById("chart-delay"), {
      labels: data.labels, tick, title: "Events by delivery delay over time",
      series: [{ label: "Under 30 s", color: "var(--seq-1)", values: data.series.delay[0] },
               { label: "30 s – 1 min", color: "var(--seq-2)", values: data.series.delay[1] },
               { label: "1 – 5 min", color: "var(--seq-3)", values: data.series.delay[2] },
               { label: "Over 5 min (late)", color: "var(--seq-4)", values: data.series.delay[3] }],
    });
    Charts.stacked(document.getElementById("chart-requests"), {
      labels: data.labels, tick, title: "Agent requests over time",
      series: [{ label: "Successful", color: "var(--c-info)", values: data.series.ok },
               { label: "Failed", color: "var(--c-critical)", values: data.series.failed }],
    });
    Charts.stacked(document.getElementById("chart-events"), {
      labels: data.labels, tick, title: "Events received over time",
      series: [{ label: "Events", color: "var(--c-info)", values: data.series.events }],
    });
    document.getElementById("tbl-agents").innerHTML = data.per_agent.map(a => `
      <tr><td><span class="mono">${esc(a.agent_id)}</span><div class="small">${esc(a.name)}</div></td>
        <td>${esc(a.owner)}</td><td class="num">${a.requests.toLocaleString()}</td>
        <td class="num strong">${a.events.toLocaleString()}</td><td class="num nowrap">${size(a.bytes)}</td>
        <td class="num ${a.failed ? "strong" : "muted"}">${a.failed}</td>
        <td class="num nowrap">${a.delay === null ? '<span class="muted">–</span>' : secs(a.delay)}</td>
        <td class="nowrap"><time data-utc="${a.last}" data-format="ago"></time></td></tr>`).join("")
      || none(8, "No agent traffic in this period.");
    document.getElementById("tbl-keys").innerHTML = data.invalid_keys.map(r => `
      <tr><td class="mono">${esc(r.ip)}</td><td class="num strong">${r.count}</td>
        <td class="mono small">${esc(r.path)}</td><td class="nowrap"><time data-utc="${r.last}" data-format="ago"></time></td></tr>`).join("")
      || none(4, "No refused keys. 👍");
    document.getElementById("tbl-logins").innerHTML = data.failed_logins.map(r => `
      <tr><td class="mono">${esc(r.ip)}</td><td class="num strong">${r.count}</td><td class="num">${r.users}</td>
        <td class="nowrap"><time data-utc="${r.last}" data-format="ago"></time></td></tr>`).join("")
      || none(4, "No failed logins. 👍");
    document.getElementById("tbl-recent").innerHTML = data.recent_logins.map(r => `
      <tr><td class="nowrap"><time data-utc="${r.ts}" data-format="seconds"></time></td><td>${esc(r.username)}</td>
        <td class="mono">${esc(r.ip)}</td><td>${r.ok ? '<span class="pill pill-ok">OK</span>' : '<span class="pill pill-error">Failed</span>'}</td></tr>`).join("")
      || none(4, "No login attempts in this period.");
    ELS.localizeTimes(document.getElementById("traffic"));
  }

  async function load() {
    document.querySelectorAll("[data-period]").forEach(b => b.classList.toggle("active", b.dataset.period === period));
    try { data = await ELS.api(`/api/v1/admin/traffic?period=${period}&tz=${tz}`); draw(); }
    catch (err) { ELS.toast("Could not load traffic: " + err.message, "error"); }
  }

  document.querySelectorAll("[data-period]").forEach(b => b.addEventListener("click", () => {
    period = b.dataset.period; history.replaceState(null, "", `?period=${period}`); load();
  }));
  let rt; window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(draw, 150); });
  load();
  setInterval(() => { if (!document.hidden) load(); }, 30000);
})();
