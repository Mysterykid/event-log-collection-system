/* Overview page: loads /api/v1/overview and draws the cards, charts and tables. */
"use strict";

(() => {
  const esc = ELS.escapeHtml;
  const LEVELS = [
    { key: "Critical", label: "Critical", color: "var(--c-critical)" },
    { key: "Error", label: "Error", color: "var(--c-error)" },
    { key: "Warning", label: "Warning", color: "var(--c-warning)" },
    { key: "Information", label: "Information", color: "var(--c-info)" },
  ];
  const UP_IS_BAD = { Critical: true, Error: true, Warning: true, Information: false };
  let period = new URLSearchParams(location.search).get("period") || localStorage.getItem("els-period") || "24h";
  let data = null;

  const tz = -new Date().getTimezoneOffset();     // minutes east of UTC, e.g. 480 for UTC+8

  function tick(label, long) {
    // "2026-12-01 14:00" (hour) or "2026-12-01" (day) - already in local time
    const [d, t] = label.split(" ");
    const [y, m, day] = d.split("-").map(Number);
    const date = new Date(y, m - 1, day);
    const ds = date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
    if (t) return long ? `${ds}, ${t}` : t;
    return long ? date.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" }) : ds;
  }

  function kpis() {
    document.querySelectorAll(".kpi").forEach(card => {
      const lvl = card.dataset.level, now = data.totals[lvl], before = data.previous[lvl];
      card.querySelector(".kpi-value").textContent = now.toLocaleString();
      card.href = `/logs?level=${lvl}&range=${data.period}`;
      const d = card.querySelector(".kpi-delta");
      const name = { "24h": "previous 24 h", "7d": "previous 7 days", "30d": "previous 30 days" }[data.period];
      if (now === before) { d.className = "kpi-delta muted small"; d.textContent = `no change vs ${name}`; return; }
      const up = now > before, bad = up === UP_IS_BAD[lvl];
      const pct = before ? ` (${Math.round(Math.abs(now - before) / before * 100)}%)` : "";
      // more/fewer informational events is neither good nor bad
      d.className = `kpi-delta small ${lvl === "Information" ? "muted" : bad ? "delta-bad" : "delta-good"}`;
      d.textContent = `${up ? "▲" : "▼"} ${Math.abs(now - before).toLocaleString()}${pct} vs ${name}`;
    });
  }

  function draw() {
    if (!data) return;
    kpis();
    document.getElementById("ov-range").textContent =
      data.unit === "hour" ? "per hour, your local time" : "per day, your local time";
    Charts.stacked(document.getElementById("chart-time"), {
      labels: data.labels, tick, title: "Events over time by priority",
      series: LEVELS.slice().reverse().map(l => ({ ...l, values: data.series[l.key] })),
    });
    const dv = data.devices;
    Charts.donut(document.getElementById("chart-devices"), {
      center: String(data.device_count), sub: data.device_count === 1 ? "device" : "devices",
      parts: [{ label: "Online", value: dv.online, color: "var(--c-online)" },
              { label: "Offline", value: dv.offline, color: "var(--c-offline)" },
              { label: "Pending", value: dv.pending, color: "var(--c-pending)" }],
    });
    Charts.hstack(document.getElementById("chart-category"), {
      title: "Events by log type", series: LEVELS,
      rows: Object.entries(data.by_category).map(([cat, v]) => ({ label: cat, values: v,
        href: `/logs?category=${cat}&range=${data.period}` })),
    });
    const top = document.getElementById("chart-top");
    if (data.top_devices.length) {
      Charts.hstack(top, { title: "Top problem devices", series: LEVELS.slice(0, 2),
        rows: data.top_devices.map(d => ({ label: d.name, values: d, href: `/devices/${d.id}` })) });
    } else top.innerHTML = `<p class="muted">No critical or error events in this period. 🎉</p>`;

    document.getElementById("tbl-frequent").innerHTML = data.frequent.length ? data.frequent.map(f => `
      <tr class="row-link" data-href="/logs?q=${encodeURIComponent(f.code || f.source)}&level=${f.level}&range=${data.period}">
        <td><span class="pill pill-${f.level.toLowerCase()}">${f.level}</span></td>
        <td>${esc(f.source)}</td><td class="mono">${esc(f.code || "-")}</td>
        <td class="muted clip">${esc(f.sample)}</td>
        <td class="num strong">${f.count.toLocaleString()}</td><td class="num">${f.devices}</td>
        <td class="nowrap"><time data-utc="${f.last_seen}" data-format="ago"></time></td></tr>`).join("")
      : `<tr><td colspan="7" class="muted">No problems in this period.</td></tr>`;

    document.getElementById("list-critical").innerHTML = data.latest_critical.length ? data.latest_critical.map(e => `
      <li><span class="pill pill-critical">Critical</span>
        <span class="ev-main"><a href="/logs?event=${e.id}"><b>${esc(e.source)}</b>${e.code ? " · " + esc(e.code) : ""}</a>
          <span class="muted ev-desc">${esc(e.device)} — ${esc(e.description)}</span></span>
        <time class="muted small" data-utc="${e.timestamp}" data-format="ago"></time></li>`).join("")
      : `<li class="muted">No critical events in this period.</li>`;

    document.getElementById("tbl-devices").innerHTML = data.device_table.map(d => `
      <tr class="row-link" data-href="/devices/${d.id}">
        <td><a href="/devices/${d.id}">${esc(d.name)}</a></td>
        <td><span class="pill pill-${d.state_css}">${esc(d.state)}</span></td>
        ${["Critical", "Error", "Warning", "Information"].map(l =>
          `<td class="num ${d[l] && l !== "Information" ? "strong" : "muted"}">${d[l].toLocaleString()}</td>`).join("")}
      </tr>`).join("");
    ELS.localizeTimes(document.getElementById("overview"));
  }

  async function load() {
    document.querySelectorAll("[data-period]").forEach(b => b.classList.toggle("active", b.dataset.period === period));
    try {
      data = await ELS.api(`/api/v1/overview?period=${period}&tz=${tz}`);
      draw();
    } catch (err) { ELS.toast("Could not load the overview: " + err.message, "error"); }
  }

  document.querySelectorAll("[data-period]").forEach(b => b.addEventListener("click", () => {
    period = b.dataset.period;
    localStorage.setItem("els-period", period);
    history.replaceState(null, "", `?period=${period}`);
    load();
  }));
  let resizeTimer;
  window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(draw, 150); });
  load();
  setInterval(() => { if (!document.hidden) load(); }, 60000);   // refresh every minute
})();
