/* System Dashboard: refresh the resource meters and totals every 10 seconds. */
"use strict";

(() => {
  const size = b => {
    const u = ["bytes", "kB", "MB", "GB", "TB"];
    let i = 0; while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return `${i ? b.toFixed(1) : b} ${u[i]}`;
  };
  const dur = s => {
    const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`;
  };
  const set = (k, v) => document.querySelectorAll(`[data-v="${k}"]`).forEach(el => el.textContent = v);

  async function refresh() {
    if (document.hidden) return;
    try {
      const { system: s, counts: c } = await ELS.api("/api/v1/admin/system");
      for (const k of ["cpu", "memory", "disk"]) {
        set(k, Math.round(s[k]));
        const tile = document.querySelector(`[data-meter="${k}"]`);
        const bar = tile.querySelector(".meter span");
        bar.style.width = s[k] + "%";
        bar.classList.toggle("over", s[k] >= +tile.dataset.limit);
        tile.querySelector(".meter").setAttribute("aria-valuenow", s[k]);
      }
      document.querySelector('[data-d="memory"]').textContent = `${size(s.memory_used)} of ${size(s.memory_total)}`;
      document.querySelector('[data-d="disk"]').textContent = `${size(s.disk_used)} of ${size(s.disk_total)}`;
      set("db_size", size(s.db_size));
      set("uptime", dur(s.uptime));
      set("online", c.states.online || 0);
      set("events_24h", c.events_24h.toLocaleString());
      set("requests_1h", c.requests_1h.toLocaleString());
    } catch { /* keep the last values */ }
  }
  setInterval(refresh, 10000);

  // ---------------------------------------------------- resources over time
  let period = "24h", hist = null;
  const pct = v => `${Math.round(v)}%`;
  function tick(iso, long) {                       // local time
    const d = new Date(iso);
    const t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const day = d.toLocaleDateString([], { month: "short", day: "numeric" });
    if (long) return `${day}, ${t}`;
    return period === "7d" ? (d.getHours() === 0 ? day : t) : t;
  }
  function drawHistory() {
    if (!hist) return;
    const peak = i => hist.cpu_peak[i] === null ? "" :
      `<div class="tip-total">Highest minute<span>CPU ${pct(hist.cpu_peak[i])} · Mem ${pct(hist.memory_peak[i])}</span></div>`;
    Charts.lines(document.getElementById("chart-usage"), {
      labels: hist.times, tick, title: "CPU and memory use over time", max: 100, format: pct, tip: peak,
      series: [{ label: "CPU", color: "var(--c-info)", values: hist.cpu },
               { label: "Memory", color: "var(--c-series2)", values: hist.memory, dash: "6 4" }],
    });
    Charts.lines(document.getElementById("chart-db"), {
      labels: hist.times, tick, title: "Database size over time", format: size,
      series: [{ label: "Database", color: "var(--c-info)", values: hist.db_size }],
    });
    const per = { 60: "per minute", 600: "per 10 minutes", 3600: "per hour" }[hist.step];
    document.querySelector('[data-h="unit"]').textContent = `(average ${per}, your local time)`;
    const known = hist.db_size.filter(v => v !== null);
    const grow = known.length > 1 ? known[known.length - 1] - known[0] : null;
    document.querySelector('[data-h="growth"]').textContent =
      grow === null ? "" : `(${grow >= 0 ? "+" : "−"}${size(Math.abs(grow))} in this period)`;
  }
  async function loadHistory() {
    document.querySelectorAll("[data-hperiod]").forEach(b => b.classList.toggle("active", b.dataset.hperiod === period));
    try { hist = await ELS.api(`/api/v1/admin/system/history?period=${period}`); drawHistory(); }
    catch (err) { ELS.toast("Could not load the resource history: " + err.message, "error"); }
  }
  document.querySelectorAll("[data-hperiod]").forEach(b => b.addEventListener("click", () => {
    period = b.dataset.hperiod; loadHistory();
  }));
  let rt; window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(drawHistory, 150); });
  loadHistory();
  setInterval(() => { if (!document.hidden) loadHistory(); }, 60000);
})();
