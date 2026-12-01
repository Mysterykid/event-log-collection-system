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
})();
