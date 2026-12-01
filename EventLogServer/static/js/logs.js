/* Log Explorer: filters, paged table (Critical first), details panel with
   possible cause / possible solution, CSV export. Filters live in the URL so
   a view can be bookmarked or opened from the Overview page. */
"use strict";

(() => {
  const esc = ELS.escapeHtml;
  const PAGE = 50;
  const form = document.getElementById("log-filters");
  const rowsEl = document.getElementById("log-rows");
  let offset = 0, total = 0, items = [];

  // ---------------------------------------------------------------- filters
  function readUrl() {
    const p = new URLSearchParams(location.search);
    for (const name of ["q", "agent_id", "category", "range", "sort", "since", "until"])
      if (p.get(name) !== null && form.elements[name]) form.elements[name].value = p.get(name);
    if (p.get("agent_id") && !form.elements.agent_id.value) form.elements.agent_id.value = "";
    const levels = p.getAll("level");
    form.querySelectorAll('input[name="level"]').forEach(cb => cb.checked = levels.includes(cb.value));
    offset = Math.max(0, parseInt(p.get("offset") || "0", 10) || 0);
    toggleCustom();
    return p.get("event");
  }

  function toggleCustom() {
    form.querySelector(".custom-range").classList.toggle("hidden", form.elements.range.value !== "custom");
  }

  function filterParams() {
    const f = form.elements, p = new URLSearchParams();
    if (f.q.value.trim()) p.set("q", f.q.value.trim());
    if (f.agent_id.value) p.set("agent_id", f.agent_id.value);
    if (f.category.value) p.set("category", f.category.value);
    form.querySelectorAll('input[name="level"]:checked').forEach(cb => p.append("level", cb.value));
    const range = f.range.value, now = Date.now();
    const hours = { "24h": 24, "7d": 168, "30d": 720 }[range];
    if (hours) p.set("since", new Date(now - hours * 3600e3).toISOString());
    if (range === "custom") {
      if (f.since.value) p.set("since", new Date(f.since.value).toISOString());
      if (f.until.value) p.set("until", new Date(f.until.value).toISOString());
    }
    return p;
  }

  function urlParams() {                       // what goes in the address bar
    const f = form.elements, p = new URLSearchParams();
    for (const name of ["q", "agent_id", "category"]) if (f[name].value.trim()) p.set(name, f[name].value.trim());
    form.querySelectorAll('input[name="level"]:checked').forEach(cb => p.append("level", cb.value));
    if (f.range.value !== "7d") p.set("range", f.range.value);
    if (f.range.value === "custom") { if (f.since.value) p.set("since", f.since.value); if (f.until.value) p.set("until", f.until.value); }
    if (f.sort.value !== "priority") p.set("sort", f.sort.value);
    if (offset) p.set("offset", offset);
    return p;
  }

  // ------------------------------------------------------------------ table
  async function load() {
    const p = filterParams();
    p.set("sort", form.elements.sort.value);
    p.set("limit", PAGE); p.set("offset", offset);
    history.replaceState(null, "", "?" + urlParams().toString());
    document.getElementById("export-csv").href = "/api/v1/events/export.csv?" + filterParams().toString();
    rowsEl.innerHTML = `<tr><td colspan="7" class="muted">Loading…</td></tr>`;
    try {
      const data = await ELS.api("/api/v1/events?" + p.toString());
      total = data.total; items = data.items;
      render();
    } catch (err) {
      rowsEl.innerHTML = `<tr><td colspan="7" class="muted">Could not load logs: ${esc(err.message)}</td></tr>`;
    }
  }

  function render() {
    document.getElementById("result-count").textContent =
      total ? `${total.toLocaleString()} event${total === 1 ? "" : "s"}` : "No events match these filters";
    const page = Math.floor(offset / PAGE) + 1, pages = Math.max(1, Math.ceil(total / PAGE));
    document.getElementById("page-info").textContent = `Page ${page} of ${pages}`;
    document.getElementById("prev").disabled = offset === 0;
    document.getElementById("next").disabled = offset + PAGE >= total;
    rowsEl.innerHTML = items.map((e, i) => `
      <tr class="log-row lv-${e.level.toLowerCase()}" data-i="${i}" tabindex="0">
        <td><span class="pill pill-${e.level.toLowerCase()}">${e.level}</span></td>
        <td class="nowrap"><time data-utc="${e.timestamp}" data-format="seconds"></time></td>
        <td class="nowrap">${esc(e.hostname)}</td><td>${e.category}</td>
        <td class="clip-sm">${esc(e.source)}</td><td class="mono">${esc(e.code || "-")}</td>
        <td class="clip">${esc((e.description || "").replace(/\s+/g, " ").slice(0, 220))}</td></tr>`).join("")
      || `<tr><td colspan="7" class="muted center">No events. Try a longer time range or fewer filters.</td></tr>`;
    ELS.localizeTimes(rowsEl);
  }

  // ---------------------------------------------------------- details panel
  const drawer = document.getElementById("drawer"), backdrop = document.getElementById("drawer-backdrop");
  const body = document.getElementById("drawer-body");

  function closeDrawer() {
    drawer.classList.remove("open"); backdrop.classList.add("hidden");
    drawer.setAttribute("aria-hidden", "true");
    const p = new URLSearchParams(location.search); p.delete("event");
    history.replaceState(null, "", "?" + p.toString());
  }

  async function openEvent(id) {
    drawer.classList.add("open"); backdrop.classList.remove("hidden");
    drawer.setAttribute("aria-hidden", "false");
    const p = new URLSearchParams(location.search); p.set("event", id);
    history.replaceState(null, "", "?" + p.toString());
    body.innerHTML = `<p class="muted">Loading…</p>`;
    let e;
    try { e = await ELS.api(`/api/v1/events/${id}`); }
    catch (err) { body.innerHTML = `<p class="muted">${esc(err.message)}</p>`; return; }
    const details = Object.entries(e.details || {}).filter(([, v]) => v !== "" && v !== null);
    body.innerHTML = `
      <div class="ev-title"><span class="pill pill-${e.level.toLowerCase()}">${e.level}</span>
        <h3>${esc(e.source)}${e.code ? " · " + esc(e.code) : ""}</h3></div>
      <dl class="kv compact-kv">
        <dt>Time</dt><dd><time data-utc="${e.timestamp}" data-format="seconds"></time></dd>
        <dt>Device</dt><dd><a href="/devices/${e.agent_id}">${esc(e.device_name)}</a> <span class="muted">(${esc(e.platform)}${e.device_hostname ? ", " + esc(e.device_hostname) : ""})</span></dd>
        <dt>Log type</dt><dd>${e.category}${e.log_name ? ` <span class="muted">(${esc(e.log_name)})</span>` : ""}</dd>
        <dt>Event ID / code</dt><dd class="mono">${esc(e.code || "-")}</dd>
        <dt>Record ID</dt><dd class="mono">${esc(e.record_id || "-")}</dd>
        <dt>Received</dt><dd><time data-utc="${e.received_at}" data-format="seconds"></time></dd>
      </dl>
      <h4>Message</h4>
      <pre class="ev-message">${esc(e.description || "(no message)")}</pre>
      <section class="explain" id="explain"><h4>${"Possible cause & solution"}</h4><p class="muted">Looking up…</p></section>
      ${details.length ? `<details class="raw"><summary>More fields (${details.length})</summary>
        <dl class="kv compact-kv">${details.map(([k, v]) => `<dt>${esc(k)}</dt><dd class="mono">${esc(typeof v === "object" ? JSON.stringify(v) : v)}</dd>`).join("")}</dl></details>` : ""}`;
    ELS.localizeTimes(body);
    document.getElementById("drawer-close").focus();
    try {
      const x = await ELS.api(`/api/v1/events/${id}/explain`);
      document.getElementById("explain").innerHTML = `
        <div class="explain-head"><h4>Possible cause &amp; solution</h4>
          <span class="badge badge-${x.origin}">${esc(x.label)}</span></div>
        <p class="cause"><b>Possible cause:</b> ${esc(x.cause)}</p>
        <p><b>Possible solution:</b></p>
        <ol class="solution">${x.solution.map(s => `<li>${esc(s)}</li>`).join("")}</ol>
        ${x.origin === "ai" ? `<p class="muted small">AI-suggested answers can be wrong. Check before making changes.</p>` : ""}
        ${x.note ? `<p class="muted small">${esc(x.note)}</p>` : ""}`;
    } catch (err) {
      document.getElementById("explain").innerHTML = `<h4>Possible cause &amp; solution</h4><p class="muted">Not available: ${esc(err.message)}</p>`;
    }
  }

  // ----------------------------------------------------------------- events
  rowsEl.addEventListener("click", e => {
    const tr = e.target.closest("tr.log-row"); if (tr) openEvent(items[+tr.dataset.i].id);
  });
  rowsEl.addEventListener("keydown", e => {
    const tr = e.target.closest("tr.log-row");
    if (tr && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openEvent(items[+tr.dataset.i].id); }
  });
  document.getElementById("drawer-close").addEventListener("click", closeDrawer);
  backdrop.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", e => { if (e.key === "Escape" && drawer.classList.contains("open")) closeDrawer(); });

  let typing;
  form.addEventListener("input", e => {
    if (e.target.name === "range") toggleCustom();
    clearTimeout(typing);
    typing = setTimeout(() => { offset = 0; load(); }, e.target.type === "search" ? 350 : 0);
  });
  form.addEventListener("submit", e => e.preventDefault());
  document.getElementById("clear-filters").addEventListener("click", () => {
    form.reset(); form.elements.range.value = "7d"; toggleCustom(); offset = 0; load();
  });
  document.getElementById("prev").addEventListener("click", () => { offset = Math.max(0, offset - PAGE); load(); });
  document.getElementById("next").addEventListener("click", () => { offset += PAGE; load(); });

  const eventId = readUrl();
  load();
  if (eventId) openEvent(eventId);
})();
