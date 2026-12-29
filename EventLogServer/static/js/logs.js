/* Log Explorer: filters, sortable columns, endless scrolling (more rows load
   as you scroll down), details panel with possible cause / possible solution,
   CSV export. The list refreshes every 10 seconds. Filters and sort live in the URL so a view can be bookmarked or
   opened from the Overview page. */
"use strict";

(() => {
  const esc = ELS.escapeHtml;
  const CHUNK = 100;                           // rows fetched per scroll step
  const REFRESH_MS = 10000;                    // new events appear by themselves
  const REFRESH_MAX = 1000;                    // most rows the API returns in one request
  const form = document.getElementById("log-filters");
  const rowsEl = document.getElementById("log-rows");
  const moreEl = document.getElementById("more");
  // first click on a column: priority = Critical first, time = newest first, text = A to Z
  const FIRST_DIR = { priority: "desc", time: "desc", device: "asc", category: "asc", source: "asc", code: "asc" };
  let sort = "priority", dir = "desc";
  let total = 0, items = [], loading = false, run = 0;

  // ---------------------------------------------------------------- filters
  function readUrl() {
    const p = new URLSearchParams(location.search);
    for (const name of ["q", "agent_id", "category", "range", "since", "until"])
      if (p.get(name) !== null && form.elements[name]) form.elements[name].value = p.get(name);
    if (p.get("agent_id") && !form.elements.agent_id.value) form.elements.agent_id.value = "";
    const levels = p.getAll("level");
    form.querySelectorAll('input[name="level"]').forEach(cb => cb.checked = levels.includes(cb.value));
    let s = p.get("sort"), d = p.get("dir");
    if (s === "newest" || s === "oldest") { d = s === "newest" ? "desc" : "asc"; s = "time"; }  // old links
    if (s in FIRST_DIR) { sort = s; dir = d === "asc" || d === "desc" ? d : FIRST_DIR[s]; }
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
    p.set("sort", sort); p.set("dir", dir);
    return p;
  }

  function urlParams() {                       // what goes in the address bar
    const f = form.elements, p = new URLSearchParams();
    for (const name of ["q", "agent_id", "category"]) if (f[name].value.trim()) p.set(name, f[name].value.trim());
    form.querySelectorAll('input[name="level"]:checked').forEach(cb => p.append("level", cb.value));
    if (f.range.value !== "7d") p.set("range", f.range.value);
    if (f.range.value === "custom") { if (f.since.value) p.set("since", f.since.value); if (f.until.value) p.set("until", f.until.value); }
    if (sort !== "priority" || dir !== "desc") { p.set("sort", sort); p.set("dir", dir); }
    return p;
  }

  // ------------------------------------------------------------- sort heads
  const heads = document.querySelectorAll(".th-sort");
  function showSort() {
    heads.forEach(b => {
      const on = b.dataset.sort === sort;
      b.closest("th").setAttribute("aria-sort", on ? (dir === "asc" ? "ascending" : "descending") : "none");
      b.classList.toggle("active", on);
      b.querySelector(".sort-arrow").textContent = on ? (dir === "asc" ? "▲" : "▼") : "↕";
    });
  }
  heads.forEach(b => b.addEventListener("click", () => {
    const key = b.dataset.sort;
    if (key === sort) dir = dir === "asc" ? "desc" : "asc";
    else { sort = key; dir = FIRST_DIR[key]; }
    showSort(); reload();
  }));

  // ------------------------------------------------------------------ table
  function rowHtml(e, i) {
    return `
      <tr class="log-row lv-${e.level.toLowerCase()}" data-i="${i}" tabindex="0">
        <td><span class="pill pill-${e.level.toLowerCase()}">${e.level}</span></td>
        <td class="nowrap"><time data-utc="${e.timestamp}" data-format="seconds"></time></td>
        <td class="nowrap">${esc(e.hostname)}</td><td>${e.category}</td>
        <td class="clip-sm">${esc(e.source)}</td><td class="mono">${esc(e.code || "-")}</td>
        <td class="clip">${esc((e.description || "").replace(/\s+/g, " ").slice(0, 220))}</td></tr>`;
  }

  function status() {
    document.getElementById("result-count").textContent = total
      ? `${total.toLocaleString()} event${total === 1 ? "" : "s"}` : "No events match these filters";
    moreEl.textContent = !total ? "" : items.length < total
      ? `Showing ${items.length.toLocaleString()} of ${total.toLocaleString()} - scroll down for more`
      : `All ${total.toLocaleString()} events shown`;
  }

  async function reload() {                    // filters or sort changed: start from the top
    run++; items = []; total = 0; loading = false;
    history.replaceState(null, "", "?" + urlParams().toString());
    document.getElementById("export-csv").href = "/api/v1/events/export.csv?" + filterParams().toString();
    rowsEl.innerHTML = `<tr><td colspan="7" class="muted">Loading…</td></tr>`;
    moreEl.textContent = "";
    await loadMore(true);
  }

  async function loadMore(first = false) {
    if (loading || (!first && items.length >= total)) return;
    loading = true;
    const mine = run, p = filterParams();
    p.set("limit", CHUNK); p.set("offset", items.length);
    if (!first) moreEl.textContent = "Loading more…";
    try {
      const data = await ELS.api("/api/v1/events?" + p.toString());
      if (mine !== run) return;                // a newer filter/sort replaced this request
      total = data.total;
      const start = items.length;
      items = items.concat(data.items);
      if (first) rowsEl.innerHTML = "";
      rowsEl.insertAdjacentHTML("beforeend", data.items.map((e, i) => rowHtml(e, start + i)).join(""));
      if (!items.length)
        rowsEl.innerHTML = `<tr><td colspan="7" class="muted center">No events. Try a longer time range or fewer filters.</td></tr>`;
      ELS.localizeTimes(rowsEl);
      status();
    } catch (err) {
      if (mine !== run) return;
      if (first) rowsEl.innerHTML = `<tr><td colspan="7" class="muted">Could not load logs: ${esc(err.message)}</td></tr>`;
      else moreEl.textContent = `Could not load more: ${err.message}`;
    } finally {
      if (mine === run) loading = false;
    }
    if (mine === run) fillScreen();
  }

  // -------------------------------------------------------------- refresh
  const liveNote = document.getElementById("live-note"), liveDot = liveNote.querySelector(".dot");
  function live(text, ok = true) {
    liveNote.querySelector(".live-text").textContent = text;
    liveDot.classList.toggle("dot-online", ok); liveDot.classList.toggle("dot-offline", !ok);
  }

  /** Get the loaded rows again. The rows on screen stay where they are. */
  async function refresh() {
    if (document.hidden || loading) return;
    if (items.length > REFRESH_MAX) return live(`Refresh paused: over ${REFRESH_MAX.toLocaleString()} rows loaded`, false);
    const picked = getSelection();              // do not disturb someone copying text
    if (picked && !picked.isCollapsed && rowsEl.contains(picked.anchorNode)) return;
    loading = true;
    const mine = run, p = filterParams();
    p.set("limit", Math.max(CHUNK, items.length)); p.set("offset", 0);
    try {
      const data = await ELS.api("/api/v1/events?" + p.toString());
      if (mine !== run) return;
      live("Live, updates every 10 s");
      const ids = list => list.map(e => e.id).join();
      const same = ids(data.items) === ids(items) && rowsEl.querySelectorAll(".log-row").length === items.length;
      total = data.total;
      if (!same || !items.length) showRows(data.items);
      status();
    } catch (err) {
      if (mine === run) live(`Could not refresh: ${err.message}`, false);
    } finally {
      if (mine === run) loading = false;
    }
    if (mine === run) fillScreen();
  }

  function showRows(list) {
    const rowOf = id => { const i = items.findIndex(e => e.id === id); return i < 0 ? null : rowsEl.querySelector(`[data-i="${i}"]`); };
    const focused = rowsEl.contains(document.activeElement) ? items[+document.activeElement.dataset.i]?.id : null;
    const kept = new Set(list.map(e => e.id));
    const top = rowsEl.getBoundingClientRect().top;
    // when scrolled down, hold on to the first visible row that is still in the list
    const anchor = top >= 0 ? null : [...rowsEl.querySelectorAll(".log-row")]
      .find(tr => tr.getBoundingClientRect().top >= 0 && kept.has(items[+tr.dataset.i].id));
    const anchorId = anchor && items[+anchor.dataset.i].id, before = anchor && anchor.getBoundingClientRect().top;
    items = list;
    rowsEl.innerHTML = list.length ? list.map(rowHtml).join("")
      : `<tr><td colspan="7" class="muted center">No events. Try a longer time range or fewer filters.</td></tr>`;
    ELS.localizeTimes(rowsEl);
    if (focused) rowOf(focused)?.focus({ preventScroll: true });
    if (anchorId) scrollBy({ top: rowOf(anchorId).getBoundingClientRect().top - before, behavior: "instant" });
  }

  setInterval(refresh, REFRESH_MS);
  document.addEventListener("visibilitychange", refresh);   // up to date at once when the tab is opened again

  // keep loading while the end of the list is near the screen (scrolling or a tall window)
  const watcher = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) loadMore(); },
                                           { rootMargin: "0px 0px 600px 0px" });
  watcher.observe(moreEl);
  function fillScreen() {
    if (items.length < total && moreEl.getBoundingClientRect().top < innerHeight + 600) loadMore();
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
    typing = setTimeout(reload, e.target.type === "search" ? 350 : 0);
  });
  form.addEventListener("submit", e => e.preventDefault());
  document.getElementById("clear-filters").addEventListener("click", () => {
    form.reset(); form.elements.range.value = "7d"; toggleCustom();
    sort = "priority"; dir = "desc"; showSort(); reload();
  });

  const eventId = readUrl();
  showSort();
  reload();
  if (eventId) openEvent(eventId);
})();
