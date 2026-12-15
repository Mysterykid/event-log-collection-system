/* Small SVG chart helpers (no external libraries).
   Colours come from CSS variables, so charts follow the light/dark theme. */
"use strict";

const Charts = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const esc = s => ELS.escapeHtml(s);
  const fmt = n => Number(n).toLocaleString();

  function el(name, attrs = {}, parent) {
    const node = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    if (parent) parent.appendChild(node);
    return node;
  }

  // one shared tooltip
  let tip;
  function tooltip(html, evt) {
    if (!tip) { tip = document.createElement("div"); tip.className = "chart-tip"; document.body.appendChild(tip); }
    if (html === null) { tip.style.display = "none"; return; }
    tip.innerHTML = html;
    tip.style.display = "block";
    const pad = 14, r = tip.getBoundingClientRect();
    let x = evt.clientX + pad, y = evt.clientY + pad;
    if (x + r.width > window.innerWidth - 8) x = evt.clientX - r.width - pad;
    if (y + r.height > window.innerHeight - 8) y = evt.clientY - r.height - pad;
    tip.style.left = x + "px"; tip.style.top = y + "px";
  }

  function hover(target, html) {
    target.addEventListener("mousemove", e => tooltip(html(), e));
    target.addEventListener("mouseleave", () => tooltip(null));
  }

  /** Rectangle with rounded top (vertical bars) or rounded right end (horizontal). */
  function barPath(x, y, w, h, r, end) {
    r = Math.max(0, Math.min(r, end === "right" ? h / 2 : w / 2, end === "right" ? w : h));
    if (!r) return `M${x},${y}h${w}v${h}h${-w}Z`;
    if (end === "right")
      return `M${x},${y}h${w - r}a${r},${r} 0 0 1 ${r},${r}v${h - 2 * r}a${r},${r} 0 0 1 ${-r},${r}h${-(w - r)}Z`;
    return `M${x},${y + h}v${-(h - r)}a${r},${r} 0 0 1 ${r},${-r}h${w - 2 * r}a${r},${r} 0 0 1 ${r},${r}v${h - r}Z`;
  }

  function niceMax(v) {
    if (v <= 4) return 4;
    const p = Math.pow(10, Math.floor(Math.log10(v))), m = v / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
  }

  function legend(container, series) {
    const lg = document.createElement("div");
    lg.className = "chart-legend";
    lg.innerHTML = series.map(s => `<span><i style="background:${s.color}"></i>${esc(s.label)}</span>`).join("");
    container.appendChild(lg);
  }

  /** Vertical stacked bars: labels[i], series[{label,color,values[]}] (bottom to top). */
  function stacked(container, { labels, tick, title, series, height = 240 }) {
    container.innerHTML = "";
    const W = Math.max(container.clientWidth, 320), H = height;
    const m = { t: 10, r: 8, b: 26, l: 40 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const totals = labels.map((_, i) => series.reduce((s, se) => s + se.values[i], 0));
    const max = niceMax(Math.max(...totals, 1));
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H, role: "img",
                            "aria-label": title || "Stacked bar chart" }, container);
    for (let k = 0; k <= 4; k++) {                    // recessive grid + y labels
      const y = m.t + ih - (ih * k) / 4;
      el("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, class: "grid-line" }, svg);
      el("text", { x: m.l - 6, y: y + 4, class: "axis-label", "text-anchor": "end" }, svg).textContent = fmt(max * k / 4);
    }
    const slot = iw / labels.length, bw = Math.max(3, Math.min(28, slot * 0.62)), gap = 2;
    const every = Math.ceil(labels.length / Math.max(1, Math.floor(iw / 64)));
    labels.forEach((lab, i) => {
      const x = m.l + i * slot + (slot - bw) / 2;
      let y = m.t + ih;
      const parts = series.map(s => ({ s, v: s.values[i] })).filter(p => p.v > 0);
      parts.forEach((p, j) => {
        const h = Math.max(1, (p.v / max) * ih - (j ? gap : 0));
        y -= h + (j ? gap : 0);
        const top = j === parts.length - 1;
        el("path", { d: barPath(x, y, bw, h, top ? 4 : 0), fill: p.s.color }, svg);
      });
      if (i % every === 0)
        el("text", { x: m.l + i * slot + slot / 2, y: H - 8, class: "axis-label", "text-anchor": "middle" }, svg)
          .textContent = tick ? tick(lab) : lab;
      // hit area: the whole column, wider than the bar
      const hit = el("rect", { x: m.l + i * slot, y: m.t, width: slot, height: ih, class: "hit" }, svg);
      hover(hit, () => `<b>${esc(tick ? tick(lab, true) : lab)}</b>` +
        series.slice().reverse().map(s => `<div><i style="background:${s.color}"></i>${esc(s.label)}<span>${fmt(s.values[i])}</span></div>`).join("") +
        `<div class="tip-total">Total<span>${fmt(totals[i])}</span></div>`);
    });
    legend(container, series.slice().reverse());
  }

  /** Horizontal stacked bars: rows[{label, values{key:n}, href?}], series[{key,label,color}] */
  function hstack(container, { rows, series, title }) {
    container.innerHTML = "";
    const W = Math.max(container.clientWidth, 280), rowH = 30, labelW = 110, numW = 52;
    const H = rows.length * rowH + 4, iw = W - labelW - numW;
    const max = Math.max(1, ...rows.map(r => series.reduce((s, se) => s + (r.values[se.key] || 0), 0)));
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H, role: "img", "aria-label": title || "Bar chart" }, container);
    rows.forEach((r, i) => {
      const y = i * rowH + 7, bh = 14;
      const name = el("text", { x: 0, y: y + 11, class: "row-label" }, svg);
      name.textContent = r.label.length > 16 ? r.label.slice(0, 15) + "…" : r.label;
      el("rect", { x: labelW, y, width: iw, height: bh, rx: 4, class: "track" }, svg);
      let x = labelW, total = 0;
      const parts = series.map(s => ({ s, v: r.values[s.key] || 0 })).filter(p => p.v > 0);
      parts.forEach((p, j) => {
        const w = Math.max(1.5, (p.v / max) * iw - (j < parts.length - 1 ? 2 : 0));
        el("path", { d: barPath(x, y, w, bh, j === parts.length - 1 ? 4 : 0, "right"), fill: p.s.color }, svg);
        x += w + 2; total += p.v;
      });
      el("text", { x: W, y: y + 11, class: "row-value", "text-anchor": "end" }, svg).textContent = fmt(total);
      const hit = el("rect", { x: 0, y: i * rowH, width: W, height: rowH, class: "hit" }, svg);
      if (r.href) { hit.style.cursor = "pointer"; hit.addEventListener("click", () => location.href = r.href); }
      hover(hit, () => `<b>${esc(r.label)}</b>` + series.map(s =>
        `<div><i style="background:${s.color}"></i>${esc(s.label)}<span>${fmt(r.values[s.key] || 0)}</span></div>`).join(""));
    });
    legend(container, series);
  }

  /** Donut: parts[{label,value,color}], center text. */
  function donut(container, { parts, center, sub }) {
    container.innerHTML = "";
    const S = 170, r = 66, w = 20, c = S / 2;
    const total = parts.reduce((s, p) => s + p.value, 0);
    const svg = el("svg", { viewBox: `0 0 ${S} ${S}`, width: S, height: S, role: "img", "aria-label": "Device status" }, container);
    el("circle", { cx: c, cy: c, r, fill: "none", class: "donut-track", "stroke-width": w }, svg);
    const circ = 2 * Math.PI * r, gap = total && parts.filter(p => p.value).length > 1 ? 3 : 0;
    let off = 0;
    parts.forEach(p => {
      if (!p.value) return;
      const len = (p.value / total) * circ;
      const arc = el("circle", { cx: c, cy: c, r, fill: "none", stroke: p.color, "stroke-width": w,
        "stroke-dasharray": `${Math.max(0.5, len - gap)} ${circ}`, "stroke-dashoffset": -off,
        transform: `rotate(-90 ${c} ${c})` }, svg);
      hover(arc, () => `<b>${esc(p.label)}</b><div>${fmt(p.value)} of ${fmt(total)} devices</div>`);
      off += len;
    });
    el("text", { x: c, y: c + 4, class: "donut-num", "text-anchor": "middle" }, svg).textContent = center;
    el("text", { x: c, y: c + 22, class: "donut-sub", "text-anchor": "middle" }, svg).textContent = sub || "";
    const lg = document.createElement("div");
    lg.className = "chart-legend vertical";
    lg.innerHTML = parts.map(p => `<span><i style="background:${p.color}"></i>${esc(p.label)} <b>${fmt(p.value)}</b></span>`).join("");
    container.appendChild(lg);
  }

  /** Lines over time: labels[i], series[{label,color,values[], dash?}] (null = no data, the line breaks).
      max: fixed top of the scale (e.g. 100 for %), otherwise rounded up from the data.
      format(v): text for values; tip(i): extra tooltip rows. Hover shows a crosshair. */
  function lines(container, { labels, tick, title, series, max, format = fmt, tip, height = 220 }) {
    container.innerHTML = "";
    const W = Math.max(container.clientWidth, 320), H = height;
    const m = { t: 10, r: 10, b: 26, l: 52 };
    const iw = W - m.l - m.r, ih = H - m.t - m.b;
    const all = series.flatMap(s => s.values).filter(v => v !== null && v !== undefined);
    const top = max || niceMax(Math.max(...all, 1) * 1.1);
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, width: "100%", height: H, role: "img",
                            "aria-label": title || "Line chart" }, container);
    for (let k = 0; k <= 4; k++) {
      const y = m.t + ih - (ih * k) / 4;
      el("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, class: "grid-line" }, svg);
      el("text", { x: m.l - 6, y: y + 4, class: "axis-label", "text-anchor": "end" }, svg).textContent = format(top * k / 4);
    }
    const n = labels.length, X = i => m.l + (n > 1 ? (iw * i) / (n - 1) : iw / 2);
    const Y = v => m.t + ih - (Math.min(v, top) / top) * ih;
    const every = Math.ceil(n / Math.max(1, Math.floor(iw / 70)));
    labels.forEach((lab, i) => {
      if (i % every === 0)
        el("text", { x: X(i), y: H - 8, class: "axis-label", "text-anchor": i === 0 ? "start" : "middle" }, svg)
          .textContent = tick ? tick(lab) : lab;
    });
    series.forEach(s => {
      let d = "", pen = false, alone = [];
      s.values.forEach((v, i) => {
        if (v === null || v === undefined) { pen = false; return; }
        const prevGap = i === 0 || s.values[i - 1] === null || s.values[i - 1] === undefined;
        const nextGap = i === n - 1 || s.values[i + 1] === null || s.values[i + 1] === undefined;
        if (prevGap && nextGap) alone.push(i);              // a single point: draw a dot
        d += `${pen ? "L" : "M"}${X(i).toFixed(1)},${Y(v).toFixed(1)}`;
        pen = true;
      });
      el("path", { d, fill: "none", stroke: s.color, "stroke-width": 2, "stroke-linejoin": "round",
                   "stroke-linecap": "round", "stroke-dasharray": s.dash || "none" }, svg);
      alone.forEach(i => el("circle", { cx: X(i), cy: Y(s.values[i]), r: 2.5, fill: s.color }, svg));
    });
    if (!all.length)
      el("text", { x: m.l + iw / 2, y: m.t + ih / 2, class: "axis-label", "text-anchor": "middle" }, svg)
        .textContent = "No data yet for this period";
    // crosshair + dots + tooltip
    const cross = el("line", { y1: m.t, y2: m.t + ih, class: "crosshair", visibility: "hidden" }, svg);
    const dots = series.map(s => el("circle", { r: 4, fill: s.color, stroke: "var(--surface)", "stroke-width": 2,
                                                visibility: "hidden" }, svg));
    const hit = el("rect", { x: m.l, y: m.t, width: iw, height: ih, fill: "transparent" }, svg);
    hit.addEventListener("mousemove", e => {
      const r = svg.getBoundingClientRect();
      const x = (e.clientX - r.left) * (W / r.width);
      const i = Math.max(0, Math.min(n - 1, Math.round(((x - m.l) / iw) * (n - 1))));
      cross.setAttribute("x1", X(i)); cross.setAttribute("x2", X(i)); cross.setAttribute("visibility", "visible");
      series.forEach((s, k) => {
        const v = s.values[i], has = v !== null && v !== undefined;
        dots[k].setAttribute("visibility", has ? "visible" : "hidden");
        if (has) { dots[k].setAttribute("cx", X(i)); dots[k].setAttribute("cy", Y(v)); }
      });
      tooltip(`<b>${esc(tick ? tick(labels[i], true) : labels[i])}</b>` + series.map(s => {
        const v = s.values[i];
        return `<div><i style="background:${s.color}"></i>${esc(s.label)}<span>${v === null || v === undefined ? "no data" : format(v)}</span></div>`;
      }).join("") + (tip ? tip(i) : ""), e);
    });
    hit.addEventListener("mouseleave", () => {
      tooltip(null); cross.setAttribute("visibility", "hidden");
      dots.forEach(d => d.setAttribute("visibility", "hidden"));
    });
    if (series.length > 1) legend(container, series);
  }

  return { stacked, hstack, donut, lines, tooltip };
})();
