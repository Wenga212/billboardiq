/* ================================================================
   Shared chart primitives for dashboard.html (owner views + the admin console).
   No external chart library — plain SVG (donut) and CSS transitions
   (bars) so everything stays on-brand and dependency-free. Loaded via
   a plain <script src="/charts.js"> before each page's own inline
   <script>, so window.renderDonut / wireTooltips / animateIn are
   ready by the time page code calls them.

   renderDonut() is safe to call again on the same container on every
   poll: the first call builds the SVG/legend DOM and reveals it from
   a zero-length arc (the "load with animation" case); every later
   call on an already-built container just updates the existing
   circles' stroke-dasharray/dashoffset in place, so a live-refresh
   smoothly morphs the wedges instead of restarting the draw-in.
   ================================================================ */
(function () {
  let tip = null;
  function tipEl() {
    if (!tip) {
      tip = document.createElement('div');
      tip.className = 'chart-tooltip';
      document.body.appendChild(tip);
    }
    return tip;
  }
  function showTooltip(x, y, html) {
    const t = tipEl();
    t.innerHTML = html;
    t.classList.add('show');
    const pad = 16;
    t.style.left = (x + pad) + 'px';
    t.style.top = (y + pad) + 'px';
    const r = t.getBoundingClientRect();
    if (r.right > window.innerWidth - 8) t.style.left = Math.max(8, x - r.width - pad) + 'px';
    if (r.bottom > window.innerHeight - 8) t.style.top = Math.max(8, y - r.height - pad) + 'px';
  }
  function hideTooltip() { if (tip) tip.classList.remove('show'); }

  // Any element with data-tip-label (+ optional data-tip-value) gets a hover
  // tooltip — used for bar-chart rows/segments. These are read as *plain
  // text* and escaped here, once, right before going into the tooltip's
  // innerHTML — never accept pre-built HTML through a data attribute:
  // billboard/company/area names are user-controlled, and a value that's
  // already "escaped for the attribute" decodes back to raw markup by the
  // time you read el.dataset, so passing it straight to innerHTML from
  // there would be a stored-XSS hole. Labels/values that are always
  // hardcoded strings (the donut's own legend) build their tooltip HTML
  // directly in renderDonut() instead of going through this path.
  function wireTooltips(root) {
    (root || document).querySelectorAll('[data-tip-label]').forEach(el => {
      if (el.dataset.tipWired) return;
      el.dataset.tipWired = '1';
      const build = () => '<b>' + esc(el.dataset.tipLabel) + '</b>' + (el.dataset.tipValue ? '<br>' + esc(el.dataset.tipValue) : '');
      el.addEventListener('mouseenter', e => showTooltip(e.clientX, e.clientY, build()));
      el.addEventListener('mousemove', e => showTooltip(e.clientX, e.clientY, build()));
      el.addEventListener('mouseleave', hideTooltip);
    });
  }

  // Bar fills / segmented-bar wedges render at their resting size with
  // data-anim-val holding the real target (width % or flex-basis %) —
  // this flips them to that value one frame after mount so the CSS
  // transition already on .bar-fill / .util-bar .seg actually animates
  // the draw-in instead of just appearing at full size.
  function animateIn(root) {
    (root || document).querySelectorAll('[data-anim-val]').forEach(el => {
      requestAnimationFrame(() => requestAnimationFrame(() => {
        el.style[el.dataset.animProp || 'width'] = el.dataset.animVal;
      }));
    });
  }

  const R = 46, CX = 60, CY = 60, SW = 16;
  const CIRC = 2 * Math.PI * R;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  // segments: [{ key, label, value, colorClass }] — colorClass is one of
  // green/amber/red/blue/accent/muted, resolved through CSS (.donut-c-*,
  // .donut-dot.c-*) rather than inline var() on an SVG presentation
  // attribute, matching how the rest of the app themes by classname.
  // opts: { centerLabel, formatTotal(n), formatValue(n) }
  function renderDonut(container, segments, opts) {
    opts = opts || {};
    const total = segments.reduce((s, seg) => s + (seg.value || 0), 0);
    const fresh = container.dataset.donutInit !== '1';

    if (fresh) {
      container.dataset.donutInit = '1';
      container.innerHTML =
        '<div class="donut-wrap">' +
          '<div class="donut-svg-box">' +
            '<svg viewBox="0 0 120 120" class="donut-svg">' +
              '<circle class="donut-track" cx="' + CX + '" cy="' + CY + '" r="' + R + '" stroke-width="' + SW + '"></circle>' +
              '<g class="donut-segs" transform="rotate(-90 ' + CX + ' ' + CY + ')"></g>' +
            '</svg>' +
            '<div class="donut-center">' +
              '<div class="donut-center-value"></div>' +
              '<div class="donut-center-label">' + esc(opts.centerLabel || 'Total') + '</div>' +
            '</div>' +
          '</div>' +
          '<div class="donut-legend"></div>' +
        '</div>';
      const g = container.querySelector('.donut-segs');
      segments.forEach(seg => {
        const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        c.setAttribute('cx', CX); c.setAttribute('cy', CY); c.setAttribute('r', R);
        c.setAttribute('stroke-width', SW);
        c.setAttribute('fill', 'none');
        c.setAttribute('stroke-dasharray', '0 ' + CIRC.toFixed(2));
        c.setAttribute('class', 'donut-seg donut-c-' + seg.colorClass);
        g.appendChild(c);
      });
      container.querySelector('.donut-legend').innerHTML = segments.map(seg =>
        '<div class="donut-legend-item" data-key="' + esc(seg.key) + '">' +
          '<i class="donut-dot c-' + seg.colorClass + '"></i>' +
          '<span class="donut-legend-label">' + esc(seg.label) + '</span>' +
          '<span class="donut-legend-value"></span>' +
        '</div>'
      ).join('');
    }

    const g = container.querySelector('.donut-segs');
    const legend = container.querySelector('.donut-legend');
    let offset = 0;
    segments.forEach((seg, i) => {
      const circle = g.children[i];
      const pct = total ? seg.value / total : 0;
      const len = pct * CIRC;
      const myOffset = offset;
      const apply = () => {
        circle.setAttribute('stroke-dasharray', len.toFixed(2) + ' ' + (CIRC - len).toFixed(2));
        circle.setAttribute('stroke-dashoffset', (-myOffset).toFixed(2));
      };
      if (fresh) requestAnimationFrame(() => requestAnimationFrame(apply));
      else apply();
      offset += len;

      // seg.label is always one of this file's own hardcoded strings (role/
      // status/etc. keys) — never user-controlled text — so building this
      // tooltip's HTML directly is safe; anything reader-supplied (company/
      // billboard/area names) goes through the escape-twice wireTooltips()
      // path above instead.
      const tipHtml = '<b>' + esc(seg.label) + '</b><br>' +
        (opts.formatValue ? opts.formatValue(seg.value) : seg.value) +
        (total ? ' · ' + Math.round(pct * 100) + '%' : '');
      circle.onmouseenter = e => { showTooltip(e.clientX, e.clientY, tipHtml); circle.classList.add('hover'); };
      circle.onmousemove = e => showTooltip(e.clientX, e.clientY, tipHtml);
      circle.onmouseleave = () => { hideTooltip(); circle.classList.remove('hover'); };

      const item = legend.children[i];
      if (item) {
        item.querySelector('.donut-legend-value').textContent = opts.formatValue ? opts.formatValue(seg.value) : seg.value;
        item.onmouseenter = e => { showTooltip(e.clientX, e.clientY, tipHtml); circle.classList.add('hover'); };
        item.onmousemove = e => showTooltip(e.clientX, e.clientY, tipHtml);
        item.onmouseleave = () => { hideTooltip(); circle.classList.remove('hover'); };
      }
    });

    const center = container.querySelector('.donut-center-value');
    if (center) center.textContent = opts.formatTotal ? opts.formatTotal(total) : total;
    container.querySelector('.donut-svg-box').classList.toggle('empty', !total);
  }

  // Parses a rendered stat string like "LKR 1.2M", "1,234", "58%" or "150K"
  // into { prefix, suffix, value (real units), decimals, mult, useCommas } so
  // it can be re-formatted at any intermediate value during a count-up tween.
  // Strings with no digit at all ("HEAVY", "—") or more than one numeric run
  // ("~2m 15s") don't match and are left completely alone — only single-number
  // stats animate; everything else just renders as normal, static text.
  function parseStatText(text) {
    const m = String(text).trim().match(/^([^\d]*)([\d][\d,]*(?:\.\d+)?)([a-zA-Z%]*)$/);
    if (!m) return null;
    const numStr = m[2].replace(/,/g, '');
    const suffix = m[3];
    const decimals = (numStr.split('.')[1] || '').length;
    const mult = /^k$/i.test(suffix) ? 1e3 : /^m$/i.test(suffix) ? 1e6 : 1;
    return { prefix: m[1], suffix, value: parseFloat(numStr) * mult, decimals, mult, useCommas: mult === 1 && !suffix };
  }
  function formatStat(n, meta) {
    const shown = n / meta.mult;
    const numText = meta.useCommas ? Math.round(shown).toLocaleString('en-US') : shown.toFixed(meta.decimals);
    return meta.prefix + numText + meta.suffix;
  }
  const REDUCED_MOTION = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // Tweens every .kpi-value / .stat-value / .donut-center-value under `root`
  // (default: whole document) from its last-known numeric value to whatever
  // was just rendered into it — called after each re-render so KPIs/donut
  // totals count up (or down) live instead of hard-snapping to the new number.
  // Safe to call repeatedly: an element whose text hasn't changed since the
  // last call is skipped, so re-running it on an unrelated pane is cheap.
  function animateStatNumbers(root) {
    (root || document).querySelectorAll('.kpi-value, .stat-value, .donut-center-value').forEach(el => {
      const targetText = el.textContent;
      if (el.dataset.statTarget === targetText) return;
      const meta = parseStatText(targetText);
      if (!meta) { el.dataset.statTarget = targetText; return; }
      el.dataset.statTarget = targetText;
      if (REDUCED_MOTION) { el.dataset.statValue = meta.value; return; }
      const fromVal = el.dataset.statValue != null ? Number(el.dataset.statValue) : 0;
      el.dataset.statValue = meta.value;
      const start = performance.now();
      const duration = 700;
      (function tick(now) {
        const t = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - t, 3);
        el.textContent = t < 1 ? formatStat(fromVal + (meta.value - fromVal) * eased, meta) : targetText;
        if (t < 1) requestAnimationFrame(tick);
      })(start);
    });
  }

  // Single-series time line with a snapping crosshair + tooltip. One y-axis,
  // zero-based, null values break the line into a gap instead of being drawn
  // as zero (an outage day isn't "no traffic"). Arrow keys step the crosshair
  // when the chart has focus; opts.table toggles a plain table view of the
  // same points so no value is reachable only by hovering.
  // points: [{ x: 'YYYY-MM-DD', v: number|null }]
  // opts: { label, format(v), table: bool }
  const SVG_NS = 'http://www.w3.org/2000/svg';
  function svgEl(tag, attrs) {
    const n = document.createElementNS(SVG_NS, tag);
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    return n;
  }
  // Round tick step (1/2/5 × 10^n) giving ~4 gridlines; whole numbers only,
  // since every series here is a count or a 0–100 score.
  function niceStep(max) {
    if (max <= 4) return 1;
    const raw = max / 4;
    const p = Math.pow(10, Math.floor(Math.log10(raw)));
    const m = raw / p;
    return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
  }
  function fmtDay(iso, long) {
    const d = new Date(iso + 'T00:00:00');
    return d.toLocaleDateString(undefined, long ? { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' } : { day: 'numeric', month: 'short' });
  }

  function renderLineChart(container, points, opts) {
    opts = opts || {};
    const fmt = opts.format || (v => String(v));
    container.innerHTML = '';
    if (opts.table) {
      const table = document.createElement('table');
      table.className = 'chart-table';
      const head = table.createTHead().insertRow();
      ['Date', opts.label || 'Value'].forEach(h => { const th = document.createElement('th'); th.textContent = h; head.appendChild(th); });
      const body = table.createTBody();
      points.slice().reverse().forEach(p => {
        const r = body.insertRow();
        r.insertCell().textContent = fmtDay(p.x, true);
        r.insertCell().textContent = p.v == null ? '—' : fmt(p.v);
      });
      const wrap = document.createElement('div');
      wrap.className = 'chart-table-wrap';
      wrap.appendChild(table);
      container.appendChild(wrap);
      return;
    }

    const W = Math.max(280, container.clientWidth || 600), H = 240;
    const M = { top: 14, right: 12, bottom: 26, left: 40 };
    const iw = W - M.left - M.right, ih = H - M.top - M.bottom;
    const vals = points.map(p => p.v).filter(v => v != null);
    const step = niceStep(Math.max(0, ...vals));
    const yMax = Math.max(step, Math.ceil(Math.max(0, ...vals) / step) * step);
    const tickCount = Math.round(yMax / step);
    const n = points.length;
    const xAt = i => M.left + (n <= 1 ? iw / 2 : (i / (n - 1)) * iw);
    const yAt = v => M.top + ih - (v / yMax) * ih;

    const svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'line-chart', role: 'img', 'aria-label': (opts.label || 'Trend') + ' over the last ' + n + ' days' });
    for (let k = 0; k <= tickCount; k++) {
      const v = step * k, y = yAt(v);
      svg.appendChild(svgEl('line', { x1: M.left, x2: W - M.right, y1: y, y2: y, class: 'lc-grid' + (k === 0 ? ' base' : '') }));
      const t = svgEl('text', { x: M.left - 8, y: y + 3, class: 'lc-axis', 'text-anchor': 'end' });
      t.textContent = fmt(v);
      svg.appendChild(t);
    }
    const ticks = Math.min(6, n);
    for (let k = 0; k < ticks; k++) {
      const i = Math.round((k / Math.max(1, ticks - 1)) * (n - 1));
      const t = svgEl('text', { x: xAt(i), y: H - 6, class: 'lc-axis', 'text-anchor': k === 0 ? 'start' : k === ticks - 1 ? 'end' : 'middle' });
      t.textContent = fmtDay(points[i].x);
      svg.appendChild(t);
    }

    // Contiguous non-null runs → one path + area each.
    let run = [];
    const runs = [];
    points.forEach((p, i) => { if (p.v == null) { if (run.length) runs.push(run); run = []; } else run.push(i); });
    if (run.length) runs.push(run);
    runs.forEach(r => {
      const d = r.map((i, j) => (j ? 'L' : 'M') + xAt(i).toFixed(1) + ' ' + yAt(points[i].v).toFixed(1)).join(' ');
      if (r.length > 1) {
        svg.appendChild(svgEl('path', { d: d + ' L' + xAt(r[r.length - 1]).toFixed(1) + ' ' + yAt(0) + ' L' + xAt(r[0]).toFixed(1) + ' ' + yAt(0) + ' Z', class: 'lc-area' }));
        svg.appendChild(svgEl('path', { d, class: 'lc-line' }));
      } else {
        svg.appendChild(svgEl('circle', { cx: xAt(r[0]), cy: yAt(points[r[0]].v), r: 3, class: 'lc-solo' }));
      }
    });

    const cross = svgEl('line', { y1: M.top, y2: M.top + ih, class: 'lc-cross' });
    const dot = svgEl('circle', { r: 4.5, class: 'lc-dot' });
    cross.style.display = dot.style.display = 'none';
    svg.appendChild(cross);
    svg.appendChild(dot);
    const hit = svgEl('rect', { x: M.left, y: M.top, width: iw, height: ih, fill: 'transparent', class: 'lc-hit' });
    svg.appendChild(hit);
    container.appendChild(svg);
    if (!n) return;

    let cur = -1;
    function show(i, clientX, clientY) {
      cur = Math.max(0, Math.min(n - 1, i));
      const p = points[cur], x = xAt(cur);
      cross.setAttribute('x1', x); cross.setAttribute('x2', x);
      cross.style.display = '';
      if (p.v == null) dot.style.display = 'none';
      else { dot.setAttribute('cx', x); dot.setAttribute('cy', yAt(p.v)); dot.style.display = ''; }
      const html = '<b class="tt-value">' + esc(p.v == null ? 'No data' : fmt(p.v)) + '</b>' +
        '<span class="tt-label"><i class="tt-key"></i>' + esc(opts.label || '') + '</span>' +
        '<span class="tt-date">' + esc(fmtDay(p.x, true)) + '</span>';
      if (clientX == null) {
        const r = svg.getBoundingClientRect();
        clientX = r.left + (x / W) * r.width; clientY = r.top + (yAt(p.v || 0) / H) * r.height;
      }
      showTooltip(clientX, clientY, html);
    }
    function clear() { cross.style.display = dot.style.display = 'none'; hideTooltip(); }
    hit.addEventListener('pointermove', e => {
      const r = svg.getBoundingClientRect();
      const sx = ((e.clientX - r.left) / r.width) * W;
      show(Math.round(((sx - M.left) / iw) * (n - 1)), e.clientX, e.clientY);
    });
    hit.addEventListener('pointerleave', clear);
    container.tabIndex = 0;
    container.onkeydown = e => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      show((cur < 0 ? n - 1 : cur) + (e.key === 'ArrowLeft' ? -1 : 1));
    };
    container.onblur = clear;
  }

  // Part-to-whole as one horizontal stacked bar with a counted legend —
  // replaces donuts for small category counts, where arcs are hard to compare.
  // segments: [{ label, value, colorClass }] — colorClass: green/amber/red/accent/muted
  function stackBar(segments) {
    const total = segments.reduce((s, x) => s + (x.value || 0), 0);
    const segs = segments.filter(s => s.value).map(s => {
      const pct = (s.value / total) * 100;
      return '<div class="seg ' + s.colorClass + '" data-anim-prop="flexBasis" data-anim-val="' + pct + '%"' +
        ' data-tip-label="' + esc(s.label) + '" data-tip-value="' + esc(s.value + ' · ' + Math.round(pct) + '%') + '"></div>';
    }).join('');
    return '<div class="util-bar' + (total ? '' : ' empty') + '">' + segs + '</div>' +
      '<div class="util-legend">' + segments.map(s =>
        '<span><i class="dot ' + s.colorClass + '"></i>' + esc(s.label) + ' <b>' + (s.value || 0) + '</b></span>').join('') + '</div>';
  }

  window.renderLineChart = renderLineChart;
  window.stackBar = stackBar;
  window.renderDonut = renderDonut;
  window.chartTooltip = { show: showTooltip, hide: hideTooltip };
  window.wireTooltips = wireTooltips;
  window.animateIn = animateIn;
  window.animateStatNumbers = animateStatNumbers;
})();
