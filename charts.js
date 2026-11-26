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
      // Mid-tween the element shows an intermediate number; if nothing has
      // overwritten it since our last frame, it isn't a new target — skip,
      // or a second call would lock in that half-way value as the "real" one.
      if (el._tweenShown != null && el.textContent === el._tweenShown) return;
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
      const run = el._tweenRun = (el._tweenRun || 0) + 1;   // a newer tween cancels this one
      (function tick(now) {
        if (el._tweenRun !== run) return;
        const t = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - t, 3);
        if (t < 1) {
          el.textContent = el._tweenShown = formatStat(fromVal + (meta.value - fromVal) * eased, meta);
          requestAnimationFrame(tick);
        } else {
          el.textContent = targetText;
          el._tweenShown = null;
        }
      })(start);
    });
  }

  // Time/sequence line chart — one y-axis, zero-based, one or more series.
  // Null values break a line into a gap instead of being drawn as zero (an
  // outage day isn't "no traffic"). A snapping crosshair + tooltip lists
  // every series at the hovered x; arrow keys step it when focused.
  // opts.table swaps in a plain table of the same numbers.
  //
  // Live updates: calling it again on the same container with the same
  // shape (point count, series, y-scale, width) only rewrites the path
  // geometry, so CSS transitions on `d` morph the lines into their new
  // positions instead of the chart flashing and redrawing.
  //
  // series: [{ key, label, points: [{ x, v }], kind: 'primary'|'reference' }]
  //   — or a bare points array for a single primary series.
  // opts: { label, format(v), xFormat(x, long), table, markerIndex, height, connectGaps }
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
  // Contiguous non-null runs; connectGaps joins across nulls instead (for
  // series where a missing point means "not sampled", not "outage").
  function runsOf(points, connectGaps) {
    if (connectGaps) { const all = []; points.forEach((p, i) => { if (p.v != null) all.push(i); }); return all.length ? [all] : []; }
    const runs = []; let run = [];
    points.forEach((p, i) => { if (p.v == null) { if (run.length) runs.push(run); run = []; } else run.push(i); });
    if (run.length) runs.push(run);
    return runs;
  }

  function renderLineChart(container, seriesIn, opts) {
    opts = opts || {};
    const series = Array.isArray(seriesIn) && seriesIn.length && seriesIn[0].points
      ? seriesIn : [{ key: 'main', label: opts.label || '', points: seriesIn || [], kind: 'primary' }];
    const fmt = opts.format || (v => String(v));
    const xFmt = opts.xFormat || fmtDay;
    const base = series[0].points;
    const n = base.length;

    if (opts.table) {
      delete container.dataset.lcSig;
      container.innerHTML = '';
      const table = document.createElement('table');
      table.className = 'chart-table';
      const head = table.createTHead().insertRow();
      [''].concat(series.map(s => s.label)).forEach((h, i) => { const th = document.createElement('th'); th.textContent = i ? h : (opts.xTitle || 'Date'); head.appendChild(th); });
      const body = table.createTBody();
      for (let i = n - 1; i >= 0; i--) {
        const r = body.insertRow();
        r.insertCell().textContent = xFmt(base[i].x, true);
        series.forEach(s => { const v = s.points[i] && s.points[i].v; r.insertCell().textContent = v == null ? '—' : fmt(v); });
      }
      const wrap = document.createElement('div');
      wrap.className = 'chart-table-wrap';
      wrap.appendChild(table);
      container.appendChild(wrap);
      return;
    }

    const W = Math.max(280, container.clientWidth || 600), H = opts.height || 240;
    const M = { top: 14, right: 12, bottom: 26, left: 40 };
    const iw = W - M.left - M.right, ih = H - M.top - M.bottom;
    const vals = [];
    series.forEach(s => s.points.forEach(p => { if (p.v != null) vals.push(p.v); }));
    const vmax = Math.max(0, ...vals);
    const step = niceStep(vmax);
    const yMax = Math.max(step, Math.ceil(vmax / step) * step);
    const xAt = i => M.left + (n <= 1 ? iw / 2 : (i / (n - 1)) * iw);
    const yAt = v => M.top + ih - (v / yMax) * ih;

    const sig = [W, H, n, yMax, series.map(s => s.key).join(',')].join('|');
    let svg = container.querySelector('svg.line-chart');
    const fresh = !svg || container.dataset.lcSig !== sig;

    if (fresh) {
      container.innerHTML = '';
      container.dataset.lcSig = sig;
      svg = svgEl('svg', { viewBox: '0 0 ' + W + ' ' + H, class: 'line-chart', role: 'img', 'aria-label': series.map(s => s.label).join(' and ') });
      const tickCount = Math.round(yMax / step);
      for (let k = 0; k <= tickCount; k++) {
        const v = step * k, y = yAt(v);
        svg.appendChild(svgEl('line', { x1: M.left, x2: W - M.right, y1: y, y2: y, class: 'lc-grid' + (k === 0 ? ' base' : '') }));
        const t = svgEl('text', { x: M.left - 8, y: y + 3, class: 'lc-axis', 'text-anchor': 'end' });
        t.textContent = fmt(v);
        svg.appendChild(t);
      }
      const ticks = Math.min(opts.xTicks || 6, n);
      for (let k = 0; k < ticks; k++) {
        const i = Math.round((k / Math.max(1, ticks - 1)) * (n - 1));
        const t = svgEl('text', { x: xAt(i), y: H - 6, class: 'lc-axis', 'text-anchor': k === 0 ? 'start' : k === ticks - 1 ? 'end' : 'middle' });
        t.textContent = xFmt(base[i].x);
        svg.appendChild(t);
      }
      const marker = svgEl('g', { class: 'lc-marker' });
      marker.appendChild(svgEl('line', { y1: M.top, y2: M.top + ih }));
      const ml = svgEl('text', { y: M.top + 10, class: 'lc-marker-label' });
      marker.appendChild(ml);
      svg.appendChild(marker);
      series.forEach(s => {
        const g = svgEl('g', { class: 'lc-series ' + (s.kind || 'primary'), 'data-key': s.key });
        svg.appendChild(g);
      });
      const cross = svgEl('line', { y1: M.top, y2: M.top + ih, class: 'lc-cross' });
      cross.style.display = 'none';
      svg.appendChild(cross);
      series.forEach(s => { const d = svgEl('circle', { r: 4.5, class: 'lc-dot ' + (s.kind || 'primary'), 'data-key': s.key }); d.style.display = 'none'; svg.appendChild(d); });
      svg.appendChild(svgEl('rect', { x: M.left, y: M.top, width: iw, height: ih, fill: 'transparent', class: 'lc-hit' }));
      container.appendChild(svg);
    }

    // (Re)draw geometry. One path per contiguous run; when the run layout is
    // unchanged the existing <path>s get a new `d`, which CSS transitions.
    series.forEach(s => {
      const g = svg.querySelector('.lc-series[data-key="' + s.key + '"]');
      const runs = runsOf(s.points, opts.connectGaps);
      const sameLayout = !fresh && g.childElementCount === runs.length * 2;
      if (!sameLayout) g.innerHTML = '';
      runs.forEach((r, ri) => {
        const line = r.map((i, j) => (j ? 'L' : 'M') + xAt(i).toFixed(1) + ' ' + yAt(s.points[i].v).toFixed(1)).join(' ');
        const close = r.length > 1 ? ' L' + xAt(r[r.length - 1]).toFixed(1) + ' ' + yAt(0) + ' L' + xAt(r[0]).toFixed(1) + ' ' + yAt(0) + ' Z' : '';
        const area = r.length > 1 ? line + close : 'M0 0';
        const lineD = r.length > 1 ? line : 'M' + xAt(r[0]).toFixed(1) + ' ' + yAt(s.points[r[0]].v).toFixed(1) + ' h0.01';
        if (sameLayout) {
          g.children[ri * 2].setAttribute('d', area);
          g.children[ri * 2 + 1].setAttribute('d', lineD);
        } else {
          g.appendChild(svgEl('path', { d: area, class: 'lc-area' }));
          const p = svgEl('path', { d: lineD, class: 'lc-line' + (fresh ? ' draw' : ''), pathLength: '1' });
          g.appendChild(p);
        }
      });
    });

    const marker = svg.querySelector('.lc-marker');
    if (opts.markerIndex != null && opts.markerIndex >= 0 && opts.markerIndex < n) {
      const mx = xAt(opts.markerIndex);
      marker.style.display = '';
      marker.querySelector('line').setAttribute('x1', mx);
      marker.querySelector('line').setAttribute('x2', mx);
      const ml = marker.querySelector('text');
      ml.setAttribute('x', mx + 5);
      ml.textContent = opts.markerLabel || 'Now';
    } else marker.style.display = 'none';

    if (!n) return;
    const cross = svg.querySelector('.lc-cross');
    const dots = svg.querySelectorAll('.lc-dot');
    const hit = svg.querySelector('.lc-hit');
    let cur = -1;
    function show(i, clientX, clientY) {
      cur = Math.max(0, Math.min(n - 1, i));
      const x = xAt(cur);
      cross.setAttribute('x1', x); cross.setAttribute('x2', x);
      cross.style.display = '';
      let html = '';
      series.forEach((s, si) => {
        const p = s.points[cur], dot = dots[si];
        if (!p || p.v == null) dot.style.display = 'none';
        else { dot.setAttribute('cx', x); dot.setAttribute('cy', yAt(p.v)); dot.style.display = ''; }
        html += '<span class="tt-row"><i class="tt-key ' + (s.kind || 'primary') + '"></i><b class="tt-value">' +
          esc(!p || p.v == null ? '—' : fmt(p.v)) + '</b><span class="tt-label">' + esc(s.label) + '</span></span>';
      });
      html = '<span class="tt-date">' + esc(xFmt(base[cur].x, true)) + '</span>' + html;
      if (clientX == null) {
        const r = svg.getBoundingClientRect();
        const v0 = series[0].points[cur] && series[0].points[cur].v;
        clientX = r.left + (x / W) * r.width; clientY = r.top + (yAt(v0 || 0) / H) * r.height;
      }
      showTooltip(clientX, clientY, html);
    }
    function clear() { cross.style.display = 'none'; dots.forEach(d => { d.style.display = 'none'; }); hideTooltip(); }
    hit.onpointermove = e => {
      const r = svg.getBoundingClientRect();
      const sx = ((e.clientX - r.left) / r.width) * W;
      show(Math.round(((sx - M.left) / iw) * (n - 1)), e.clientX, e.clientY);
    };
    hit.onpointerleave = clear;
    container.tabIndex = 0;
    container.onkeydown = e => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      show((cur < 0 ? n - 1 : cur) + (e.key === 'ArrowLeft' ? -1 : 1));
    };
    container.onblur = clear;
  }

  // Inline sparkline (no axes) — decoration beside a headline number, so it
  // carries no hover layer; the full series lives in the charts below.
  function sparkline(values, opts) {
    opts = opts || {};
    const W = opts.width || 120, H = opts.height || 32, pad = 2;
    const pts = values.map((v, i) => ({ v, i })).filter(p => p.v != null);
    if (pts.length < 2) return '<svg class="spark empty" viewBox="0 0 ' + W + ' ' + H + '"></svg>';
    const max = Math.max(1, ...pts.map(p => p.v)), n = values.length;
    const x = i => pad + (i / Math.max(1, n - 1)) * (W - pad * 2);
    const y = v => H - pad - (v / max) * (H - pad * 2);
    const line = pts.map((p, j) => (j ? 'L' : 'M') + x(p.i).toFixed(1) + ' ' + y(p.v).toFixed(1)).join(' ');
    const area = line + ' L' + x(pts[pts.length - 1].i).toFixed(1) + ' ' + (H - pad) + ' L' + x(pts[0].i).toFixed(1) + ' ' + (H - pad) + ' Z';
    const last = pts[pts.length - 1];
    return '<svg class="spark ' + (opts.tone || '') + '" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" aria-hidden="true">' +
      '<path class="spark-area" d="' + area + '"/><path class="spark-line" pathLength="1" d="' + line + '"/>' +
      '<circle class="spark-end" r="2.5" cx="' + x(last.i).toFixed(1) + '" cy="' + y(last.v).toFixed(1) + '"/></svg>';
  }

  // Semicircle gauge for one 0–100 headline value. The arc animates by
  // stroke-dashoffset, so repeated calls on the same element sweep smoothly.
  function renderGauge(container, value, opts) {
    opts = opts || {};
    const R = 70, C = Math.PI * R;
    if (!container.querySelector('.gauge-svg')) {
      container.innerHTML =
        '<svg class="gauge-svg" viewBox="0 0 180 104" role="img">' +
          '<path class="gauge-track" d="M20 92 A70 70 0 0 1 160 92" pathLength="' + C.toFixed(1) + '"/>' +
          '<path class="gauge-fill" d="M20 92 A70 70 0 0 1 160 92" stroke-dasharray="' + C.toFixed(1) + '" stroke-dashoffset="' + C.toFixed(1) + '"/>' +
        '</svg>' +
        '<div class="gauge-center"><div class="gauge-value"></div><div class="gauge-label"></div></div>';
    }
    const v = value == null ? 0 : Math.max(0, Math.min(100, value));
    const fill = container.querySelector('.gauge-fill');
    fill.setAttribute('class', 'gauge-fill ' + (opts.tone || ''));
    requestAnimationFrame(() => requestAnimationFrame(() => fill.setAttribute('stroke-dashoffset', (C * (1 - v / 100)).toFixed(1))));
    container.querySelector('.gauge-value').textContent = value == null ? '—' : String(Math.round(value));
    container.querySelector('.gauge-label').textContent = opts.label || '';
    container.querySelector('svg').setAttribute('aria-label', (opts.label || 'Value') + ': ' + (value == null ? 'no data' : Math.round(value) + ' of 100'));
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
  window.sparkline = sparkline;
  window.renderGauge = renderGauge;
  window.stackBar = stackBar;
  window.renderDonut = renderDonut;
  window.chartTooltip = { show: showTooltip, hide: hideTooltip };
  window.wireTooltips = wireTooltips;
  window.animateIn = animateIn;
  window.animateStatNumbers = animateStatNumbers;
})();
