/* OZONE Shield: Threat Watch dashboard. Draws the "at a glance" figures, the
   weekly column chart, the vendor bars and the data-health panel from the
   snapshot our server keeps (/api/threats). Plain SVG and HTML, no library,
   so it runs under the site's strict Content Security Policy. Every value
   is written with textContent; nothing from the data becomes markup. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var SVG = 'http://www.w3.org/2000/svg';
  var num = function (n) { return Number(n).toLocaleString('en-GB'); };
  var fmtDay = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
  var fmtFull = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
  var fmtWhen = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', day: 'numeric', month: 'short', timeZone: 'Europe/London', timeZoneName: 'short' });
  var day = function (s) { return fmtDay.format(new Date(s + 'T00:00:00Z')); };

  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt != null) n.textContent = txt;
    return n;
  }
  function svg(tag, attrs, parent) {
    var n = document.createElementNS(SVG, tag);
    for (var k in attrs) n.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(n);
    return n;
  }

  /* ---------- figures ---------- */
  function figures(kev) {
    var s = kev && kev.stats;
    if (!s) return;
    $('glanceAsOf').textContent = 'Counted ' + fmtFull.format(new Date(s.asOf + 'T00:00:00Z')) + ', catalogue version ' + (kev.version || 'unknown') + '.';
    $('dHero').textContent = num(s.added30);
    if (s.prev30 !== null && s.prev30 !== undefined) {
      var d = s.added30 - s.prev30;
      $('dHeroDelta').textContent = (d === 0 ? 'Same as' : (d > 0 ? '+' : '−') + num(Math.abs(d)) + ' on') + ' the 30 days before (' + num(s.prev30) + ')';
    }
    $('d7').textContent = num(s.added7);
    $('dRansom').textContent = num(s.ransomware30) + ' of ' + num(s.added30);
    $('dVendors').textContent = num(s.vendorCount30);
    $('dTotal').textContent = kev.count ? num(kev.count) : '–';
  }

  /* ---------- weekly columns ---------- */
  var tip = null;
  // The tooltip is visual only: each bar's aria-label already says the same.
  function tooltip(target, value, label) {
    if (!tip) { tip = el('div', 'chart-tip'); tip.setAttribute('aria-hidden', 'true'); document.body.appendChild(tip); }
    tip.textContent = '';
    tip.appendChild(el('b', null, value));
    tip.appendChild(el('span', null, label));
    var r = target.getBoundingClientRect();
    tip.style.left = (r.left + r.width / 2 + window.scrollX) + 'px';
    tip.style.top = (r.top + window.scrollY - 8) + 'px';
    tip.classList.add('show');
  }
  function hideTip() { if (tip) tip.classList.remove('show'); }

  function niceMax(v) {
    // even steps, so the middle gridline is a whole number
    var steps = [4, 6, 8, 10, 12, 16, 20, 24, 30, 40, 50, 60, 80, 100, 120, 160, 200];
    for (var i = 0; i < steps.length; i++) if (v <= steps[i]) return steps[i];
    return Math.ceil(v / 100) * 100;
  }

  function weekChart(weeks) {
    var box = $('weekChart');
    box.textContent = '';
    if (!weeks || !weeks.length) { box.appendChild(el('p', 'tw-empty', 'Not available yet')); return; }
    var W = Math.max(280, box.clientWidth || 560), H = 220;
    var pad = { l: 32, r: 8, t: 22, b: 28 };
    var iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
    var vals = weeks.map(function (w) { return w.count; });
    var max = niceMax(Math.max.apply(null, vals.filter(function (v) { return v !== null; }).concat([1])));
    var s = svg('svg', { viewBox: '0 0 ' + W + ' ' + H, width: W, height: H, class: 'chart-svg' }, box);
    // recessive gridlines and clean ticks
    [0, max / 2, max].forEach(function (v) {
      var y = pad.t + ih - (v / max) * ih;
      svg('line', { x1: pad.l, x2: W - pad.r, y1: y, y2: y, class: 'grid' }, s);
      var t = svg('text', { x: pad.l - 8, y: y + 4, class: 'tick', 'text-anchor': 'end' }, s);
      t.textContent = num(v);
    });
    var slot = iw / weeks.length, bw = Math.min(24, slot - 6);
    weeks.forEach(function (w, i) {
      var x = pad.l + i * slot + (slot - bw) / 2;
      var label = day(w.start) + ' – ' + day(w.end);
      var g = svg('g', { class: 'col', tabindex: '0', role: 'img' }, s);
      if (w.count === null) {
        g.setAttribute('aria-label', label + ': no data');
        var nt = svg('text', { x: x + bw / 2, y: pad.t + ih - 4, class: 'tick', 'text-anchor': 'middle' }, g);
        nt.textContent = '–';
      } else {
        g.setAttribute('aria-label', label + ': ' + w.count + (w.count === 1 ? ' flaw' : ' flaws'));
        var h = Math.max(w.count ? 2 : 0, (w.count / max) * ih), y = pad.t + ih - h, r = Math.min(4, h, bw / 2);
        // 4px rounded data-end, square at the baseline
        svg('path', { class: 'bar', d: 'M' + x + ',' + (pad.t + ih) + 'V' + (y + r) + 'Q' + x + ',' + y + ' ' + (x + r) + ',' + y + 'H' + (x + bw - r) + 'Q' + (x + bw) + ',' + y + ' ' + (x + bw) + ',' + (y + r) + 'V' + (pad.t + ih) + 'Z' }, g);
        // the hit target is the whole slot, bigger than the bar
        svg('rect', { x: pad.l + i * slot, y: pad.t, width: slot, height: ih, class: 'hit' }, g);
        if (i === weeks.length - 1) { // label only the latest week, on its cap
          var vt = svg('text', { x: x + bw / 2, y: y - 6, class: 'cap', 'text-anchor': 'middle' }, g);
          vt.textContent = num(w.count);
        }
        var show = function () { tooltip(g, num(w.count) + (w.count === 1 ? ' flaw' : ' flaws'), label); };
        g.addEventListener('pointerenter', show);
        g.addEventListener('focus', show);
        g.addEventListener('pointerleave', hideTip);
        g.addEventListener('blur', hideTip);
      }
      if (i % 4 === 0 || i === weeks.length - 1) {
        var xt = svg('text', { x: x + bw / 2, y: H - 8, class: 'tick', 'text-anchor': 'middle' }, s);
        xt.textContent = i === weeks.length - 1 ? 'This week' : day(w.start);
      }
    });
    // table view: every value reachable without hovering
    var tb = $('weekTable'); tb.textContent = '';
    weeks.slice().reverse().forEach(function (w) {
      var tr = el('tr');
      tr.appendChild(el('td', null, day(w.start) + ' – ' + day(w.end)));
      tr.appendChild(el('td', null, w.count === null ? 'No data' : num(w.count)));
      tb.appendChild(tr);
    });
  }

  /* ---------- vendor bars ---------- */
  function vendorBars(list) {
    var ol = $('vendorBars');
    ol.textContent = '';
    if (!list || !list.length) { ol.appendChild(el('li', 'tw-empty', 'Not available yet')); return; }
    var top = list[0].count || 1;
    list.forEach(function (v) {
      var li = el('li');
      li.appendChild(el('span', 'vbar-name', v.name));
      var track = el('span', 'vbar-track');
      var fill = el('i', 'vbar-fill');
      fill.style.setProperty('--w', String(v.count / top));
      track.appendChild(fill);
      track.appendChild(el('b', 'vbar-val', num(v.count)));
      li.appendChild(track);
      li.setAttribute('aria-label', v.name + ': ' + v.count + (v.count === 1 ? ' flaw' : ' flaws'));
      ol.appendChild(li);
    });
  }

  /* ---------- data health ---------- */
  function health(snap) {
    var ul = $('health');
    ul.textContent = '';
    var now = Date.now();
    var p = snap.problems || {};
    function row(name, at, problem, notConnected) {
      var state, label;
      if (notConnected) { state = 'off'; label = 'Not connected'; }
      else if (!at) { state = 'bad'; label = 'No data yet'; }
      else if (now - Date.parse(at) > 2 * 3600e3) { state = 'warn'; label = 'Out of date'; }
      else if (problem) { state = 'warn'; label = 'Partly working'; }
      else { state = 'ok'; label = 'Working'; }
      var li = el('li', 'health-row h-' + state);
      li.appendChild(el('span', 'h-icon')).setAttribute('aria-hidden', 'true');
      li.appendChild(el('b', null, name));
      li.appendChild(el('span', 'h-state', label));
      li.appendChild(el('span', 'h-when', at ? 'Updated ' + fmtWhen.format(new Date(at)) : ''));
      if (problem && !notConnected) li.appendChild(el('span', 'h-note', problem));
      ul.appendChild(li);
    }
    var src = (snap.news && snap.news.sources) || [];
    var down = src.filter(function (s) { return !s.ok; }).length;
    row('CISA vulnerability catalogue', snap.kevAt, p.kev, false);
    row('Security news (' + (src.length || 'all') + ' sources)', snap.newsAt, down ? down + (down === 1 ? ' source' : ' sources') + ' not answering: ' + (p.news || '') : p.news, false);
    row('Cloudflare Radar attack data', snap.radarAt, p.radar, !snap.radar && /not connected/.test(p.radar || ''));
    row('Cloudflare Radar outage data', snap.outagesAt, p.outages, !snap.outages && /not connected/.test(p.outages || ''));
  }

  var last = null;
  window.OzoneDash = {
    render: function (snap) {
      last = snap;
      figures(snap.kev);
      weekChart(snap.kev && snap.kev.stats && snap.kev.stats.weeks);
      vendorBars(snap.kev && snap.kev.stats && snap.kev.stats.vendors30);
      health(snap);
    }
  };
  var rt = null;
  window.addEventListener('resize', function () {
    clearTimeout(rt);
    rt = setTimeout(function () { if (last && last.kev && last.kev.stats) weekChart(last.kev.stats.weeks); }, 150);
  }, { passive: true });
  window.addEventListener('scroll', hideTip, { passive: true });
})();
