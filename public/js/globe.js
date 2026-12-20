/* OZONE Shield: live globe. A dotted Earth (Natural Earth land, public domain)
   that turns slowly and can be dragged. Daylight is real: the sun's position
   is worked out from the current time, so the lit side matches the world
   right now. London is marked, with its live time.

   Threat Watch puts what's happening on it (set by live.js):
     - news: a dot on each country named in today's security headlines
     - outages: internet outages Cloudflare's Radar team has confirmed
     - attacks: lines from where web attacks came from to where they landed
   Point at a dot to see what it is; tap or click it to open the details.

   Canvas only, no network requests, so it runs under the site's strict
   Content Security Policy. Labels are written with textContent. */
(function () {
  'use strict';

  var canvas = document.getElementById('globe');
  var land = window.OzoneLand;
  if (!canvas || !land || !canvas.getContext) return;
  var ctx = canvas.getContext('2d');
  var reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var RAD = Math.PI / 180;

  /* Land dots as unit vectors. */
  var pts = [];
  land.rows.forEach(function (row) {
    var lat = row[0] * RAD, n = row[1], hex = row[2];
    for (var k = 0; k < n; k++) {
      var nib = parseInt(hex[k >> 2], 16);
      if (!(nib & (8 >> (k & 3)))) continue;
      var lon = (-180 + (k + 0.5) * 360 / n) * RAD;
      pts.push([Math.cos(lat) * Math.cos(lon), Math.cos(lat) * Math.sin(lon), Math.sin(lat)]);
    }
  });

  /* Where the sun is overhead right now (accurate to well under a degree). */
  function subsolar(date) {
    var d = date.getTime() / 86400000 + 2440587.5 - 2451545.0;
    var g = (357.529 + 0.98560028 * d) * RAD;
    var q = 280.459 + 0.98564736 * d;
    var L = (q + 1.915 * Math.sin(g) + 0.020 * Math.sin(2 * g)) * RAD;
    var e = (23.439 - 0.00000036 * d) * RAD;
    var ra = Math.atan2(Math.cos(e) * Math.sin(L), Math.cos(L));
    var dec = Math.asin(Math.sin(e) * Math.sin(L));
    var gmst = (280.46061837 + 360.98564736629 * d) * RAD;
    var lon = Math.atan2(Math.sin(ra - gmst), Math.cos(ra - gmst));
    return [Math.cos(dec) * Math.cos(lon), Math.cos(dec) * Math.sin(lon), Math.sin(dec)];
  }

  function unit(lat, lon) { lat *= RAD; lon *= RAD; return [Math.cos(lat) * Math.cos(lon), Math.cos(lat) * Math.sin(lon), Math.sin(lat)]; }
  var LV = unit(51.5074, -0.1278);
  var sun = subsolar(new Date());

  /* Attack arcs: great circles lifted off the surface, with a light
     travelling from origin to target. */
  var arcs = [];
  function arcPath(a, b) {
    var dot = Math.max(-1, Math.min(1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2]));
    var ang = Math.acos(dot), s = Math.sin(ang) || 1e-6, out = [], N = 56;
    for (var k = 0; k <= N; k++) {
      var t = k / N, wa = Math.sin((1 - t) * ang) / s, wb = Math.sin(t * ang) / s;
      var lift = 1 + Math.sin(Math.PI * t) * (0.06 + ang * 0.12);
      out.push([(a[0] * wa + b[0] * wb) * lift, (a[1] * wa + b[1] * wb) * lift, (a[2] * wa + b[2] * wb) * lift]);
    }
    return out;
  }

  /* Markers: news and outages. */
  var markers = [];
  var layers = { news: true, outages: true, attacks: true };
  var LAYER_OF = { news: 'news', outage: 'outages' };
  var hover = null, picked = null, onPick = null;

  /* View: centre longitude turns; the tilt keeps the UK in view. */
  var lon0 = -20 * RAD, lat0 = 28 * RAD, dragging = false, moved = 0, lastX = 0, lastY = 0, idleAt = 0;
  var fly = null;
  var css = getComputedStyle(document.documentElement);
  var C = {
    day: css.getPropertyValue('--ink').trim() || '#f6f3ef',
    night: '#7f93ad',
    accent: '#7cc4ff', sun: '#f7b84b', attack: '#ff7a6e', news: '#4fd6c5', outage: '#f7b84b',
    line: css.getPropertyValue('--line').trim() || '#3e3b38'
  };

  var W = 0, H = 0, R = 0, dpr = 1;
  function size() {
    var r = canvas.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = Math.round(r.width); H = Math.round(r.height);
    canvas.width = W * dpr; canvas.height = H * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    R = Math.min(W, H) / 2 - 8;
  }

  function project(v) {
    // Rotate the world so (lat0, lon0) faces the viewer, then drop depth.
    var cl = Math.cos(-lon0), sl = Math.sin(-lon0);
    var x = v[0] * cl - v[1] * sl, y = v[0] * sl + v[1] * cl, z = v[2];
    var cp = Math.cos(lat0), sp = Math.sin(lat0);
    var depth = x * cp + z * sp;          // towards the viewer
    var up = -x * sp + z * cp;
    return [W / 2 + y * R, H / 2 - up * R, depth];
  }

  function markerRadius(m) { return 3.2 + Math.min(5, Math.sqrt(m.weight || 1) * 2); }

  function draw(now) {
    ctx.clearRect(0, 0, W, H);
    if (R <= 0) return; // hidden (a closed tab): nothing to draw until it has a size
    // Atmosphere and disc
    var g = ctx.createRadialGradient(W / 2, H / 2, R * 0.85, W / 2, H / 2, R * 1.12);
    g.addColorStop(0, 'rgba(124,196,255,0.10)'); g.addColorStop(1, 'rgba(124,196,255,0)');
    ctx.fillStyle = g; ctx.beginPath(); ctx.arc(W / 2, H / 2, R * 1.12, 0, Math.PI * 2); ctx.fill();
    ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(W / 2, H / 2, R, 0, Math.PI * 2); ctx.stroke();

    var dot = Math.max(1.1, R / 170);
    for (var i = 0; i < pts.length; i++) {
      var p = project(pts[i]);
      if (p[2] <= 0) continue;
      var lit = pts[i][0] * sun[0] + pts[i][1] * sun[1] + pts[i][2] * sun[2];
      var limb = 0.35 + 0.65 * p[2];
      if (lit > 0.05) { ctx.globalAlpha = limb; ctx.fillStyle = C.day; }
      else if (lit > -0.08) { ctx.globalAlpha = limb * 0.75; ctx.fillStyle = C.sun; }   // dawn and dusk
      else { ctx.globalAlpha = limb * 0.7; ctx.fillStyle = C.night; }
      ctx.fillRect(p[0] - dot / 2, p[1] - dot / 2, dot, dot);
    }
    ctx.globalAlpha = 1;

    // Attack arcs: the line, then a light running from origin to target
    if (layers.attacks) for (var j = 0; j < arcs.length; j++) {
      var A = arcs[j], P = A.path, prev = null;
      ctx.lineWidth = 0.8 + A.w * 1.6;
      for (var m = 0; m < P.length; m++) {
        var q = project(P[m]);
        var dx = q[0] - W / 2, dy = q[1] - H / 2;
        var seen = q[2] > 0 || dx * dx + dy * dy > R * R;   // in front, or lifted past the edge
        if (prev && seen && prev.seen) {
          ctx.strokeStyle = C.attack; ctx.globalAlpha = 0.18 + A.w * 0.35;
          ctx.beginPath(); ctx.moveTo(prev.x, prev.y); ctx.lineTo(q[0], q[1]); ctx.stroke();
        }
        prev = { x: q[0], y: q[1], seen: seen };
      }
      var tt = reduceMotion ? 0.7 : ((now / 2600 + A.phase) % 1);
      var hi = Math.round(tt * (P.length - 1));
      for (var tail = 0; tail < 9; tail++) {
        var idx = hi - tail; if (idx < 0) break;
        var h = project(P[idx]), hx = h[0] - W / 2, hy = h[1] - H / 2;
        if (!(h[2] > 0 || hx * hx + hy * hy > R * R)) continue;
        ctx.globalAlpha = (1 - tail / 9) * 0.95; ctx.fillStyle = C.attack;
        ctx.beginPath(); ctx.arc(h[0], h[1], (2.6 - tail * 0.22) * (0.7 + A.w * 0.5), 0, Math.PI * 2); ctx.fill();
      }
      var o = project(A.a);
      if (o[2] > 0) { ctx.globalAlpha = 0.9; ctx.fillStyle = C.attack; ctx.beginPath(); ctx.arc(o[0], o[1], 2.5 + A.w * 2, 0, Math.PI * 2); ctx.fill(); }
      var tg = project(A.b);
      if (tg[2] > 0) { ctx.globalAlpha = 0.9; ctx.strokeStyle = C.attack; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(tg[0], tg[1], 4 + A.w * 2.5, 0, Math.PI * 2); ctx.stroke(); }
    }
    ctx.globalAlpha = 1;

    // Markers: outages as amber diamonds, news as teal dots with a slow pulse
    for (var k = 0; k < markers.length; k++) {
      var mk = markers[k];
      if (!layers[LAYER_OF[mk.kind]]) { mk.sx = null; continue; }
      var mp = project(mk.v);
      if (mp[2] <= 0.02) { mk.sx = null; continue; }
      mk.sx = mp[0]; mk.sy = mp[1];
      var r = markerRadius(mk), col = mk.kind === 'outage' ? C.outage : C.news;
      var focus = mk === hover || mk === picked;
      var depthA = 0.55 + 0.45 * mp[2];
      if (!reduceMotion && mk.kind === 'news') {
        var t = ((now / 2200) + mk.phase) % 1;
        ctx.globalAlpha = (1 - t) * 0.5 * depthA; ctx.strokeStyle = col; ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(mp[0], mp[1], r + t * 12, 0, Math.PI * 2); ctx.stroke();
      }
      ctx.globalAlpha = depthA; ctx.fillStyle = col;
      ctx.beginPath();
      if (mk.kind === 'outage') { ctx.moveTo(mp[0], mp[1] - r - 1); ctx.lineTo(mp[0] + r + 1, mp[1]); ctx.lineTo(mp[0], mp[1] + r + 1); ctx.lineTo(mp[0] - r - 1, mp[1]); ctx.closePath(); }
      else ctx.arc(mp[0], mp[1], r, 0, Math.PI * 2);
      ctx.fill();
      if (focus) {
        ctx.globalAlpha = 1; ctx.strokeStyle = C.day; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(mp[0], mp[1], r + 4, 0, Math.PI * 2); ctx.stroke();
      }
    }
    ctx.globalAlpha = 1;

    // London, with a slow pulse
    var lp = project(LV);
    if (lp[2] > 0) {
      var lt = reduceMotion ? 0.4 : ((now / 1600) % 1);
      ctx.strokeStyle = C.accent; ctx.globalAlpha = 1 - lt; ctx.lineWidth = 2;
      ctx.beginPath(); ctx.arc(lp[0], lp[1], 6 + lt * 18, 0, Math.PI * 2); ctx.stroke();
      ctx.globalAlpha = 1; ctx.fillStyle = C.accent;
      ctx.beginPath(); ctx.arc(lp[0], lp[1], 4.5, 0, Math.PI * 2); ctx.fill();
    }
  }

  /* Pointing at markers */
  var tip = document.createElement('div');
  tip.className = 'globe-tip';
  tip.setAttribute('aria-hidden', 'true'); // the same details are in the list beside the globe
  if (canvas.parentNode) canvas.parentNode.appendChild(tip);
  function hitTest(clientX, clientY) {
    var r = canvas.getBoundingClientRect(), x = clientX - r.left, y = clientY - r.top, best = null, bestD = 1e9;
    markers.forEach(function (m) {
      if (m.sx == null) return;
      var d = Math.hypot(m.sx - x, m.sy - y), reach = markerRadius(m) + 10;
      if (d < reach && d < bestD) { best = m; bestD = d; }
    });
    return best;
  }
  function showTip(m) {
    if (!m || m.sx == null) { tip.classList.remove('show'); return; }
    tip.textContent = m.label;
    var cr = canvas.getBoundingClientRect(), pr = tip.parentNode.getBoundingClientRect();
    tip.style.left = (cr.left - pr.left + m.sx) + 'px';
    tip.style.top = (cr.top - pr.top + m.sy - markerRadius(m) - 10) + 'px';
    tip.classList.add('show');
  }
  function redraw() { if (!running) draw(performance.now()); }

  /* Live readouts */
  var timeEl = document.getElementById('londonTime'), sunEl = document.getElementById('londonSun');
  var londonFmt = new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/London', hour: '2-digit', minute: '2-digit' }); // made once: building one is slow
  function readouts() {
    var now = new Date();
    sun = subsolar(now);
    var lit = LV[0] * sun[0] + LV[1] * sun[1] + LV[2] * sun[2];
    if (timeEl) timeEl.textContent = londonFmt.format(now);
    if (sunEl) sunEl.textContent = lit > 0.05 ? 'Daylight' : lit > -0.08 ? 'Twilight' : 'Night-time';
  }
  readouts();
  setInterval(function () { readouts(); redraw(); }, 30000);

  /* Turn slowly; drag to explore; pause when off screen. */
  var running = false, visible = false, last = 0;
  function loop(now) {
    if (!running) return;
    var dt = last ? Math.min(64, now - last) : 16; last = now;
    if (fly) {
      var f = Math.min(1, (now - fly.t0) / fly.dur), e = 1 - Math.pow(1 - f, 3);
      lon0 = fly.lon1 + (fly.lon2 - fly.lon1) * e; lat0 = fly.lat1 + (fly.lat2 - fly.lat1) * e;
      if (f >= 1) { fly = null; idleAt = now + 6000; }
    } else if (!dragging && now > idleAt) lon0 -= dt * 0.00007;   // west to east, like the real Earth
    draw(now);
    if (picked && picked.sx != null) showTip(picked);
    requestAnimationFrame(loop);
  }
  function update() {
    var should = visible && !reduceMotion && document.visibilityState === 'visible';
    if (should && !running) { running = true; last = 0; requestAnimationFrame(loop); }
    if (!should) running = false;
  }
  canvas.addEventListener('pointerdown', function (e) {
    dragging = true; moved = 0; lastX = e.clientX; lastY = e.clientY; fly = null;
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener('pointermove', function (e) {
    if (!dragging) {
      var m = hitTest(e.clientX, e.clientY);
      if (m !== hover) { hover = m; canvas.style.cursor = m ? 'pointer' : ''; showTip(m || picked); redraw(); }
      return;
    }
    moved += Math.abs(e.clientX - lastX) + Math.abs(e.clientY - lastY);
    lon0 -= (e.clientX - lastX) / R; lat0 = Math.max(-1.2, Math.min(1.2, lat0 + (e.clientY - lastY) / R));
    lastX = e.clientX; lastY = e.clientY;
    if (picked) showTip(picked);
    redraw();
  });
  function release(e) {
    var wasDrag = moved > 6;
    dragging = false; idleAt = performance.now() + 1800;
    if (!wasDrag && e && e.type === 'pointerup') {
      var m = hitTest(e.clientX, e.clientY);
      if (m) { picked = m; idleAt = performance.now() + 8000; showTip(m); if (onPick) onPick(m.id); redraw(); }
    }
  }
  canvas.addEventListener('pointerup', release);
  canvas.addEventListener('pointercancel', release);
  canvas.addEventListener('pointerleave', function () { if (hover) { hover = null; showTip(picked); redraw(); } });
  canvas.addEventListener('keydown', function (e) {
    var step = 0.12;
    if (e.key === 'ArrowLeft') lon0 += step; else if (e.key === 'ArrowRight') lon0 -= step;
    else if (e.key === 'ArrowUp') lat0 = Math.min(1.2, lat0 + step); else if (e.key === 'ArrowDown') lat0 = Math.max(-1.2, lat0 - step);
    else return;
    e.preventDefault(); idleAt = performance.now() + 3000; fly = null;
    redraw();
  });

  function setTo(lat, lon) {
    // the shortest way round, so the globe never spins the long way
    var target = lon * RAD, d = target - lon0;
    d = Math.atan2(Math.sin(d), Math.cos(d));
    return { lon: lon0 + d, lat: Math.max(-1.2, Math.min(1.2, lat * RAD)) };
  }

  window.OzoneGlobe = {
    setArcs: function (list) {
      arcs = (list || []).map(function (x, i) {
        var a = unit(x.from[0], x.from[1]), b = unit(x.to[0], x.to[1]);
        return { path: arcPath(a, b), a: a, b: b, w: Math.max(0.25, Math.min(1, x.weight || 0.5)), phase: i * 0.137 };
      });
      redraw();
    },
    // list: [{ id, kind: 'news' | 'outage', lat, lon, weight, label }]
    setMarkers: function (list) {
      var keep = picked && picked.id;
      markers = (list || []).map(function (m, i) {
        return { id: m.id, kind: m.kind, v: unit(m.lat, m.lon), weight: m.weight || 1, label: String(m.label || ''), phase: (i * 0.173) % 1, sx: null, sy: null };
      });
      picked = keep ? markers.filter(function (m) { return m.id === keep; })[0] || null : null;
      hover = null;
      redraw();
    },
    setLayers: function (next) {
      for (var k in next) if (Object.prototype.hasOwnProperty.call(layers, k)) layers[k] = !!next[k];
      if (picked && !layers[LAYER_OF[picked.kind]]) { picked = null; showTip(null); }
      redraw();
    },
    select: function (id) {
      picked = markers.filter(function (m) { return m.id === id; })[0] || null;
      if (!picked) { showTip(null); redraw(); return; }
      var lat = Math.asin(picked.v[2]) / RAD, lon = Math.atan2(picked.v[1], picked.v[0]) / RAD;
      this.flyTo(lat, lon);
    },
    flyTo: function (lat, lon) {
      var to = setTo(lat, lon);
      if (reduceMotion || !running) { lon0 = to.lon; lat0 = to.lat; idleAt = performance.now() + 8000; redraw(); if (picked) showTip(picked); return; }
      fly = { t0: performance.now(), dur: 900, lon1: lon0, lat1: lat0, lon2: to.lon, lat2: to.lat };
    },
    onPick: function (cb) { onPick = cb; }
  };

  size(); draw(performance.now());
  // Threat Watch keeps the globe in a tab, so it can start hidden at zero size: redraw whenever its box changes.
  function resized() { size(); draw(performance.now()); if (picked) showTip(picked); }
  if ('ResizeObserver' in window) new ResizeObserver(resized).observe(canvas);
  else window.addEventListener('resize', resized);
  if ('IntersectionObserver' in window) new IntersectionObserver(function (es) { visible = es[0].isIntersecting; update(); }).observe(canvas);
  else { visible = true; update(); }
  document.addEventListener('visibilitychange', update);
})();
