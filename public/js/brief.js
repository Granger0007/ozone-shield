/* OZONE Shield: the morning brief on Threat Watch.
   Turns the same snapshot the rest of the page uses into what an analyst
   needs first thing: which exploited flaws to patch first (soonest US federal
   deadline first), what the NCSC and CISA have said, which stories report
   exploitation, and the patch dates coming up. Adds a "your stack" watchlist
   and "new since your last visit" markers, both kept only in this browser,
   and a plain-text copy of the brief to paste into a team chat.
   Every value is written with textContent, never as HTML. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  if (!$('brief')) return;

  var STORE_KEY = 'ozone.threatWatch.v1';
  var MAX_TERMS = 12, MAX_TERM = 40, DAY = 864e5;
  var PAGE = 'https://ozone-shield.bbaranda055.workers.dev/live/';
  var fmtDate = new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/London' });
  var fmtDay = new Intl.DateTimeFormat('en-GB', { weekday: 'short', day: 'numeric', month: 'short', timeZone: 'UTC' });
  var fmtStamp = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Europe/London', timeZoneName: 'short' });
  var KIND = { advisory: 'Advisory', alert: 'Alert', ics: 'ICS advisory', news: 'News', blog: 'Blog', report: 'Report', guidance: 'Guidance', collection: 'Guidance', information: 'Information' };

  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt != null) n.textContent = txt;
    return n;
  }
  function safeLink(href) {
    try { var u = new URL(href); return u.protocol === 'https:' ? u.href : null; } catch (e) { return null; }
  }
  function link(text, href, cls) {
    var u = safeLink(href);
    if (!u) return el('span', cls, text);
    var a = el('a', cls, text); a.href = u; a.target = '_blank'; a.rel = 'noopener';
    return a;
  }
  function ago(iso) {
    var m = Math.round((Date.now() - Date.parse(iso)) / 60000);
    if (!(m >= 0)) return '';
    if (m < 60) return m <= 1 ? 'just now' : m + ' min ago';
    var h = Math.round(m / 60);
    if (h < 24) return h === 1 ? '1 hour ago' : h + ' hours ago';
    var d = Math.round(h / 24);
    return d === 1 ? 'yesterday' : d + ' days ago';
  }

  /* ---------- saved in this browser only ---------- */
  function cleanTerm(t) {
    return typeof t === 'string' ? t.replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, MAX_TERM) : '';
  }
  function loadStore() {
    var out = { stack: [], lastVisit: null };
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if (!raw || raw.length > 4096) return out;
      var s = JSON.parse(raw);
      if (!s || typeof s !== 'object') return out;
      var seen = {};
      if (Array.isArray(s.stack)) s.stack.forEach(function (t) {
        t = cleanTerm(t);
        if (t.length >= 2 && out.stack.length < MAX_TERMS && !seen[t.toLowerCase()]) { seen[t.toLowerCase()] = 1; out.stack.push(t); }
      });
      if (typeof s.lastVisit === 'string' && !isNaN(Date.parse(s.lastVisit)) && Date.parse(s.lastVisit) <= Date.now()) out.lastVisit = s.lastVisit;
    } catch (e) { /* blocked or damaged: start fresh */ }
    return out;
  }
  var store = loadStore();
  var since = store.lastVisit; // "new" means newer than the visit before this one
  function save() { try { localStorage.setItem(STORE_KEY, JSON.stringify(store)); } catch (e) { /* private mode */ } }
  store.lastVisit = new Date().toISOString();
  save();

  /* ---------- your stack ---------- */
  var matchers = [];
  function escapeRe(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function buildMatchers() {
    matchers = store.stack.map(function (t) {
      // Whole words only, so "Ivanti" doesn't match "Ivantis" and "SAP" doesn't match "sapling".
      return { term: t, re: new RegExp('(^|[^a-z0-9])' + escapeRe(t.toLowerCase()) + '($|[^a-z0-9])') };
    });
  }
  buildMatchers();
  function stackHit(text) {
    if (!matchers.length || !text) return null;
    var hay = String(text).toLowerCase();
    for (var i = 0; i < matchers.length; i++) if (matchers[i].re.test(hay)) return matchers[i].term;
    return null;
  }
  function isNew(iso) { return !!(since && iso && Date.parse(iso) > Date.parse(since)); }
  // CISA gives a day, not a time: new if it was added on a later day than your last visit.
  function isNewDay(day) { return !!(since && typeof day === 'string' && day > since.slice(0, 10)); }

  var listeners = [];
  function changed() { buildMatchers(); renderChips(); listeners.forEach(function (f) { try { f(); } catch (e) { /* keep going */ } }); }

  function renderChips() {
    var ul = $('stackChips');
    ul.textContent = '';
    if (!store.stack.length) { ul.appendChild(el('li', 'stack-empty', 'Nothing yet. Add the vendors and products you look after.')); return; }
    store.stack.forEach(function (t) {
      var li = el('li', 'stack-chip');
      li.appendChild(el('span', null, t));
      var x = el('button', 'stack-x');
      x.type = 'button';
      x.appendChild(el('span', null, '×')).setAttribute('aria-hidden', 'true');
      x.appendChild(el('span', 'visually-hidden', 'Stop watching ' + t));
      x.addEventListener('click', function () {
        store.stack = store.stack.filter(function (s) { return s !== t; });
        save(); changed();
        $('stackInput').focus();
      });
      li.appendChild(x);
      ul.appendChild(li);
    });
  }
  $('stackForm').addEventListener('submit', function (e) {
    e.preventDefault();
    var input = $('stackInput'), t = cleanTerm(input.value), msg = $('stackMsg');
    msg.textContent = '';
    if (t.length < 2) { msg.textContent = 'Type at least two letters.'; return; }
    if (store.stack.some(function (s) { return s.toLowerCase() === t.toLowerCase(); })) { msg.textContent = t + ' is already on your list.'; input.value = ''; return; }
    if (store.stack.length >= MAX_TERMS) { msg.textContent = 'That\'s the maximum of ' + MAX_TERMS + '. Remove one first.'; return; }
    store.stack.push(t);
    input.value = '';
    save(); changed();
    msg.textContent = 'Watching ' + t + '.';
  });
  renderChips();

  /* ---------- dates ---------- */
  var todayUtc = function () { var n = new Date(); return Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate()); };
  function dueText(due) {
    var t = Date.parse(due + 'T00:00:00Z');
    if (isNaN(t)) return '';
    var d = Math.round((t - todayUtc()) / DAY);
    if (d < -1) return 'deadline passed ' + (-d) + ' days ago';
    if (d === -1) return 'deadline was yesterday';
    if (d === 0) return 'due today';
    if (d === 1) return 'due tomorrow';
    return 'due in ' + d + ' days';
  }
  // The nth given weekday (0 = Sunday) of a month, as a UTC midnight time.
  function nthWeekday(y, m, weekday, n) {
    var first = new Date(Date.UTC(y, m, 1)).getUTCDay();
    return Date.UTC(y, m, 1 + ((weekday - first + 7) % 7) + 7 * (n - 1));
  }
  function nextPatchTuesday(from) {
    var d = new Date(from);
    for (var i = 0; i < 3; i++) {
      var t = nthWeekday(d.getUTCFullYear(), d.getUTCMonth() + i, 2, 2);
      if (t >= from) return t;
    }
    return null;
  }
  function nextOracleCpu(from) {
    var y = new Date(from).getUTCFullYear();
    for (var k = 0; k < 6; k++) {
      var yy = y + Math.floor(k / 4), mm = [0, 3, 6, 9][k % 4];
      var t = nthWeekday(yy, mm, 2, 3);
      if (t >= from) return t;
    }
    return null;
  }
  function inDays(t) { var d = Math.round((t - todayUtc()) / DAY); return d === 0 ? 'today' : d === 1 ? 'tomorrow' : 'in ' + d + ' days'; }

  /* ---------- building the brief ---------- */
  function patchGroups(snap) {
    var k = snap.kev;
    if (!k || !k.latest) return { groups: [], total: 0, shown: 0 };
    var cutoff = todayUtc() - 6 * DAY; // the last 7 days, today included
    var recent = k.latest.filter(function (v) { return Date.parse(v.added + 'T00:00:00Z') >= cutoff; });
    var by = {};
    recent.forEach(function (v) {
      var key = (v.vendor + '|' + v.product).toLowerCase();
      var g = by[key] || (by[key] = { vendor: v.vendor, product: v.product, cves: [], due: null, added: v.added, urgent: false, ransomware: false, about: v.about || v.name, stack: null, fresh: false });
      g.cves.push(v.cve);
      if (v.due && (!g.due || v.due < g.due)) g.due = v.due;
      if (v.added > g.added) g.added = v.added;
      if (v.due && Date.parse(v.due) - Date.parse(v.added) <= 3 * DAY) g.urgent = true;
      if (v.ransomware) g.ransomware = true;
      if (isNewDay(v.added)) g.fresh = true;
      g.stack = g.stack || stackHit(v.vendor + ' ' + v.product + ' ' + v.name);
    });
    var groups = Object.keys(by).map(function (key) { return by[key]; });
    groups.sort(function (a, b) {
      return (b.stack ? 1 : 0) - (a.stack ? 1 : 0) ||
        ((a.due || '9999') < (b.due || '9999') ? -1 : (a.due || '9999') > (b.due || '9999') ? 1 : 0) ||
        (b.urgent ? 1 : 0) - (a.urgent ? 1 : 0) ||
        (b.ransomware ? 1 : 0) - (a.ransomware ? 1 : 0) ||
        b.cves.length - a.cves.length;
    });
    var total = k.stats && typeof k.stats.added7 === 'number' ? Math.max(k.stats.added7, recent.length) : recent.length;
    return { groups: groups, total: total, shown: recent.length };
  }

  function tag(cls, text) { return el('span', 'tag ' + cls, text); }

  function renderPatch(p) {
    var ol = $('briefPatch');
    ol.textContent = '';
    $('briefPatchMore').textContent = '';
    if (!p.groups.length) { ol.appendChild(el('li', 'tw-empty', 'No new entries in the last 7 days.')); return; }
    p.groups.slice(0, 6).forEach(function (g) {
      var li = el('li', 'brief-item' + (g.stack ? ' is-stack' : ''));
      var head = el('p', 'brief-head');
      head.appendChild(el('b', null, [g.vendor, g.product].filter(Boolean).join(' ')));
      li.appendChild(head);
      var tags = el('p', 'news-tags');
      tags.appendChild(tag('tag-kev', g.cves.length === 1 ? '1 flaw' : g.cves.length + ' flaws'));
      if (g.urgent) tags.appendChild(tag('tag-urgent', '3-day deadline'));
      if (g.ransomware) tags.appendChild(tag('tag-ransom', 'Used by ransomware'));
      if (g.stack) tags.appendChild(tag('tag-stack', 'Your stack: ' + g.stack));
      if (g.fresh) tags.appendChild(tag('tag-new', 'New'));
      li.appendChild(tags);
      if (g.due) li.appendChild(el('p', 'brief-due' + (/passed|yesterday|today|tomorrow/.test(dueText(g.due)) ? ' is-soon' : ''), 'US federal deadline ' + fmtDay.format(new Date(g.due + 'T00:00:00Z')) + ', ' + dueText(g.due)));
      if (g.about) li.appendChild(el('p', 'brief-about', g.about));
      var cves = el('p', 'brief-cves');
      g.cves.slice(0, 3).forEach(function (c, i) {
        if (i) cves.appendChild(document.createTextNode(' · '));
        cves.appendChild(link(c, 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(c)));
      });
      if (g.cves.length > 3) cves.appendChild(document.createTextNode(' + ' + (g.cves.length - 3) + ' more'));
      li.appendChild(cves);
      ol.appendChild(li);
    });
    var more = p.groups.length - 6, missing = p.total - p.shown;
    var bits = [];
    if (more > 0) bits.push(more + ' more ' + (more === 1 ? 'product' : 'products') + ' in the full list below');
    if (missing > 0) bits.push(missing + ' older additions this week are in CISA\'s catalogue');
    if (bits.length) $('briefPatchMore').textContent = bits.join('. ') + '.';
  }

  function recentStories(snap, test) {
    var f = (snap.news && snap.news.feed) || [];
    var now = Date.now();
    return f.filter(function (s) { return now - Date.parse(s.latest || s.date) <= 3 * DAY && test(s); });
  }

  function storyItem(s, outletName, extra) {
    var li = el('li', 'brief-item' + (stackHit(s.title) ? ' is-stack' : ''));
    var h = el('p', 'brief-head');
    h.appendChild(link(s.title, s.link));
    li.appendChild(h);
    var tags = el('p', 'news-tags');
    extra(tags);
    var hit = stackHit(s.title);
    if (hit) tags.appendChild(tag('tag-stack', 'Your stack: ' + hit));
    if (isNew(s.latest || s.date)) tags.appendChild(tag('tag-new', 'New'));
    li.appendChild(tags);
    li.appendChild(el('p', 'brief-meta', outletName(s.source) + ' · ' + ago(s.latest || s.date)));
    return li;
  }

  function renderOfficial(snap, outletName) {
    var ol = $('briefOfficial');
    ol.textContent = '';
    var list = recentStories(snap, function (s) { return s.check === 'official'; });
    if (!list.length) { ol.appendChild(el('li', 'tw-empty', 'Nothing new from the NCSC or CISA in the last 3 days.')); return list; }
    list.slice(0, 6).forEach(function (s) {
      ol.appendChild(storyItem(s, outletName, function (tags) {
        tags.appendChild(tag('chk chk-official', KIND[s.kind] || 'Official'));
        (s.inKev || []).slice(0, 2).forEach(function (c) { tags.appendChild(tag('tag-kev', c + ' · exploited')); });
      }));
    });
    return list;
  }

  function renderExploit(snap, outletName, official) {
    var ol = $('briefExploit');
    ol.textContent = '';
    // Official notices are already listed beside this, so each story appears once.
    var shown = (official || []).slice(0, 6).map(function (s) { return s.link; });
    var list = recentStories(snap, function (s) { return (s.exploited || (s.inKev || []).length) && shown.indexOf(s.link) === -1; });
    if (!list.length) { ol.appendChild(el('li', 'tw-empty', shown.length ? 'No other stories reporting exploitation in the last 3 days.' : 'No stories reporting exploitation in the last 3 days.')); return list; }
    list.slice(0, 6).forEach(function (s) {
      ol.appendChild(storyItem(s, outletName, function (tags) {
        var c = el('span', 'chk chk-' + s.check, s.check === 'corroborated' && s.outlets ? 'Corroborated · ' + s.outlets.length + ' outlets' : s.check === 'official' ? 'Official' : 'Single source');
        tags.appendChild(c);
        (s.inKev || []).slice(0, 2).forEach(function (cv) { tags.appendChild(tag('tag-kev', cv + ' · in CISA\'s list')); });
      }));
    });
    return list;
  }

  function renderDates(p) {
    var ul = $('briefDates');
    ul.textContent = '';
    var now = todayUtc(), rows = [];
    var dues = {};
    p.groups.forEach(function (g) {
      if (!g.due) return;
      var t = Date.parse(g.due + 'T00:00:00Z');
      if (t < now || t > now + 7 * DAY) return;
      (dues[g.due] = dues[g.due] || []).push(g.vendor + (g.product ? ' ' + g.product : ''));
    });
    Object.keys(dues).sort().forEach(function (d) {
      var t = Date.parse(d + 'T00:00:00Z');
      rows.push({ t: t, what: 'US federal deadline: ' + dues[d].slice(0, 3).join(', ') + (dues[d].length > 3 ? ' and ' + (dues[d].length - 3) + ' more' : '') });
    });
    var pt = nextPatchTuesday(now);
    if (pt) rows.push({ t: pt, what: 'Patch Tuesday: Microsoft (10:00 Pacific, about 18:00 UK) and SAP Security Patch Day' });
    var oc = nextOracleCpu(now);
    if (oc) rows.push({ t: oc, what: 'Oracle Critical Patch Update' });
    rows.sort(function (a, b) { return a.t - b.t; });
    rows.forEach(function (r) {
      var li = el('li');
      var d = new Date(r.t);
      var t = el('time', 'brief-when', fmtDay.format(d));
      t.dateTime = d.toISOString().slice(0, 10);
      li.appendChild(t);
      li.appendChild(el('span', 'brief-in', inDays(r.t)));
      li.appendChild(el('span', 'brief-what', r.what));
      ul.appendChild(li);
    });
    return rows;
  }

  /* ---------- copy as plain text ---------- */
  var lastText = '';
  function briefText(snap, p, official, exploit, dates, outletName) {
    var L = [];
    L.push('Morning brief, ' + fmtDate.format(new Date()));
    if (snap.generated) L.push('Data as of ' + fmtStamp.format(new Date(snap.newsAt || snap.generated)) + ', from OZONE Shield Threat Watch');
    if (store.stack.length) {
      var hits = p.groups.filter(function (g) { return g.stack; }).length + official.concat(exploit).filter(function (s) { return stackHit(s.title); }).length;
      L.push('Watching: ' + store.stack.join(', ') + ' (' + hits + (hits === 1 ? ' match' : ' matches') + ' below)');
    }
    L.push('');
    L.push('PATCH FIRST: exploited flaws CISA added in the last 7 days');
    if (!p.groups.length) L.push('- None');
    p.groups.slice(0, 8).forEach(function (g) {
      var bits = [g.cves.length === 1 ? '1 flaw' : g.cves.length + ' flaws'];
      if (g.due) bits.push('US deadline ' + fmtDay.format(new Date(g.due + 'T00:00:00Z')));
      if (g.urgent) bits.push('3-day tier');
      if (g.ransomware) bits.push('ransomware');
      if (g.stack) bits.push('YOUR STACK');
      L.push('- ' + [g.vendor, g.product].filter(Boolean).join(' ') + ': ' + bits.join(', ') + '. ' + g.cves.slice(0, 4).join(', ') + (g.cves.length > 4 ? ' +' + (g.cves.length - 4) : ''));
    });
    L.push('');
    L.push('OFFICIAL NOTICES: NCSC and CISA, last 3 days');
    if (!official.length) L.push('- None');
    official.slice(0, 6).forEach(function (s) { L.push('- [' + outletName(s.source) + '] ' + s.title + ' ' + (safeLink(s.link) || '')); });
    L.push('');
    L.push('EXPLOITATION IN THE NEWS: last 3 days');
    if (!exploit.length) L.push('- None');
    exploit.slice(0, 6).forEach(function (s) { L.push('- ' + s.title + ' (' + outletName(s.source) + ', ' + (s.check === 'corroborated' ? 'corroborated' : s.check === 'official' ? 'official' : 'single source') + ') ' + (safeLink(s.link) || '')); });
    var top = (snap.news && snap.news.top) || [];
    if (top.length) {
      L.push('');
      L.push('TOP STORIES');
      top.forEach(function (s, i) { L.push((i + 1) + '. ' + s.title + ' (' + outletName(s.source) + ') ' + (safeLink(s.link) || '')); });
    }
    if (dates.length) {
      L.push('');
      L.push('COMING UP');
      dates.forEach(function (r) { L.push('- ' + fmtDay.format(new Date(r.t)) + ': ' + r.what); });
    }
    L.push('');
    L.push('Full dashboard: ' + PAGE);
    return L.join('\n');
  }
  $('briefCopy').addEventListener('click', function () {
    var msg = $('briefCopied');
    if (!lastText) { msg.textContent = 'The brief is still loading.'; return; }
    function done() { msg.textContent = 'Copied. Paste it into your team chat or ticket.'; }
    function fallback() {
      var ta = $('briefText');
      ta.hidden = false; ta.value = lastText; ta.focus(); ta.select();
      msg.textContent = "Your browser blocked copying. The brief is selected below: press Ctrl+C or ⌘+C.";
    }
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(lastText).then(done, fallback);
    else fallback();
  });

  /* ---------- the public hooks used by live.js ---------- */
  var outletName = function (id) { return id; };
  function render(snap, nameOf) {
    if (nameOf) outletName = nameOf;
    var p = patchGroups(snap);
    renderPatch(p);
    var official = renderOfficial(snap, outletName);
    var exploit = renderExploit(snap, outletName, official);
    var dates = renderDates(p);
    $('briefDate').textContent = fmtDate.format(new Date());
    var newCount = 0;
    if (since) {
      ((snap.news && snap.news.feed) || []).forEach(function (s) { if (isNew(s.latest || s.date)) newCount++; });
      $('briefNew').textContent = newCount ? newCount + (newCount === 1 ? ' story is' : ' stories are') + ' new since your last visit (' + fmtStamp.format(new Date(since)) + '), marked New.'
        : 'Nothing new since your last visit (' + fmtStamp.format(new Date(since)) + ').';
    } else {
      $('briefNew').textContent = 'From your next visit, anything new since this one will be marked New.';
    }
    lastText = briefText(snap, p, official, exploit, dates, outletName);
    if (!$('briefText').hidden) $('briefText').value = lastText;
  }

  // Suggestions for the watchlist: the vendors in CISA's recent entries.
  function suggest(snap) {
    var dl = $('stackSuggest');
    if (!dl || !snap.kev || !snap.kev.latest) return;
    var seen = {};
    dl.textContent = '';
    snap.kev.latest.forEach(function (v) {
      [v.vendor, v.product].forEach(function (n) {
        n = cleanTerm(n);
        if (n.length < 2 || seen[n.toLowerCase()]) return;
        seen[n.toLowerCase()] = 1;
        var o = document.createElement('option'); o.value = n; dl.appendChild(o);
      });
    });
  }

  window.OzoneBrief = {
    render: function (snap, nameOf) { suggest(snap); render(snap, nameOf); },
    fail: function () {
      ['briefPatch', 'briefOfficial', 'briefExploit'].forEach(function (id) {
        var ol = $(id); ol.textContent = '';
        ol.appendChild(el('li', 'tw-empty', "Couldn't load the data. Try Refresh in a few minutes."));
      });
    },
    stackHit: stackHit,
    isNew: isNew,
    isNewDay: isNewDay,
    onChange: function (f) { listeners.push(f); }
  };
})();
