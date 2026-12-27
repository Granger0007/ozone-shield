/* OZONE Shield: Threat Watch. Loads the snapshot our own server keeps
   (/api/threats, refreshed on a schedule from the NCSC, CISA, security
   newsrooms and Cloudflare Radar) and builds four tabs from it: Today (a
   short summary and the top 5), All news (filters and search), Patch list
   (brief.js, plus every recent CISA entry and the trends) and World map
   (the globe and its lists). Reloads itself every 5 minutes while open.
   Every value is written with textContent, never as HTML. */
(function () {
  'use strict';
  var $ = function (id) { return document.getElementById(id); };
  var status = $('twStatus');
  var places = window.OzoneCountries || {};
  var REFRESH_MS = 5 * 60 * 1000;
  var fmtDay = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
  var fmtShort = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', timeZone: 'Europe/London' });
  var fmtTime = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', timeZone: 'Europe/London', timeZoneName: 'short' });
  var fmtDM = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
  var names = null;
  try { names = new Intl.DisplayNames(['en-GB'], { type: 'region' }); } catch (e) { /* older browsers: codes */ }
  function countryName(cc) { try { return (names && names.of(cc)) || cc; } catch (e) { return cc; } }

  var OUTLETS = {};
  var TOPIC_LABEL = { ransomware: 'Ransomware', breach: 'Breach', vuln: 'Vulnerability', scam: 'Scams & fraud', state: 'Nation-state', ai: 'AI', law: 'Law & policing', uk: 'UK', exploited: 'Exploited' };
  var CHECK_LABEL = { official: 'Official', corroborated: 'Corroborated', single: 'Single source' };
  var CAUSE = { CABLE_CUT: 'Cable cut', POWER_OUTAGE: 'Power cut', GOVERNMENT_DIRECTED: 'Government shutdown', WEATHER: 'Severe weather', TECHNICAL_PROBLEM: 'Technical fault', MAINTENANCE: 'Maintenance', MILITARY_ACTION: 'Military action', CYBERATTACK: 'Cyber attack', FIRE: 'Fire', EARTHQUAKE: 'Earthquake', UNKNOWN: 'Cause not known' };

  function el(tag, cls, txt) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt != null) n.textContent = txt;
    return n;
  }
  function link(text, href, cls) {
    var a = el('a', cls, text);
    a.href = href; a.target = '_blank'; a.rel = 'noopener';
    return a;
  }
  function when(iso) {
    var d = new Date(iso);
    return isNaN(d) ? '' : fmtTime.format(d) + ', ' + fmtDay.format(d);
  }
  function flag(code) { // two regional-indicator letters show as a flag on most systems
    return /^[A-Z]{2}$/.test(code) ? String.fromCodePoint(0x1F1E6 + code.charCodeAt(0) - 65, 0x1F1E6 + code.charCodeAt(1) - 65) : '';
  }
  function safeLink(href) { // only https links
    try { var u = new URL(href); return u.protocol === 'https:' ? u.href : null; } catch (e) { return null; }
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
  function outletName(id) { return OUTLETS[id] || id; }
  // "Your stack" and "New" come from the morning brief (brief.js), if it loaded.
  var B = window.OzoneBrief || { stackHit: function () { return null; }, isNew: function () { return false; }, isNewDay: function () { return false; } };
  function storyStack(s) { return B.stackHit(s.title); }
  function num(n) { return Number(n).toLocaleString('en-GB'); }

  /* ---------- small pieces shared by the lists ---------- */
  function checkTag(s) {
    var t = el('span', 'chk chk-' + s.check, CHECK_LABEL[s.check] || '');
    if (s.check === 'corroborated' && s.outlets) t.textContent = 'Corroborated · ' + s.outlets.length + ' outlets';
    return t;
  }
  // At most four small labels: your stack, new, how well it's sourced, and exploitation.
  function storyTags(s) {
    var tags = el('p', 'news-tags');
    if (storyStack(s)) tags.appendChild(el('span', 'tag tag-stack', 'Your stack'));
    if (B.isNew(s.latest || s.date)) tags.appendChild(el('span', 'tag tag-new', 'New'));
    tags.appendChild(checkTag(s));
    var kevs = s.inKev || [];
    // the CVE is left off the label when the headline already names it
    if (kevs.length) tags.appendChild(el('span', 'tag tag-kev', (s.title || '').indexOf(kevs[0]) >= 0 && kevs.length === 1 ? 'Exploited' : 'Exploited · ' + kevs[0] + (kevs.length > 1 ? ' +' + (kevs.length - 1) : '')));
    else if (s.exploited) tags.appendChild(el('span', 'tag tag-exp', 'Exploitation reported'));
    return tags;
  }
  function alsoAt(s) {
    if (!s.outlets || s.outlets.length < 2) return null;
    var also = el('p', 'news-also');
    also.appendChild(document.createTextNode('Also reported by: '));
    var first = true;
    s.outlets.forEach(function (o) {
      var u = safeLink(o.link);
      if (!u) return;
      if (!first) also.appendChild(document.createTextNode(' · '));
      also.appendChild(link(outletName(o.source), u));
      first = false;
    });
    return also;
  }
  function headline(s, tagName, cls) {
    var h = el(tagName, cls);
    var href = safeLink(s.link);
    if (href) h.appendChild(link(s.title, href)); else h.textContent = s.title;
    return h;
  }

  /* ---------- top 5 ---------- */
  function topFive(n) {
    var list = $('newsList');
    list.textContent = '';
    if (!n || !n.top || !n.top.length) {
      list.appendChild(el('li', 'tw-empty', 'Stories will appear after the next refresh.'));
      $('newsMeta').textContent = '';
      return;
    }
    $('newsMeta').textContent = 'Official and confirmed stories first. Tap a headline to read the original.';
    n.top.forEach(function (s, i) {
      var li = el('li', 'news-item' + (i === 0 ? ' is-lead' : '') + (storyStack(s) ? ' is-stack' : ''));
      li.appendChild(el('span', 'news-rank', String(i + 1))).setAttribute('aria-hidden', 'true');
      var body = el('div', 'news-body');
      body.appendChild(headline(s, 'h3', 'news-title'));
      body.appendChild(el('p', 'news-meta', outletName(s.source) + ' · ' + ago(s.date)));
      body.appendChild(storyTags(s));
      li.appendChild(body);
      list.appendChild(li);
    });
  }

  /* ---------- newsroom ---------- */
  var feed = [], topic = 'all', query = '';
  function matches(s) {
    if (topic === 'official' && s.check !== 'official') return false;
    if (topic === 'exploited' && !(s.exploited || (s.inKev || []).length)) return false;
    if (topic !== 'all' && topic !== 'official' && topic !== 'exploited' && (s.topics || []).indexOf(topic) === -1) return false;
    if (query) {
      var hay = (s.title + ' ' + outletName(s.source) + ' ' + (s.cves || []).join(' ') + ' ' + (s.places || []).map(countryName).join(' ')).toLowerCase();
      if (hay.indexOf(query) === -1) return false;
    }
    return true;
  }
  function room() {
    var list = $('roomList');
    list.textContent = '';
    if (!feed.length) { list.appendChild(el('li', 'tw-empty', 'Stories will appear after the next refresh.')); $('roomCount').textContent = ''; return; }
    var shown = feed.filter(matches);
    $('roomCount').textContent = shown.length === feed.length ? feed.length + ' stories' : 'Showing ' + shown.length + ' of ' + feed.length + ' stories';
    if (!shown.length) { list.appendChild(el('li', 'tw-empty', 'Nothing matches. Try another topic or search.')); return; }
    shown.forEach(function (s) {
      var li = el('li', 'room-item' + (storyStack(s) ? ' is-stack' : ''));
      var meta = el('p', 'room-meta');
      var t = el('time', 'room-time', ago(s.latest || s.date));
      t.dateTime = s.latest || s.date; t.title = when(s.latest || s.date);
      meta.appendChild(t);
      meta.appendChild(el('span', null, outletName(s.source)));
      li.appendChild(meta);
      li.appendChild(headline(s, 'h3', 'room-title'));
      li.appendChild(storyTags(s));
      var also = alsoAt(s); if (also) li.appendChild(also);
      list.appendChild(li);
    });
  }
  function setTopic(t) {
    topic = t;
    Array.prototype.forEach.call(document.querySelectorAll('#roomChips .chip'), function (x) { x.setAttribute('aria-pressed', String(x.getAttribute('data-topic') === t)); });
    room();
  }
  Array.prototype.forEach.call(document.querySelectorAll('#roomChips .chip'), function (b) {
    b.addEventListener('click', function () { setTopic(b.getAttribute('data-topic')); });
  });
  var searchTimer = null;
  $('roomSearch').addEventListener('input', function (e) {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(function () { query = String(e.target.value || '').trim().toLowerCase().slice(0, 80); room(); }, 120);
  });

  /* ---------- the world: places, outages, attacks ---------- */
  var world = {}; // cc -> { stories: [], outages: [] }
  var outageList = [];
  function outageWhen(o) {
    var start = new Date(o.start);
    if (!o.end) return 'Ongoing, since ' + fmtShort.format(start);
    var mins = Math.round((Date.parse(o.end) - start) / 60000);
    var len = mins < 60 ? mins + ' min' : mins < 2880 ? Math.round(mins / 60) + ' h' : Math.round(mins / 1440) + ' days';
    return fmtShort.format(start) + ', lasted ' + len;
  }
  function outageLabel(o) { return CAUSE[o.cause] || (o.cause ? o.cause.charAt(0) + o.cause.slice(1).toLowerCase().replace(/_/g, ' ') : 'Outage'); }

  function buildWorld(snap) {
    world = {};
    var seen = {};
    var stories = (snap.news && snap.news.feed && snap.news.feed.length ? snap.news.feed : (snap.news && snap.news.top) || []);
    stories.forEach(function (s) {
      (s.places || []).forEach(function (cc) {
        if (!places[cc]) return;
        var w = world[cc] || (world[cc] = { stories: [], outages: [] });
        if (seen[cc + s.link]) return;
        seen[cc + s.link] = 1;
        w.stories.push(s);
      });
    });
    outageList = (snap.outages || []).slice();
    outageList.forEach(function (o) {
      (o.places || []).forEach(function (p) {
        if (!places[p.cc]) return;
        (world[p.cc] || (world[p.cc] = { stories: [], outages: [] })).outages.push(o);
      });
    });
    var markers = [];
    Object.keys(world).forEach(function (cc) {
      var w = world[cc], at = places[cc], nm = countryName(cc);
      if (w.stories.length) markers.push({ id: 'n:' + cc, kind: 'news', lat: at[0], lon: at[1], weight: w.stories.length, label: nm + ' · ' + w.stories.length + (w.stories.length === 1 ? ' story' : ' stories') });
      if (w.outages.length) markers.push({ id: 'o:' + cc, kind: 'outage', lat: at[0] + (w.stories.length ? 2.2 : 0), lon: at[1] + (w.stories.length ? 2.2 : 0), weight: 1.5, label: nm + ' · internet outage' + (w.outages.some(function (o) { return !o.end; }) ? ', ongoing' : '') });
    });
    if (window.OzoneGlobe) window.OzoneGlobe.setMarkers(markers);
    var nNews = markers.filter(function (m) { return m.kind === 'news'; }).length;
    $('lNews').textContent = nNews ? '(' + nNews + ')' : '';
    $('lOutages').textContent = outageList.length ? '(' + outageList.length + ')' : '';
  }

  function placeList() {
    var ul = $('twPlaces');
    ul.textContent = '';
    var ccs = Object.keys(world).filter(function (cc) { return world[cc].stories.length; })
      .sort(function (a, b) { return world[b].stories.length - world[a].stories.length || (countryName(a) < countryName(b) ? -1 : 1); });
    if (!ccs.length) { ul.appendChild(el('li', 'tw-empty', 'No countries named in the headlines yet.')); return; }
    ccs.slice(0, 14).forEach(function (cc) {
      var li = el('li');
      var b = el('button', 'place-btn');
      b.type = 'button'; b.setAttribute('aria-controls', 'twPick'); b.setAttribute('data-cc', cc);
      b.appendChild(el('span', 'tw-flag', flag(cc))).setAttribute('aria-hidden', 'true');
      b.appendChild(el('span', 'place-name', countryName(cc)));
      var n = world[cc].stories.length;
      var count = b.appendChild(el('span', 'place-count place-num', String(n)));
      count.appendChild(el('span', 'visually-hidden', n === 1 ? ' story' : ' stories'));
      b.addEventListener('click', function () { pickPlace(cc, true); });
      li.appendChild(b); ul.appendChild(li);
    });
  }

  function outagesList(snap) {
    var ul = $('twOutages');
    ul.textContent = '';
    if (!snap.outages) {
      ul.appendChild(el('li', 'tw-empty', /not connected/.test((snap.problems || {}).outages || '') ? 'Not connected yet.' : 'Not available yet.'));
      return;
    }
    if (!outageList.length) { ul.appendChild(el('li', 'tw-empty', 'No confirmed outages in the last 7 days.')); return; }
    outageList.slice(0, 8).forEach(function (o) {
      var li = el('li');
      var b = el('button', 'place-btn outage-btn' + (o.end ? '' : ' is-ongoing'));
      b.type = 'button'; b.setAttribute('aria-controls', 'twPick');
      var cc = o.places[0].cc;
      b.appendChild(el('span', 'tw-flag', flag(cc))).setAttribute('aria-hidden', 'true');
      b.appendChild(el('span', 'place-name', o.places.map(function (p) { return p.name; }).join(', ')));
      b.appendChild(el('span', 'place-count', outageLabel(o) + (o.end ? '' : ' · ongoing')));
      b.addEventListener('click', function () { pickPlace(cc, true, 'o'); });
      li.appendChild(b); ul.appendChild(li);
    });
  }

  var pickedCc = null;
  function pickPlace(cc, fly, prefer) {
    var w = world[cc];
    var card = $('twPick');
    card.textContent = '';
    if (!w) { card.appendChild(el('p', 'tw-pick-empty', 'Nothing on the map for that country right now.')); return; }
    pickedCc = cc;
    var head = el('p', 'tw-pick-head');
    head.appendChild(el('span', 'tw-flag', flag(cc))).setAttribute('aria-hidden', 'true');
    head.appendChild(el('b', null, countryName(cc)));
    card.appendChild(head);
    w.outages.forEach(function (o) {
      var box = el('div', 'tw-pick-outage');
      box.appendChild(el('p', 'tw-pick-kind', 'Internet outage · ' + outageLabel(o) + (o.type ? ' · ' + o.type.charAt(0) + o.type.slice(1).toLowerCase() : '')));
      box.appendChild(el('p', null, outageWhen(o)));
      if (o.about) box.appendChild(el('p', 'tw-pick-about', o.about));
      if (o.networks && o.networks.length) box.appendChild(el('p', 'tw-pick-about', 'Networks: ' + o.networks.join(', ')));
      var u = o.link && safeLink(o.link);
      if (u) { var p = el('p'); p.appendChild(link('Cloudflare Radar note', u)); box.appendChild(p); }
      card.appendChild(box);
    });
    if (w.stories.length) {
      var ol = el('ul', 'tw-pick-stories');
      w.stories.slice(0, 5).forEach(function (s) {
        var li = el('li');
        li.appendChild(headline(s, 'p', 'tw-pick-title'));
        var m = el('p', 'tw-pick-meta', outletName(s.source) + ' · ' + ago(s.latest || s.date) + ' · ');
        m.appendChild(checkTag(s));
        li.appendChild(m);
        ol.appendChild(li);
      });
      card.appendChild(ol);
      if (w.stories.length > 5) card.appendChild(el('p', 'tw-pick-more', '+ ' + (w.stories.length - 5) + ' more in All news'));
    }
    Array.prototype.forEach.call(document.querySelectorAll('.place-btn[data-cc]'), function (b) { b.classList.toggle('is-picked', b.getAttribute('data-cc') === cc); });
    if (fly && window.OzoneGlobe) window.OzoneGlobe.select((prefer === 'o' || !w.stories.length ? 'o:' : 'n:') + cc);
  }
  if (window.OzoneGlobe) window.OzoneGlobe.onPick(function (id) {
    pickPlace(id.slice(2), false);
    var card = $('twPick'), r = card.getBoundingClientRect();
    if (r.top < 0 || r.bottom > window.innerHeight) card.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
  });

  Array.prototype.forEach.call(document.querySelectorAll('.tw-layers .layer'), function (b) {
    b.addEventListener('click', function () {
      var on = b.getAttribute('aria-pressed') !== 'true';
      b.setAttribute('aria-pressed', String(on));
      var next = {}; next[b.getAttribute('data-layer')] = on;
      if (window.OzoneGlobe) window.OzoneGlobe.setLayers(next);
    });
  });

  function bars(list, rows) {
    list.textContent = '';
    if (!rows || !rows.length) { list.appendChild(el('li', 'tw-empty', 'Not available yet')); return; }
    var top = rows[0].pct || 1;
    rows.slice(0, 6).forEach(function (r) {
      var li = el('li');
      var label = el('span', 'tw-bar-label');
      label.appendChild(el('span', 'tw-flag', flag(r.cc))).setAttribute('aria-hidden', 'true');
      label.appendChild(document.createTextNode(r.name || r.cc));
      li.appendChild(label);
      li.appendChild(el('b', null, r.pct.toLocaleString('en-GB', { maximumFractionDigits: 1 }) + '%'));
      var bar = el('span', 'tw-bar'), fill = el('i');
      fill.style.setProperty('--w', String(Math.max(0.03, r.pct / top)));
      bar.appendChild(fill); li.appendChild(bar);
      list.appendChild(li);
    });
  }
  function attacks(radar) {
    if (!radar || !radar.pairs || !radar.pairs.length) {
      bars($('twOrigins'), null); bars($('twTargets'), null);
      if (window.OzoneGlobe) window.OzoneGlobe.setArcs([]);
      $('lAttacks').textContent = '';
      return false;
    }
    bars($('twOrigins'), radar.origins);
    bars($('twTargets'), radar.targets);
    var max = radar.pairs[0].pct || 1;
    var arcs = radar.pairs.map(function (p) {
      var a = places[p.from], b = places[p.to];
      return a && b && p.from !== p.to ? { from: a, to: b, weight: p.pct / max } : null;
    }).filter(Boolean);
    if (window.OzoneGlobe) window.OzoneGlobe.setArcs(arcs);
    $('lAttacks').textContent = '(' + arcs.length + ')';
    return true;
  }

  /* ---------- every recent CISA entry, one line each ---------- */
  function kev(k) {
    var list = $('kevList');
    list.textContent = '';
    if (!k || !k.latest || !k.latest.length) { list.appendChild(el('li', 'tw-empty', 'Not available yet')); $('kevCount').textContent = ''; return false; }
    $('kevCount').textContent = '(' + k.latest.length + ')';
    $('kevTotal').textContent = 'The newest ' + k.latest.length + (k.count ? ' of the ' + num(k.count) + ' flaws' : ' flaws') + ' in CISA\'s catalogue, newest first.';
    var now = new Date(), today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    k.latest.forEach(function (v) {
      var hit = B.stackHit(v.vendor + ' ' + v.product + ' ' + v.name);
      var li = el('li', 'kev-row' + (hit ? ' is-stack' : ''));
      var what = el('p', 'kev-row-what', [v.vendor, v.product].filter(Boolean).join(' '));
      if (v.triage) what.appendChild(el('span', 'tag tag-triage', 'Check for compromise'));
      if (v.ransomware) what.appendChild(el('span', 'tag tag-ransom', 'Ransomware'));
      if (hit) what.appendChild(el('span', 'tag tag-stack', 'Your stack'));
      if (B.isNewDay(v.added)) what.appendChild(el('span', 'tag tag-new', 'New'));
      li.appendChild(what);
      var meta = el('p', 'kev-row-meta');
      meta.appendChild(link(v.cve, 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v.cve), 'kev-cve'));
      var d = new Date(v.added + 'T00:00:00Z');
      meta.appendChild(el('span', null, 'Added ' + (isNaN(d) ? v.added : fmtDM.format(d))));
      if (v.due) {
        var dueAt = Date.parse(v.due + 'T00:00:00Z'), days = Math.round((dueAt - today) / 864e5);
        meta.appendChild(el('span', 'kev-row-due' + (days >= 0 && days <= 1 ? ' is-soon' : ''), 'US deadline ' + fmtDM.format(new Date(dueAt)) + (days < 0 ? ' (passed)' : days === 0 ? ' (today)' : days === 1 ? ' (tomorrow)' : '')));
      }
      if (v.fix && safeLink(v.fix)) meta.appendChild(link('Vendor fix', safeLink(v.fix)));
      meta.appendChild(link('CISA entry', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=' + encodeURIComponent(v.cve)));
      li.appendChild(meta);
      list.appendChild(li);
    });
    return true;
  }

  /* ---------- Today: the summary at the top ---------- */
  // One row per subject: a bold line that says what's going on, one plain line under it,
  // and the whole row opens the tab with the detail.
  function glanceRow(kind, title, text, go) {
    var li = el('li');
    var row = el(go ? 'a' : 'div', 'glance-row glance-' + kind);
    row.appendChild(el('span', 'glance-dot'));
    var body = el('span', 'glance-body');
    body.appendChild(el('span', 'glance-title', title));
    if (text) body.appendChild(el('span', 'glance-text', text));
    row.appendChild(body);
    if (go) {
      row.href = '#' + go.tab; row.setAttribute('data-tab', go.tab);
      if (go.topic) row.setAttribute('data-topic', go.topic);
      body.appendChild(el('span', 'visually-hidden', ' Open ' + go.text + '.'));
      var chev = el('span', 'glance-chev', '›');
      chev.setAttribute('aria-hidden', 'true');
      row.appendChild(chev);
    }
    li.appendChild(row);
    return li;
  }
  function listNames(a) { return a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1]; }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
  function glance(snap, info) {
    var ul = $('twGlance');
    ul.textContent = '';
    var now = new Date(), today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());

    // 1. What to patch
    var p = info && info.patch;
    if (p) {
      if (!p.total) ul.appendChild(glanceRow('patch', 'No new flaws under attack this week', 'CISA hasn\'t confirmed any in the last 7 days.', { text: 'the patch list', tab: 'patch' }));
      else {
        var text = 'Confirmed by CISA in the last 7 days.';
        var future = function (g) { return g.due && Date.parse(g.due + 'T00:00:00Z') >= today; };
        var byDue = function (a, b) { return a.due < b.due ? -1 : a.due > b.due ? 1 : 0; };
        var rel = function (due) { var d = Math.round((Date.parse(due + 'T00:00:00Z') - today) / 864e5); return d === 0 ? 'today' : d === 1 ? 'tomorrow' : 'in ' + d + ' days'; };
        // Most dangerous first: the entries CISA gave 3 days, even once that deadline has
        // passed (they're still the riskiest), otherwise whatever is due soonest.
        var hot = p.groups.filter(function (g) { return g.urgent; }), when = '';
        if (hot.length) {
          var passed = hot.filter(function (g) { return !future(g); }), ahead = hot.filter(future).sort(byDue);
          if (passed.length) { hot = passed; when = passed.length === 1 ? 'past its 3-day US deadline.' : 'all past their 3-day US deadline.'; }
          else { hot = ahead.filter(function (g) { return g.due === ahead[0].due; }); when = 'US deadline ' + rel(ahead[0].due) + '.'; }
        } else {
          var soon = p.groups.filter(future).sort(byDue);
          if (soon.length) { hot = soon.filter(function (g) { return g.due === soon[0].due; }); when = 'US deadline ' + rel(soon[0].due) + '.'; }
        }
        if (when) {
          var names = hot.map(function (g) { return g.name; }), shown = names.slice(0, 2);
          if (names.length > 2) shown.push(names.length - 2 + ' more');
          text = 'Most urgent: ' + listNames(shown) + ', ' + when;
        }
        var triage = p.groups.filter(function (g) { return g.triage; }).length;
        if (triage) text += ' ' + (triage === 1 ? '1 needs' : triage + ' need') + ' a check for compromise.';
        var mine = p.groups.filter(function (g) { return g.stack; }).length;
        if (mine) text += ' ' + mine + (mine === 1 ? ' matches' : ' match') + ' your stack.';
        ul.appendChild(glanceRow('patch', plural(p.total, 'flaw', 'flaws') + ' attackers are using', text, { text: 'the patch list', tab: 'patch' }));
      }
    }

    // 2. Official notices
    var off = (info && info.official) || [];
    if (snap.news) {
      if (off.length) {
        var latest = off.slice().sort(function (a, b) { return Date.parse(b.latest || b.date) - Date.parse(a.latest || a.date); })[0];
        ul.appendChild(glanceRow('official', plural(off.length, 'notice', 'notices') + ' from the NCSC and CISA',
          'In the last 3 days. Latest from ' + outletName(latest.source) + ', ' + ago(latest.latest || latest.date) + '.',
          { text: 'the official notices', tab: 'news', topic: 'official' }));
      } else ul.appendChild(glanceRow('official', 'Nothing new from the NCSC or CISA', 'In the last 3 days.', null));
    }

    // 3. The news
    if (feed.length) {
      var ok = ((snap.news && snap.news.sources) || []).filter(function (x) { return x.ok; }).length;
      var t = 'Checked headlines from the last 3 days.';
      if (info && info.since) t += info.newCount ? ' ' + info.newCount + ' new since your last visit.' : ' Nothing new since your last visit.';
      ul.appendChild(glanceRow('news', plural(feed.length, 'story', 'stories') + ' from ' + plural(ok, 'source', 'sources'), t, { text: 'all the news', tab: 'news', topic: 'all' }));
    }

    // 4. Around the world
    var ccs = Object.keys(world).filter(function (cc) { return world[cc].stories.length; })
      .sort(function (a, b) { return world[b].stories.length - world[a].stories.length; });
    if (ccs.length || outageList.length) {
      var wt = ccs.length ? 'Most mentioned: ' + listNames(ccs.slice(0, 3).map(countryName)) + '.' : '';
      if (outageList.length) wt += (wt ? ' ' : '') + plural(outageList.length, 'internet outage', 'internet outages') + ' in the last 7 days.';
      ul.appendChild(glanceRow('world', ccs.length ? plural(ccs.length, 'country', 'countries') + ' in the news' : 'Internet outages', wt, { text: 'the world map', tab: 'world' }));
    }
    if (!ul.childNodes.length) ul.appendChild(el('li', 'tw-empty', 'Nothing to show yet.'));
  }

  function sourcesList(snap) {
    var ul = $('twSources');
    ul.textContent = '';
    var src = (snap.news && snap.news.sources) || [];
    if (!src.length) { ul.appendChild(el('li', 'tw-empty', 'Not available yet')); return; }
    src.forEach(function (s) {
      var li = el('li', s.ok ? 'is-ok' : 'is-down');
      li.appendChild(el('span', 'h-icon')).setAttribute('aria-hidden', 'true');
      li.appendChild(el('b', null, s.name + (s.official ? ' (official)' : '')));
      li.appendChild(el('span', null, s.ok ? 'Answered' : 'Not answering, using its last stories for up to 3 hours'));
      ul.appendChild(li);
    });
  }

  function healthSummary(snap, hasA, hasK) {
    var src = (snap.news && snap.news.sources) || [], bits = [];
    if (src.length) bits.push(src.filter(function (x) { return x.ok; }).length + ' of ' + src.length + ' news sources answering');
    bits.push(hasK ? 'CISA list working' : 'CISA list unavailable');
    if (!hasA && !snap.outages) bits.push(/not connected/.test((snap.problems || {}).radar || '') ? 'attack and outage data not connected' : 'attack and outage data unavailable');
    $('healthSum').textContent = bits.join(', ');
  }

  /* ---------- putting it together ---------- */
  var lastSnap = null;
  function show(snap) {
    lastSnap = snap;
    OUTLETS = {};
    ((snap.news && snap.news.sources) || []).forEach(function (s) { OUTLETS[s.id] = s.name; });
    var info = window.OzoneBrief ? window.OzoneBrief.render(snap, outletName) : null;
    if (window.OzoneDash) window.OzoneDash.render(snap);
    feed = (snap.news && snap.news.feed) || (snap.news && snap.news.top) || [];
    topFive(snap.news);
    room();
    $('moreNews').textContent = feed.length ? 'See all ' + feed.length + ' stories' : 'See all the news';
    buildWorld(snap);
    placeList();
    outagesList(snap);
    var hasA = attacks(snap.radar), hasK = kev(snap.kev);
    glance(snap, info);
    sourcesList(snap);
    healthSummary(snap, hasA, hasK);
    if (pickedCc && world[pickedCc]) pickPlace(pickedCc, false);
    status.textContent = snap.generated ? 'Updated ' + when(snap.generated) : '';
    status.classList.add('is-ready');
  }

  /* ---------- tabs ---------- */
  var TABS = ['today', 'news', 'patch', 'world'];
  // Links people may have saved to the old one-page layout.
  var ALIAS = { brief: 'patch', kev: 'patch', numbers: 'patch', newsroom: 'news', top5: 'today' };
  var hero = document.querySelector('.tw-hero'), header = $('siteHeader');
  function panelTop() { return hero.offsetTop + hero.offsetHeight - (header ? header.offsetHeight : 0); }
  function showTab(id, how) {
    how = how || {};
    id = ALIAS[id] || id;
    if (TABS.indexOf(id) === -1) id = 'today';
    TABS.forEach(function (t) {
      var on = t === id, tab = $('tab-' + t);
      tab.setAttribute('aria-selected', String(on));
      tab.tabIndex = on ? 0 : -1;
      $(t).hidden = !on;
    });
    if (how.url !== false) {
      try { history.replaceState(null, '', id === 'today' ? location.pathname + location.search : '#' + id); } catch (e) { /* file:// or old browser */ }
    }
    // Start the new tab from its top if the reader had scrolled past it.
    if (how.scroll && (how.scroll === 'always' || window.scrollY > panelTop())) window.scrollTo(0, panelTop());
    if (how.focusTab) $('tab-' + id).focus();
    else if (how.focusPanel) $(id).focus({ preventScroll: true });
  }
  TABS.forEach(function (t, i) {
    var tab = $('tab-' + t);
    tab.addEventListener('click', function () { showTab(t, { scroll: true }); });
    tab.addEventListener('keydown', function (e) {
      var j = e.key === 'ArrowRight' ? i + 1 : e.key === 'ArrowLeft' ? i - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? TABS.length - 1 : null;
      if (j === null) return;
      e.preventDefault();
      showTab(TABS[(j + TABS.length) % TABS.length], { focusTab: true });
    });
  });
  // Links inside the page that open another tab ("Patch list", "Read them", ...).
  document.addEventListener('click', function (e) {
    var a = e.target.closest && e.target.closest('a[data-tab]');
    if (!a || e.ctrlKey || e.metaKey || e.shiftKey) return;
    e.preventDefault();
    var topicWanted = a.getAttribute('data-topic');
    if (topicWanted) setTopic(topicWanted);
    showTab(a.getAttribute('data-tab'), { scroll: 'always', focusPanel: true });
  });
  function fromHash() {
    var h = location.hash.slice(1);
    if (TABS.indexOf(ALIAS[h] || h) !== -1) showTab(h, { url: false, scroll: 'always' });
  }
  window.addEventListener('hashchange', fromHash);
  fromHash();

  // The trend chart sizes itself to its box, so draw it again once its box is open.
  $('numbersFold').addEventListener('toggle', function () { if (this.open && lastSnap && window.OzoneDash) window.OzoneDash.render(lastSnap); });

  var lastLoad = 0, loading = false;
  function load(tries) {
    if (loading) return;
    loading = true;
    var ctl = 'AbortController' in window ? new AbortController() : null;
    var timer = setTimeout(function () { if (ctl) ctl.abort(); }, 10000);
    fetch('/api/threats', { headers: { Accept: 'application/json' }, signal: ctl ? ctl.signal : undefined })
      .then(function (res) {
        clearTimeout(timer);
        if (res.status === 503 && tries < 2) {
          status.textContent = 'Fetching the first data. This takes a few seconds…';
          setTimeout(function () { loading = false; load(tries + 1); }, 15000);
          return null;
        }
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (snap) { loading = false; if (snap) { lastLoad = Date.now(); show(snap); } })
      .catch(function () {
        clearTimeout(timer);
        loading = false;
        if (lastLoad) { status.textContent = "Couldn't refresh just now. Showing the data from " + fmtTime.format(new Date(lastLoad)) + '.'; return; }
        status.textContent = "Couldn't load the latest data. Try again in a few minutes.";
        bars($('twOrigins'), null); bars($('twTargets'), null); kev(null); topFive(null); feed = []; room();
        var g = $('twGlance'); g.textContent = ''; g.appendChild(el('li', 'tw-empty', "Couldn't load the summary. Try Refresh in a few minutes."));
        $('healthSum').textContent = "couldn't reach our server";
        if (window.OzoneBrief) window.OzoneBrief.fail();
      });
  }
  load(0);
  // Re-mark the page when the watchlist changes.
  if (window.OzoneBrief) window.OzoneBrief.onChange(function () { if (lastSnap) show(lastSnap); });

  // Keep it current while the page is open, without polling a hidden tab.
  setInterval(function () { if (document.visibilityState === 'visible') load(0); }, REFRESH_MS);
  document.addEventListener('visibilitychange', function () {
    if (document.visibilityState === 'visible' && Date.now() - lastLoad > REFRESH_MS) load(0);
  });
  var btn = $('twRefresh');
  btn.addEventListener('click', function () {
    if (Date.now() - lastLoad < 20000) { status.textContent = 'Already up to date. The server checks its sources every 30 minutes.'; return; }
    status.textContent = 'Refreshing…';
    load(0);
  });
})();
