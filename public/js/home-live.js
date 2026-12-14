/* OZONE Shield: the "Live" line on the home page. Reads the same saved
   snapshot as Threat Watch (/api/threats, on this site) and shows today's
   top security story and how many flaws CISA added to its exploited list
   this week. If anything is missing, the line simply stays hidden.
   Text only, written with textContent. */
(function () {
  'use strict';
  var strip = document.getElementById('liveStrip'), text = document.getElementById('liveStripText');
  if (!strip || !text || !window.fetch) return;
  var ctl = 'AbortController' in window ? new AbortController() : null;
  var timer = setTimeout(function () { if (ctl) ctl.abort(); }, 8000);
  fetch('/api/threats', { headers: { Accept: 'application/json' }, signal: ctl ? ctl.signal : undefined })
    .then(function (res) { clearTimeout(timer); return res.ok ? res.json() : null; })
    .then(function (snap) {
      if (!snap) return;
      var parts = [];
      var top = snap.news && snap.news.top && snap.news.top[0];
      if (top && typeof top.title === 'string') {
        var src = ((snap.news.sources || []).filter(function (s) { return s.id === top.source; })[0] || {}).name;
        parts.push('Top story: ' + top.title.slice(0, 140) + (src ? ' (' + src + ')' : ''));
      }
      var s = snap.kev && snap.kev.stats;
      if (s && typeof s.added7 === 'number') parts.push(s.added7 + (s.added7 === 1 ? ' flaw' : ' flaws') + ' added to CISA’s exploited list this week');
      if (!parts.length) return;
      text.textContent = parts.join(' · ');
      strip.hidden = false;
    })
    .catch(function () { clearTimeout(timer); });
})();
