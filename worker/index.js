/* OZONE Shield website Worker.
 *
 * The site is static files; this Worker only answers /api/* (see
 * run_worker_first in wrangler.jsonc). Everything else goes straight to the
 * files in ./public.
 *
 * GET /api/threats returns a small JSON snapshot for the Threat Watch page.
 * Visitors never trigger calls to outside services: a scheduled job refreshes
 * the snapshot every 30 minutes and keeps it in Workers KV, and requests only
 * read it. So a visitor's IP address is never sent to CISA, GitHub or the
 * Cloudflare Radar API, and nobody can use this endpoint to hammer them.
 *
 * Sources
 *   CISA Known Exploited Vulnerabilities, from CISA's own feed, with its
 *   official GitHub mirror (github.com/cisagov/kev-data) as a fallback.
 *   Newest entries come first in the file, so only the first 240 KB (about
 *   13 weeks) is read before the download is cut off: parsing the full
 *   1.8 MB file would use most of the free plan's 10 ms of CPU.
 *   Cloudflare Radar, CC BY-NC 4.0, attributed on the page: layer 7 attack
 *   flows, and the internet outages Cloudflare's team has confirmed in the
 *   last 7 days. Needs the RADAR_TOKEN secret (a read-only Radar API token);
 *   without it the snapshot simply has no attack or outage data.
 *
 *   Security news: headlines and links from two government agencies (NCSC,
 *   CISA) and established newsrooms, checked and ranked by corroboration
 *   (see news.js).
 *
 * Every value from outside is checked against a strict pattern before it is
 * stored, and the page only ever writes it with textContent.
 */

// CISA's own feed first; its official GitHub mirror if that fails (GitHub's
// raw host rate-limits busy shared addresses, which Workers use).
const KEV_URLS = [
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
];
import { fetchNews, NEWS_SOURCES } from './news.js';

// About 13 weeks of the newest entries (240 KB of text, ~60 KB downloaded
// compressed). Measured at ~1 ms of CPU to read; see kevStats.
const KEV_BYTES = 240 * 1024;
const STATS_WEEKS = 13;
const KEV_LATEST = 40; // enough for a normal week of additions, for the morning brief
const RADAR = 'https://api.cloudflare.com/client/v4/radar';
const RADAR_RANGE = '7d';
const OUTAGES_MAX = 20;
const KEY = 'threats';
const NEWS_CRON = '15,45 * * * *'; // must match wrangler.jsonc
const LOCK = 'threats:refreshing';
const NEWS_ITEMS = 'news:items';

const JSON_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'X-Content-Type-Options': 'nosniff',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cross-Origin-Resource-Policy': 'same-origin',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
};

function json(body, status, extra) {
  return new Response(JSON.stringify(body), { status, headers: { ...JSON_HEADERS, ...extra } });
}

/* ---------- checking outside values ---------- */
const text = (v, max) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max) : '');
// Like text(), but a cut lands between words and is marked with an ellipsis.
const clip = (v, max) => {
  const t = text(v, 100000);
  if (t.length <= max) return t;
  const cut = t.slice(0, max - 1), sp = cut.lastIndexOf(' ');
  let out = sp > max * 0.6 ? cut.slice(0, sp) : cut;
  // Don't stop on a joining word ("...authentication and…").
  for (let i = 0; i < 3; i++) out = out.replace(/\s+(and|or|the|a|an|to|of|via|in|on|for|with|by|before|after|that|which)$/i, '');
  return out.replace(/[\s,;:.\-]+$/, '') + '…';
};
const cc = (v) => (typeof v === 'string' && /^[A-Z]{2}$/.test(v) ? v : null);
const day = (v) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null);
// The vendor's own advisory, from the KEV "notes" field: CISA lists the vendor's
// links first, then labelled links to its own directive pages and NVD. Keep the
// first plain https link that isn't CISA's or NVD's, or nothing.
const NOT_VENDOR = /(^|\.)(cisa\.gov|nist\.gov)$/;
export function vendorFix(notes) {
  if (typeof notes !== 'string') return null;
  for (const part of notes.split(';')) {
    const s = part.trim();
    if (!/^https:\/\/\S+$/.test(s) || s.length > 300) continue; // labelled entries ("BOD 26-04: https://…") start with words
    let u;
    try { u = new URL(s); } catch { continue; }
    if (u.protocol !== 'https:' || u.username || u.password || u.port || NOT_VENDOR.test(u.hostname)) continue;
    return u.href;
  }
  return null;
}
const pct = (v) => { const n = Number(v); return Number.isFinite(n) && n >= 0 && n <= 100 ? Math.round(n * 100) / 100 : null; };
const isoTime = (v) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?Z$/.test(v) && !isNaN(Date.parse(v)) ? v : null);
const word = (v) => (typeof v === 'string' && /^[A-Z][A-Z_]{1,39}$/.test(v) ? v : null);
// Outage notes link to Cloudflare's own posts about them; nothing else is kept.
const OUTAGE_LINK_HOSTS = ['radar.cloudflare.com', 'blog.cloudflare.com', 'x.com', 'twitter.com', 'bsky.app', 'www.linkedin.com', 'mastodon.social'];
const outageLink = (v) => {
  try { const u = new URL(v); return u.protocol === 'https:' && OUTAGE_LINK_HOSTS.includes(u.hostname) ? u.href.slice(0, 300) : null; } catch { return null; }
};

/* ---------- CISA KEV: read the newest entries from the start of the file ---------- */

// Returns the complete JSON objects inside the "vulnerabilities" array that
// fit in `src`, skipping the last one if it was cut off.
export function kevObjects(src, max) {
  const out = [];
  let i = src.indexOf('"vulnerabilities"');
  if (i < 0) return out;
  i = src.indexOf('[', i);
  if (i < 0) return out;
  let depth = 0, start = -1, inStr = false, esc = false;
  for (i += 1; i < src.length && out.length < max; i++) {
    const ch = src[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '{') { if (depth === 0) start = i; depth++; }
    else if (ch === '}') {
      depth--;
      if (depth === 0 && start >= 0) {
        try { out.push(JSON.parse(src.slice(start, i + 1))); } catch { /* skip a bad entry */ }
        start = -1;
      }
    } else if (ch === ']' && depth === 0) break;
  }
  return out;
}

/* ---------- dashboard statistics from the same download ----------
   Rolling windows counted back from the moment of the refresh, using each
   entry's dateAdded (the day CISA added it to the catalogue). Only three
   fields are read, with one pattern, so it stays cheap on CPU. */
const DAY = 864e5;
// One entry at a time, three simple patterns each: no nested wildcards, so a
// cut-off last entry can't trigger heavy backtracking.
const F_VENDOR = /"vendorProject":\s*"((?:[^"\\]|\\.){0,120})"/;
const F_DATE = /"dateAdded":\s*"(\d{4}-\d{2}-\d{2})"/;
const F_RANSOM = /"knownRansomwareCampaignUse":\s*"(Known|Unknown)"/;
const ymd = (t) => new Date(t).toISOString().slice(0, 10);

export function kevStats(src, now) {
  const t = now || Date.now();
  const today = Date.UTC(new Date(t).getUTCFullYear(), new Date(t).getUTCMonth(), new Date(t).getUTCDate());
  const rows = [];
  const parts = src.split('"cveID"');
  for (let i = 1; i < parts.length; i++) {
    const chunk = parts[i];
    const d = F_DATE.exec(chunk), r = F_RANSOM.exec(chunk);
    if (!d || !r) continue; // the last, cut-off entry
    const day = Date.parse(d[1] + 'T00:00:00Z');
    if (!Number.isFinite(day) || day > today + DAY) continue;
    const v = F_VENDOR.exec(chunk);
    rows.push({ vendor: text(v ? v[1].replace(/\\(.)/g, '$1') : '', 60) || 'Unknown', day, ransomware: r[1] === 'Known' });
  }
  if (!rows.length) return null;
  // Age in whole days: 0 = added today (UTC).
  const age = (r) => Math.round((today - r.day) / DAY);
  const oldest = Math.max(...rows.map(age));
  const inDays = (a, b) => rows.filter((r) => age(r) >= a && age(r) < b);
  const last30 = inDays(0, 30);
  const vendors = {};
  last30.forEach((r) => { vendors[r.vendor] = (vendors[r.vendor] || 0) + 1; });
  const weeks = [];
  for (let w = STATS_WEEKS - 1; w >= 0; w--) {
    const covered = oldest >= 7 * w + 6; // the file reached back far enough to count this week fully
    weeks.push({
      start: ymd(today - (7 * w + 6) * DAY), end: ymd(today - 7 * w * DAY),
      count: covered ? inDays(7 * w, 7 * w + 7).length : null,
    });
  }
  return {
    asOf: ymd(today),
    added7: inDays(0, 7).length,
    added30: last30.length,
    prev30: oldest >= 59 ? inDays(30, 60).length : null,
    ransomware30: last30.filter((r) => r.ransomware).length,
    // Plain comparison for ties: localeCompare costs ~10 ms of CPU on a cold start.
    vendors30: Object.entries(vendors).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)).slice(0, 6).map(([name, count]) => ({ name, count })),
    vendorCount30: Object.keys(vendors).length,
    weeks,
    coverDays: oldest + 1,
  };
}

export function kevFromText(src) {
  const head = (re) => { const m = src.slice(0, 600).match(re); return m ? m[1] : null; };
  const latest = kevObjects(src, KEV_LATEST).map((v) => ({
    cve: typeof v.cveID === 'string' && /^CVE-\d{4}-\d{4,7}$/.test(v.cveID) ? v.cveID : null,
    vendor: text(v.vendorProject, 60),
    product: text(v.product, 80),
    name: text(v.vulnerabilityName, 160),
    added: day(v.dateAdded),
    // The US federal deadline under BOD 26-04: 3 days for the most dangerous
    // flaws (total control of a system), 14 days for most others.
    due: day(v.dueDate),
    about: clip(v.shortDescription, 240),
    ransomware: v.knownRansomwareCampaignUse === 'Known',
    // CISA marks the most dangerous entries for forensic triage under BOD 26-04:
    // check for signs of compromise, not only patch.
    triage: v.forensicTriage === 'Yes',
    fix: vendorFix(v.notes),
  })).filter((v) => v.cve && v.added);
  const count = Number(head(/"count":\s*(\d{1,6})/));
  return {
    version: head(/"catalogVersion":\s*"(\d{4}\.\d{2}\.\d{2})"/),
    released: head(/"dateReleased":\s*"([0-9T:.\-]{10,30}Z)"/),
    count: Number.isFinite(count) && count > 0 ? count : null,
    latest,
  };
}

async function fetchKev() {
  const failures = [];
  for (const url of KEV_URLS) {
    try { return await fetchKevFrom(url); }
    catch (e) { failures.push(new URL(url).hostname + ': ' + String(e && e.message || e).slice(0, 80)); }
  }
  throw new Error(failures.join('; '));
}

async function fetchKevFrom(url) {
  // No Range header: servers send the file gzip-compressed, and a byte range
  // of a compressed file can't be unpacked ("stream ended prematurely").
  // Instead read the normal download as a stream, keep the first KEV_BYTES
  // (240 KB) of text, and hang up. The newest entries are at the start of the file.
  const res = await fetch(url, { headers: { 'User-Agent': 'ozone-shield-threat-watch' } });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let src = '';
  try {
    while (src.length < KEV_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      src += dec.decode(value, { stream: true });
    }
  } catch (e) {
    if (!src) throw e; // keep whatever arrived before a broken stream
  }
  reader.cancel().catch(() => {});
  const kev = kevFromText(src);
  kev.stats = kevStats(src);
  if (!kev.latest.length) throw new Error('no entries read');
  return kev;
}

/* ---------- Cloudflare Radar: layer 7 attacks and outages, last 7 days ---------- */
async function radarGet(path, token) {
  const res = await fetch(`${RADAR}/${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (!res.ok) throw new Error(`Radar ${path} HTTP ${res.status}`);
  const body = await res.json();
  if (!body || body.success !== true || !body.result) throw new Error(`Radar ${path}: unexpected reply`);
  return body.result;
}

export function radarFrom(pairs, origins, targets) {
  const meta = pairs.meta || {};
  const range = Array.isArray(meta.dateRange) && meta.dateRange[0] ? meta.dateRange[0] : {};
  const list = (rows, map) => (Array.isArray(rows) ? rows : []).map(map).filter(Boolean).slice(0, 12);
  return {
    from: text(range.startTime, 30) || null,
    to: text(range.endTime, 30) || null,
    updated: text(meta.lastUpdated, 30) || null,
    pairs: list(pairs.top_0, (r) => {
      const a = cc(r.originCountryAlpha2), b = cc(r.targetCountryAlpha2), v = pct(r.value);
      return a && b && v !== null ? { from: a, fromName: text(r.originCountryName, 60), to: b, toName: text(r.targetCountryName, 60), pct: v } : null;
    }),
    origins: list(origins.top_0, (r) => {
      const a = cc(r.originCountryAlpha2), v = pct(r.value);
      return a && v !== null ? { cc: a, name: text(r.originCountryName, 60), pct: v } : null;
    }),
    targets: list(targets.top_0, (r) => {
      const a = cc(r.targetCountryAlpha2), v = pct(r.value);
      return a && v !== null ? { cc: a, name: text(r.targetCountryName, 60), pct: v } : null;
    }),
  };
}

async function fetchRadar(token) {
  const q = `dateRange=${RADAR_RANGE}&format=json`;
  const [pairs, origins, targets] = await Promise.all([
    radarGet(`attacks/layer7/top/attacks?${q}&limit=12`, token),
    radarGet(`attacks/layer7/top/locations/origin?${q}&limit=8`, token),
    radarGet(`attacks/layer7/top/locations/target?${q}&limit=8`, token),
  ]);
  return radarFrom(pairs, origins, targets);
}

// Internet outages Cloudflare's Radar team has confirmed: cable cuts, power
// cuts, government shutdowns, and so on. Ongoing ones have no end date.
export function outagesFrom(result) {
  const rows = Array.isArray(result && result.annotations) ? result.annotations : [];
  return rows.map((a) => {
    if (!a || typeof a !== 'object') return null;
    const start = isoTime(a.startDate);
    const end = a.endDate == null ? null : isoTime(a.endDate);
    if (!start || (a.endDate != null && !end)) return null;
    const details = Array.isArray(a.locationsDetails) ? a.locationsDetails : [];
    const places = (Array.isArray(a.locations) ? a.locations : []).map(cc).filter(Boolean).slice(0, 6)
      .map((code) => { const d = details.find((x) => x && x.code === code); return { cc: code, name: text(d && d.name, 60) || code }; });
    if (!places.length) return null;
    const o = a.outage && typeof a.outage === 'object' ? a.outage : {};
    const nets = (Array.isArray(a.asnsDetails) ? a.asnsDetails : []).map((d) => d && text(d.name, 60)).filter(Boolean).slice(0, 3);
    return {
      start, end, places,
      cause: word(o.outageCause), type: word(o.outageType),
      scope: text(a.scope, 120), about: text(a.description, 280), networks: nets,
      link: outageLink(a.linkedUrl),
    };
  }).filter(Boolean).sort((a, b) => (b.start < a.start ? -1 : b.start > a.start ? 1 : 0)).slice(0, OUTAGES_MAX);
}

async function fetchOutages(token) {
  return outagesFrom(await radarGet(`annotations/outages?dateRange=${RADAR_RANGE}&limit=${OUTAGES_MAX}&format=json`, token));
}

/* ---------- refresh: keep the last good data if a source fails ---------- */
export async function refresh(env) {
  const old = (await env.THREATS.get(KEY, 'json')) || {};
  const snap = { generated: new Date().toISOString(), kev: old.kev || null, kevAt: old.kevAt || null, radar: old.radar || null, radarAt: old.radarAt || null, outages: old.outages || null, outagesAt: old.outagesAt || null, news: old.news || null, newsAt: old.newsAt || null, problems: {} };
  // A short reason for any source that failed, so the snapshot explains itself
  // (no secrets: just the host and HTTP status or error name).
  const note = (name) => (e) => {
    const why = String(e && e.message || e).replace(/Bearer\s+\S+/gi, 'Bearer ***').slice(0, 200);
    snap.problems[name] = why;
    console.log('threats refresh ' + name + ':', why);
  };
  const jobs = [fetchKev().then((k) => { snap.kev = k; snap.kevAt = snap.generated; }, note('kev'))];
  if (env.RADAR_TOKEN) {
    jobs.push(fetchRadar(env.RADAR_TOKEN).then((r) => { snap.radar = r; snap.radarAt = snap.generated; }, note('radar')));
    jobs.push(fetchOutages(env.RADAR_TOKEN).then((o) => { snap.outages = o; snap.outagesAt = snap.generated; }, note('outages')));
  } else {
    snap.problems.radar = 'not connected (no RADAR_TOKEN)';
    snap.problems.outages = 'not connected (no RADAR_TOKEN)';
  }
  await Promise.all(jobs);
  if (old.problems && old.problems.news) snap.problems.news = old.problems.news;
  await env.THREATS.put(KEY, JSON.stringify(snap));
  return snap;
}

// News has its own schedule (see wrangler.jsonc), so it gets its own CPU
// budget. At :15 it reads one half of the sources and at :45 the other,
// reusing the rest from the last run (kept under NEWS_ITEMS).
export async function refreshNews(env, now = Date.now()) {
  const snap = (await env.THREATS.get(KEY, 'json')) || { generated: new Date(now).toISOString(), problems: {} };
  snap.problems = snap.problems || {};
  delete snap.problems.news;
  const kevCves = snap.kev ? snap.kev.latest.map((v) => v.cve) : [];
  const half = new Date(now).getUTCMinutes() < 30 ? 0 : 1;
  const group = NEWS_SOURCES.filter((s, i) => i % 2 === half);
  try {
    const cache = (await env.THREATS.get(NEWS_ITEMS, 'json')) || {};
    const n = await fetchNews(kevCves, group, cache, now);
    await env.THREATS.put(NEWS_ITEMS, JSON.stringify(n.cache));
    snap.news = { top: n.top, feed: n.feed, sources: n.sources };
    snap.newsAt = new Date(now).toISOString();
    if (n.failed.length) snap.problems.news = n.failed.join('; ').slice(0, 300);
  } catch (e) {
    snap.problems.news = String(e && e.message || e).slice(0, 200);
    console.log('threats refresh news:', snap.problems.news);
  }
  await env.THREATS.put(KEY, JSON.stringify(snap));
  return snap;
}

/* ---------- the API ----------
   The snapshot only changes every 15 minutes, so each Worker instance keeps
   the last copy it read for a minute. That keeps KV reads (100,000 a day on
   the free plan) far below the limit even if someone hammers the endpoint. */
const MEMO_MS = 60 * 1000;
let memo = { body: null, at: 0 };
export function _resetMemo() { memo = { body: null, at: 0 }; } // for tests

async function threats(request, env, ctx) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return json({ error: 'Method not allowed' }, 405, { Allow: 'GET, HEAD' });
  let body = Date.now() - memo.at < MEMO_MS ? memo.body : null;
  if (!body) {
    body = await env.THREATS.get(KEY);
    if (body) memo = { body, at: Date.now() };
  }
  if (body) {
    return new Response(request.method === 'HEAD' ? null : body, { status: 200, headers: { ...JSON_HEADERS, 'Cache-Control': 'public, max-age=300' } });
  }
  // First run after deploy: start one refresh (at most one a minute), say so.
  if (!(await env.THREATS.get(LOCK))) {
    await env.THREATS.put(LOCK, '1', { expirationTtl: 60 });
    ctx.waitUntil(refresh(env).catch(() => {}));
  }
  return json({ status: 'warming' }, 503, { 'Retry-After': '30', 'Cache-Control': 'no-store' });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === '/api/threats') return threats(request, env, ctx);
    if (url.pathname.startsWith('/api/')) return json({ error: 'Not found' }, 404);
    return env.ASSETS.fetch(request);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(event.cron === NEWS_CRON ? refreshNews(env, event.scheduledTime) : refresh(env));
  },
};
