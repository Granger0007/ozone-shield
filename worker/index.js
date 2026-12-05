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
 *   Cloudflare Radar layer 7 attack data, CC BY-NC 4.0, attributed on the
 *   page. Needs the RADAR_TOKEN secret (a read-only Radar API token); without
 *   it the snapshot simply has no attack data.
 *
 *   Security news: headlines and links from trusted outlets' RSS feeds,
 *   ranked by corroboration (see news.js).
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
import { fetchNews } from './news.js';

// About 13 weeks of the newest entries (240 KB of text, ~60 KB downloaded
// compressed). Measured at ~1 ms of CPU to read; see kevStats.
const KEV_BYTES = 240 * 1024;
const STATS_WEEKS = 13;
const KEV_LATEST = 12;
const RADAR = 'https://api.cloudflare.com/client/v4/radar/attacks/layer7/top';
const RADAR_RANGE = '7d';
const KEY = 'threats';
const NEWS_CRON = '15,45 * * * *'; // must match wrangler.jsonc
const LOCK = 'threats:refreshing';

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
const cc = (v) => (typeof v === 'string' && /^[A-Z]{2}$/.test(v) ? v : null);
const day = (v) => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null);
const pct = (v) => { const n = Number(v); return Number.isFinite(n) && n >= 0 && n <= 100 ? Math.round(n * 100) / 100 : null; };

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
    ransomware: v.knownRansomwareCampaignUse === 'Known',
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

/* ---------- Cloudflare Radar: layer 7 attacks, last 7 days ---------- */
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
    radarGet(`attacks?${q}&limit=12`, token),
    radarGet(`locations/origin?${q}&limit=8`, token),
    radarGet(`locations/target?${q}&limit=8`, token),
  ]);
  return radarFrom(pairs, origins, targets);
}

/* ---------- refresh: keep the last good data if a source fails ---------- */
export async function refresh(env) {
  const old = (await env.THREATS.get(KEY, 'json')) || {};
  const snap = { generated: new Date().toISOString(), kev: old.kev || null, kevAt: old.kevAt || null, radar: old.radar || null, radarAt: old.radarAt || null, news: old.news || null, newsAt: old.newsAt || null, problems: {} };
  // A short reason for any source that failed, so the snapshot explains itself
  // (no secrets: just the host and HTTP status or error name).
  const note = (name) => (e) => {
    const why = String(e && e.message || e).replace(/Bearer\s+\S+/gi, 'Bearer ***').slice(0, 200);
    snap.problems[name] = why;
    console.log('threats refresh ' + name + ':', why);
  };
  const jobs = [fetchKev().then((k) => { snap.kev = k; snap.kevAt = snap.generated; }, note('kev'))];
  if (env.RADAR_TOKEN) jobs.push(fetchRadar(env.RADAR_TOKEN).then((r) => { snap.radar = r; snap.radarAt = snap.generated; }, note('radar')));
  else snap.problems.radar = 'not connected (no RADAR_TOKEN)';
  await Promise.all(jobs);
  if (old.problems && old.problems.news) snap.problems.news = old.problems.news;
  await env.THREATS.put(KEY, JSON.stringify(snap));
  return snap;
}

// News has its own schedule (see wrangler.jsonc), so it gets its own CPU budget.
export async function refreshNews(env) {
  const snap = (await env.THREATS.get(KEY, 'json')) || { generated: new Date().toISOString(), problems: {} };
  snap.problems = snap.problems || {};
  delete snap.problems.news;
  const kevCves = snap.kev ? snap.kev.latest.map((v) => v.cve) : [];
  try {
    const n = await fetchNews(kevCves);
    snap.news = { top: n.top, sources: n.sources };
    snap.newsAt = new Date().toISOString();
    if (n.failed.length) snap.problems.news = n.failed.join('; ').slice(0, 200);
  } catch (e) {
    snap.problems.news = String(e && e.message || e).slice(0, 200);
    console.log('threats refresh news:', snap.problems.news);
  }
  await env.THREATS.put(KEY, JSON.stringify(snap));
  return snap;
}

/* ---------- the API ---------- */
async function threats(request, env, ctx) {
  if (request.method !== 'GET' && request.method !== 'HEAD') return json({ error: 'Method not allowed' }, 405, { Allow: 'GET, HEAD' });
  const body = await env.THREATS.get(KEY);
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
    ctx.waitUntil(event.cron === NEWS_CRON ? refreshNews(env) : refresh(env));
  },
};
