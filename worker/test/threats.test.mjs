// Run with: node --test worker/test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import worker, { kevObjects, kevFromText, vendorFix, radarFrom, outagesFrom, refresh, _resetMemo } from '../index.js';

// The first 48 KB of the real CISA KEV file (catalogue 2026.11.20), cut mid-entry.
const head = readFileSync(new URL('./kev-head.json', import.meta.url), 'utf8');

test('reads the newest KEV entries from a cut-off file', () => {
  const kev = kevFromText(head);
  assert.equal(kev.version, '2026.11.20');
  assert.equal(kev.count, 1790);
  assert.equal(kev.latest.length, 26); // every complete entry in the cut-off file (the cap is 40)
  assert.equal(kev.latest[0].cve, 'CVE-2026-129448');
  assert.equal(kev.latest[0].vendor, 'Apache');
  assert.match(kev.latest[0].added, /^\d{4}-\d{2}-\d{2}$/);
  // The federal deadline and CISA's own short description come through, trimmed.
  assert.equal(kev.latest[0].due, '2026-11-23');
  assert.ok(kev.latest[0].about.startsWith('Apache Roller contains a deserialization'));
  assert.ok(kev.latest.every((v) => v.about.length <= 240));
  // A long description is cut between words and marked, never mid-word.
  const long = kev.latest.find((v) => v.about.endsWith('…'));
  assert.ok(long, 'the fixture has at least one long description');
  assert.match(long.about, /[A-Za-z0-9)]…$/);
  assert.ok(!/\s…$/.test(long.about));
  assert.ok(kev.latest.every((v) => v.due === null || /^\d{4}-\d{2}-\d{2}$/.test(v.due)));
});

test('keeps the vendor fix link and the forensic triage flag', () => {
  const kev = kevFromText(head);
  // Apache Roller: the vendor link comes first in the notes, before CISA's and NVD's.
  assert.equal(kev.latest[0].fix, 'https://lists.apache.org/thread/cc0jck13nb9vvcmzxzwotr6n16mx28z9');
  assert.equal(typeof kev.latest[0].triage, 'boolean');
  assert.ok(kev.latest.some((v) => v.triage), 'the fixture has triage entries');
  assert.ok(kev.latest.every((v) => v.fix === null || (v.fix.startsWith('https://') && !/cisa\.gov|nist\.gov/.test(v.fix))));
});

test('vendorFix only passes a plain https vendor link', () => {
  assert.equal(vendorFix('https://vendor.example/adv/1 ; BOD 26-04: https://www.cisa.gov/x ; https://nvd.nist.gov/vuln/detail/CVE-2026-1'), 'https://vendor.example/adv/1');
  assert.equal(vendorFix('BOD 26-04: https://www.cisa.gov/x ; https://nvd.nist.gov/vuln/detail/CVE-2026-1'), null);
  assert.equal(vendorFix('https://www.cisa.gov/news ; https://vendor.example/a'), 'https://vendor.example/a');
  assert.equal(vendorFix('javascript:alert(1) ; http://vendor.example/a ; https://user:pw@vendor.example/ ; https://vendor.example:8443/'), null);
  assert.equal(vendorFix('https://vendor.example/a b'), null);
  assert.equal(vendorFix('https://' + 'a'.repeat(400) + '.example/'), null);
  assert.equal(vendorFix(undefined), null);
  assert.equal(vendorFix(''), null);
});

test('a malformed KEV deadline is dropped, not passed on', () => {
  const src = JSON.stringify({ count: 1, vulnerabilities: [
    { cveID: 'CVE-2026-1111', dateAdded: '2026-01-01', dueDate: 'soon<script>', shortDescription: 'x\u0000y' },
  ] });
  const v = kevFromText(src).latest[0];
  assert.equal(v.due, null);
  assert.equal(v.about, 'x y');
});

test('skips the entry that was cut off and copes with braces inside strings', () => {
  const src = '{"vulnerabilities": [{"cveID":"CVE-2026-0001","dateAdded":"2026-01-01","notes":"a } b { c \\" d"},{"cveID":"CVE-2026-0002","date';
  const objs = kevObjects(src, 10);
  assert.equal(objs.length, 1);
  assert.equal(objs[0].notes, 'a } b { c " d');
});

test('drops entries with a malformed CVE ID or date, and trims long text', () => {
  const src = JSON.stringify({ count: 3, vulnerabilities: [
    { cveID: '<script>alert(1)</script>', dateAdded: '2026-01-01' },
    { cveID: 'CVE-2026-1234', dateAdded: 'yesterday' },
    { cveID: 'CVE-2026-5678', dateAdded: '2026-02-02', vendorProject: 'x'.repeat(500), knownRansomwareCampaignUse: 'Known' },
  ] });
  const kev = kevFromText(src);
  assert.equal(kev.latest.length, 1);
  assert.equal(kev.latest[0].vendor.length, 60);
  assert.equal(kev.latest[0].ransomware, true);
});

test('keeps only valid Radar rows', () => {
  const meta = { dateRange: [{ startTime: '2026-11-15T00:00:00Z', endTime: '2026-11-22T00:00:00Z' }], lastUpdated: '2026-11-22T01:00:00Z' };
  const r = radarFrom(
    { meta, top_0: [
      { originCountryAlpha2: 'US', originCountryName: 'United States', targetCountryAlpha2: 'GB', targetCountryName: 'United Kingdom', value: '4.5' },
      { originCountryAlpha2: 'u<s', targetCountryAlpha2: 'GB', value: '1' },
      { originCountryAlpha2: 'DE', targetCountryAlpha2: 'FR', value: '900' },
    ] },
    { top_0: [{ originCountryAlpha2: 'US', originCountryName: 'United States', value: '20.123' }] },
    { top_0: [{ targetCountryAlpha2: 'GB', targetCountryName: 'United Kingdom', value: 'NaN' }] },
  );
  assert.deepEqual(r.pairs, [{ from: 'US', fromName: 'United States', to: 'GB', toName: 'United Kingdom', pct: 4.5 }]);
  assert.deepEqual(r.origins, [{ cc: 'US', name: 'United States', pct: 20.12 }]);
  assert.deepEqual(r.targets, []);
  assert.equal(r.updated, '2026-11-22T01:00:00Z');
});

function memKV() {
  const m = new Map();
  return { m, async get(k, t) { const v = m.get(k); return v == null ? null : t === 'json' ? JSON.parse(v) : v; }, async put(k, v) { m.set(k, v); } };
}

test('refresh keeps the last good data when a source fails', async () => {
  const env = { THREATS: memKV() };
  const real = globalThis.fetch;
  try {
    globalThis.fetch = async () => new Response(head, { status: 206 });
    const first = await refresh(env);
    assert.equal(first.kev.latest[0].cve, 'CVE-2026-129448');
    assert.equal(first.radar, null); // no token, no attack data
    globalThis.fetch = async () => new Response('down', { status: 503 });
    const second = await refresh(env);
    assert.equal(second.kev.latest[0].cve, 'CVE-2026-129448');
    assert.equal(second.kevAt, first.kevAt);
    assert.match(second.problems.kev, /www\.cisa\.gov: HTTP 503; raw\.githubusercontent\.com: HTTP 503/);
    assert.equal(second.problems.radar, 'not connected (no RADAR_TOKEN)');
  } finally { globalThis.fetch = real; }
});

test('API: serves the snapshot, refuses writes, 404s other paths', async () => {
  _resetMemo();
  const env = { THREATS: memKV(), ASSETS: { fetch: () => new Response('asset') } };
  const ctx = { waitUntil() {} };
  await env.THREATS.put('threats', '{"generated":"x"}');
  let res = await worker.fetch(new Request('https://s/api/threats'), env, ctx);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(await res.text(), '{"generated":"x"}');
  res = await worker.fetch(new Request('https://s/api/threats', { method: 'POST' }), env, ctx);
  assert.equal(res.status, 405);
  res = await worker.fetch(new Request('https://s/api/other'), env, ctx);
  assert.equal(res.status, 404);
});

test('API: keeps its copy for a minute, so a flood of requests costs one KV read', async () => {
  _resetMemo();
  const kv = memKV(); let reads = 0;
  const env = { THREATS: { get: (k, t) => { reads++; return kv.get(k, t); }, put: kv.put } };
  await kv.put('threats', '{"generated":"y"}');
  for (let i = 0; i < 50; i++) {
    const res = await worker.fetch(new Request('https://s/api/threats'), env, { waitUntil() {} });
    assert.equal(await res.text(), '{"generated":"y"}');
  }
  assert.equal(reads, 1);
  _resetMemo();
});

test('API: before the first refresh it says "warming" and starts only one refresh', async () => {
  _resetMemo();
  const env = { THREATS: memKV() };
  let started = 0;
  const ctx = { waitUntil(p) { started++; p.catch(() => {}); } };
  const real = globalThis.fetch;
  globalThis.fetch = async () => new Response('down', { status: 503 });
  try {
    const a = await worker.fetch(new Request('https://s/api/threats'), env, ctx);
    const b = await worker.fetch(new Request('https://s/api/threats'), env, ctx);
    assert.equal(a.status, 503);
    assert.equal(b.status, 503);
    assert.equal(started, 1);
  } finally { globalThis.fetch = real; }
});

test('falls back to the GitHub mirror when cisa.gov refuses', async () => {
  const env = { THREATS: memKV() };
  const real = globalThis.fetch; const asked = [];
  globalThis.fetch = async (url) => { asked.push(new URL(url).hostname); return new URL(url).hostname === 'www.cisa.gov' ? new Response('no', { status: 403 }) : new Response(head, { status: 206 }); };
  try {
    const snap = await refresh(env);
    assert.deepEqual(asked, ['www.cisa.gov', 'raw.githubusercontent.com']);
    assert.equal(snap.kev.latest.length, 26);
    assert.equal(snap.problems.kev, undefined);
  } finally { globalThis.fetch = real; }
});

test('reads a compressed download as a stream, and keeps what arrived before a broken stream', async () => {
  const env = { THREATS: memKV() };
  const real = globalThis.fetch; const sent = [];
  // Real-world failure: the body breaks part-way, as a cut gzip stream does.
  globalThis.fetch = async (url, init) => {
    sent.push(init.headers);
    const bytes = new TextEncoder().encode(head); let i = 0;
    const body = new ReadableStream({ pull(c) { if (i < bytes.length) { c.enqueue(bytes.slice(i, i + 4096)); i += 4096; } else c.error(new Error('Gzip compressed stream ended prematurely.')); } });
    return new Response(body, { status: 200 });
  };
  try {
    const snap = await refresh(env);
    assert.equal(snap.kev.latest.length, 26);
    assert.equal(snap.problems.kev, undefined);
    assert.equal(sent[0].Range, undefined); // no byte range: it breaks compressed replies
  } finally { globalThis.fetch = real; }
});

test('keeps only valid Radar outage notes, newest first', () => {
  const o = outagesFrom({ annotations: [
    { startDate: '2026-12-10T08:00:00Z', endDate: '2026-12-10T12:30:00Z', locations: ['PK'], locationsDetails: [{ code: 'PK', name: 'Pakistan' }],
      outage: { outageCause: 'CABLE_CUT', outageType: 'NATIONWIDE' }, scope: 'Multiple networks', description: 'Submarine cable damage', linkedUrl: 'https://x.com/CloudflareRadar/status/1', asnsDetails: [{ asn: 17557, name: 'PKTELECOM-AS-PK' }] },
    { startDate: '2026-12-12T20:00:00Z', endDate: null, locations: ['IQ'], locationsDetails: [{ code: 'IQ', name: 'Iraq' }],
      outage: { outageCause: 'GOVERNMENT_DIRECTED', outageType: 'NATIONWIDE' }, description: 'Exam-related shutdown', linkedUrl: 'javascript:alert(1)' },
    { startDate: 'yesterday', locations: ['US'] },
    { startDate: '2026-12-11T00:00:00Z', locations: ['<b>'] },
    { startDate: '2026-12-11T00:00:00Z', locations: ['FR'], outage: { outageCause: '<script>' }, linkedUrl: 'https://evil.example/x' },
  ] });
  assert.equal(o.length, 3);
  assert.deepEqual(o.map((x) => x.places[0].cc), ['IQ', 'FR', 'PK']);
  assert.equal(o[0].end, null); // still going
  assert.equal(o[0].link, null); // not an https link
  assert.equal(o[1].cause, null);
  assert.equal(o[1].link, null); // not one of Cloudflare's own channels
  assert.equal(o[2].cause, 'CABLE_CUT');
  assert.equal(o[2].places[0].name, 'Pakistan');
  assert.deepEqual(o[2].networks, ['PKTELECOM-AS-PK']);
  assert.equal(o[2].link, 'https://x.com/CloudflareRadar/status/1');
  assert.deepEqual(outagesFrom(null), []);
});

test('with a Radar token, attacks and outages are fetched separately, so one failing keeps the other', async () => {
  const env = { THREATS: memKV(), RADAR_TOKEN: 'secret-token' };
  const real = globalThis.fetch; const auth = [];
  globalThis.fetch = async (url, init) => {
    const u = new URL(url);
    if (u.hostname !== 'api.cloudflare.com') return new Response(head, { status: 200 });
    auth.push(init.headers.Authorization);
    if (u.pathname.includes('/attacks/')) return new Response('nope', { status: 403 });
    return Response.json({ success: true, result: { annotations: [{ startDate: '2026-12-12T20:00:00Z', endDate: null, locations: ['IQ'], locationsDetails: [{ code: 'IQ', name: 'Iraq' }] }] } });
  };
  try {
    const snap = await refresh(env);
    assert.equal(snap.outages.length, 1);
    assert.ok(snap.outagesAt);
    assert.equal(snap.radar, null);
    assert.match(snap.problems.radar, /HTTP 403/);
    assert.ok(!JSON.stringify(snap).includes('secret-token')); // the token never lands in the snapshot
    assert.ok(auth.every((a) => a === 'Bearer secret-token'));
  } finally { globalThis.fetch = real; }
});
