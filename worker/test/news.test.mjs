// Run with: node --test worker/test/news.test.mjs
// Feeds here are made up, so no publisher's articles are copied into the repo.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseFeed, rankNews, buildStories, pickTop, pickFeed, countriesIn, topicsOf, NEWS_SOURCES } from '../news.js';
import { refreshNews } from '../index.js';

const src = (id) => NEWS_SOURCES.find((s) => s.id === id);
const NOW = Date.parse('2026-11-22T12:00:00Z');
const ago = (h) => new Date(NOW - h * 3600e3).toUTCString();
const rss = (items) => '<?xml version="1.0"?><rss><channel>' + items.map((i) =>
  `<item><title><![CDATA[${i.t}]]></title><link>${i.l}</link><pubDate>${i.d}</pubDate><description><![CDATA[${i.x || ''}]]></description></item>`).join('') + '</channel></rss>';

test('reads title, link, date and CVEs; decodes entities', () => {
  const items = parseFeed(rss([{ t: 'Attackers&#8217; exploit CVE-2026-1111 &amp; more', l: 'https://www.darkreading.com/news/a', d: ago(1), x: 'Also CVE-2026-2222.' }]), src('darkreading'));
  assert.equal(items.length, 1);
  assert.equal(items[0].title, 'Attackers’ exploit CVE-2026-1111 & more');
  assert.deepEqual(items[0].cves, ['CVE-2026-1111', 'CVE-2026-2222']);
  assert.equal(items[0].exploited, true);
});

test('drops links that leave the outlet, non-https links and script in titles', () => {
  const items = parseFeed(rss([
    { t: 'Fine', l: 'https://www.darkreading.com/news/ok', d: ago(1) },
    { t: 'Elsewhere', l: 'https://evil.example/news', d: ago(1) },
    { t: 'Plain http', l: 'http://www.darkreading.com/news/x', d: ago(1) },
    { t: 'javascript', l: 'javascript:alert(1)', d: ago(1) },
    { t: '<script>alert(1)</script>Tagged', l: 'https://www.darkreading.com/news/t', d: ago(1) },
  ]), src('darkreading'));
  // Tags are stripped; what's left is plain text, and the page only ever writes it with textContent.
  assert.deepEqual(items.map((i) => i.title), ['Fine', 'alert(1) Tagged']);
});

test('the same story from several outlets is one story, and ranks first', () => {
  const b = parseFeed(rss([
    { t: 'Acme VPN zero-day exploited to breach corporate networks', l: 'https://www.darkreading.com/news/acme', d: ago(5) },
    { t: 'Small blog redesign announced', l: 'https://www.darkreading.com/news/blog', d: ago(1) },
  ]), src('darkreading'));
  const r = parseFeed(rss([{ t: 'Acme VPN zero-day under active exploitation, networks breached', l: 'https://therecord.media/acme', d: ago(3) }]), src('record'));
  const s = parseFeed(rss([{ t: 'Hackers exploit Acme VPN zero-day to breach networks', l: 'https://www.securityweek.com/acme', d: ago(2) }]), src('secweek'));
  const top = rankNews([...b, ...r, ...s], [], NOW);
  assert.equal(top[0].outlets.length, 3);
  assert.equal(top[0].title, 'Acme VPN zero-day exploited to breach corporate networks'); // first report leads
  assert.equal(top[0].exploited, true);
});

test('a CVE in the CISA exploited list and an official source lift a story', () => {
  const a = parseFeed(rss([{ t: 'Patch now: Foo Server flaw CVE-2026-5555', l: 'https://www.darkreading.com/news/foo', d: ago(10) }]), src('darkreading'));
  const n = parseFeed(rss([{ t: 'NCSC guidance for schools', l: 'https://www.ncsc.gov.uk/news/schools', d: ago(20) }]), src('ncsc'));
  const o = parseFeed(rss([{ t: 'Ordinary industry funding round', l: 'https://therecord.media/funding', d: ago(1) }]), src('record'));
  const top = rankNews([...a, ...n, ...o], ['CVE-2026-5555'], NOW);
  assert.deepEqual(top[0].inKev, ['CVE-2026-5555']);
  assert.equal(top[1].official, true);
  assert.equal(top[2].title, 'Ordinary industry funding round');
});

test('keeps to the last 72 hours when there is enough news, and ignores future dates', () => {
  const items = parseFeed(rss([
    ...[1, 2, 3, 4, 5].map((h) => ({ t: 'Recent story number ' + h + ' alpha', l: 'https://therecord.media/r' + h, d: ago(h * 5) })),
    { t: 'Very old story', l: 'https://therecord.media/old', d: ago(200) },
    { t: 'From the future', l: 'https://therecord.media/future', d: ago(-48) },
  ]), src('record'));
  const top = rankNews(items, [], NOW);
  assert.equal(top.length, 5);
  assert.ok(top.every((s) => s.title.startsWith('Recent story')));
});

function memKV() {
  const m = new Map();
  return { async get(k, t) { const v = m.get(k); return v == null ? null : t === 'json' ? JSON.parse(v) : v; }, async put(k, v) { m.set(k, v); } };
}

test('news refresh: one outlet down is noted, the rest still show', async () => {
  const env = { THREATS: memKV() };
  await env.THREATS.put('threats', JSON.stringify({ generated: 'x', kev: { latest: [{ cve: 'CVE-2026-5555' }] }, problems: {} }));
  const real = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const host = new URL(url).hostname;
    if (host === 'krebsonsecurity.com') return new Response('blocked', { status: 403 });
    const s = NEWS_SOURCES.find((x) => new URL(x.url).hostname === host);
    return new Response(rss([{ t: s.name + ' story about CVE-2026-5555 exploited', l: 'https://' + s.hosts[0] + '/news/a', d: new Date(Date.parse('2026-12-14T09:00:00Z')).toUTCString() }]), { status: 200 });
  };
  try {
    const at15 = Date.parse('2026-12-14T09:15:00Z'), at45 = Date.parse('2026-12-14T09:45:00Z');
    const first = await refreshNews(env, at15);
    const half = first.news.sources.filter((s) => s.ok).length;
    assert.ok(half >= 4 && half <= 6, 'one half of the sources at :15');
    const snap = await refreshNews(env, at45);
    assert.equal(snap.news.sources.filter((s) => s.ok).length, NEWS_SOURCES.length - 1); // both halves now, minus Krebs
    assert.ok(snap.news.top.length >= 1);
    assert.ok(snap.news.top[0].inKev.includes('CVE-2026-5555'));
    assert.equal(snap.news.top[0].outlets.length, NEWS_SOURCES.length - 1); // same CVE: one story, ten outlets
    assert.equal(snap.news.top[0].check, 'official');
    assert.equal(snap.news.feed.length, 1);
    assert.match(snap.problems.news, /Krebs on Security: HTTP 403/);
    assert.equal(snap.news.sources.find((s) => s.id === 'krebs').ok, false);
    assert.equal(snap.kev.latest[0].cve, 'CVE-2026-5555'); // the rest of the snapshot is kept
    // Four hours on, every source down: old stories aren't reused, the failure
    // is reported, and the last good list stays with its own time.
    globalThis.fetch = async () => new Response('down', { status: 503 });
    const later = await refreshNews(env, Date.parse('2026-12-14T13:45:00Z'));
    assert.match(later.problems.news, /HTTP 503/);
    assert.equal(later.newsAt, snap.newsAt);
  } finally { globalThis.fetch = real; }
});

const atom = (entries) => '<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom">' + entries.map((e) =>
  `<entry><title type="html">${e.t}</title><link rel="alternate" type="text/html" href="${e.l}"/><updated>${e.d}</updated><summary type="html">${e.x || ''}</summary></entry>`).join('') + '</feed>';

test('reads Atom feeds too, and strips escaped HTML from titles', () => {
  const items = parseFeed(atom([{ t: '&lt;b&gt;Ransomware&lt;/b&gt; gang hits UK council', l: 'https://www.theregister.com/2026/12/12/council/', d: new Date(NOW - 3600e3).toISOString() }]), src('register'));
  assert.equal(items.length, 1);
  assert.equal(items[0].title, 'Ransomware gang hits UK council');
  assert.equal(items[0].link, 'https://www.theregister.com/2026/12/12/council/');
  assert.deepEqual(items[0].places, ['GB']);
  assert.ok(items[0].topics.includes('ransomware'));
});

test('finds countries named in a headline, and leaves out look-alikes', () => {
  assert.deepEqual(countriesIn('Chinese hackers target NHS supplier in Northern Ireland'), ['CN', 'GB']);
  assert.deepEqual(countriesIn('North Korean IT workers infiltrate US firms'), ['KP', 'US']);
  assert.deepEqual(countriesIn('Let us patch the Indiana and Georgia election systems'), []);
  assert.deepEqual(countriesIn('Scam compounds in Cambodia and Myanmar'), ['KH', 'MM']);
  // CISA flags flaws used everywhere: naming it doesn't place a story in the US.
  assert.deepEqual(countriesIn('Mitel details eight exploited MiCollab flaws as CISA sounds alarm'), []);
  assert.deepEqual(countriesIn('FBI and CISA warn of Russian attacks on energy firms'), ['US', 'RU']);
  assert.deepEqual(countriesIn('South African bank warns customers'), ['ZA']);
});

test('tags topics with plain word rules', () => {
  assert.deepEqual(topicsOf('AI-written phishing hits banks'), ['scam', 'ai']);
  assert.deepEqual(topicsOf('Patch now: zero-day in VPN appliances'), ['vuln']);
  assert.ok(topicsOf('Police arrest suspects behind ransomware gang').includes('law'));
  assert.ok(!topicsOf('A detailed explanation of the email chain').includes('ai')); // "email" is not "AI"
});

test('labels each story: official, corroborated or single source', () => {
  const n = parseFeed(rss([{ t: 'NCSC warns of attacks on edge devices', l: 'https://www.ncsc.gov.uk/news/edge', d: ago(2) }]), src('ncsc'));
  const g = parseFeed(rss([{ t: 'Updated guidance on passwords', l: 'https://www.ncsc.gov.uk/guidance/passwords', d: ago(2) }]), src('ncsc'));
  const a = parseFeed(rss([{ t: 'Acme router flaw exploited in botnet attacks', l: 'https://therecord.media/acme', d: ago(3) }]), src('record'));
  const b = parseFeed(rss([{ t: 'Botnet exploits Acme router flaw in attacks', l: 'https://www.securityweek.com/acme', d: ago(2) }]), src('secweek'));
  const c = parseFeed(rss([{ t: 'Startup raises funding for email tool', l: 'https://www.helpnetsecurity.com/x', d: ago(1) }]), src('helpnet'));
  const all = buildStories([...n, ...g, ...a, ...b, ...c], [], NOW);
  const by = (t) => all.find((s) => s.title.startsWith(t));
  assert.equal(by('NCSC warns').check, 'official');
  assert.equal(by('Updated guidance').check, 'single'); // guidance is listed, but isn't news
  assert.equal(by('Acme router').check, 'corroborated');
  assert.equal(by('Startup').check, 'single');
  assert.ok(by('NCSC warns').topics.includes('uk'));
});

test('no single outlet fills more than two of the top five', () => {
  const t = parseFeed(rss([1, 2, 3, 4, 5].map((h) => ({ t: 'Zero-day exploited in product ' + 'abcde'[h - 1] + 'lpha ransomware breach', l: 'https://thehackernews.com/' + h, d: ago(h) }))), src('thn'));
  const r = parseFeed(rss([{ t: 'Parliament debates encryption bill', l: 'https://therecord.media/1', d: ago(30) }]), src('record'));
  const k = parseFeed(rss([{ t: 'Retailer settles lawsuit over cookies', l: 'https://krebsonsecurity.com/2', d: ago(40) }]), src('krebs'));
  const top = rankNews([...t, ...r, ...k], [], NOW);
  assert.equal(top.length, 5);
  assert.equal(top.slice(0, 4).filter((s) => s.source === 'thn').length, 2);
  assert.deepEqual(top.slice(2, 4).map((s) => s.source).sort(), ['krebs', 'record']);
});

test("skips CISA's KEV notices and caps ICS advisories in the list", () => {
  const items = parseFeed(rss([
    { t: 'CISA Adds Two Known Exploited Vulnerabilities to Catalog', l: 'https://www.cisa.gov/news-events/alerts/2026/12/11/cisa-adds-two', d: ago(1) },
    ...[1, 2, 3, 4, 5].map((i) => ({ t: 'Vendor' + i + ' Controller ' + i + 'x', l: 'https://www.cisa.gov/news-events/ics-advisories/icsa-26-345-0' + i, d: ago(i) })),
    { t: 'Joint advisory on a state-sponsored campaign', l: 'https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-345a', d: ago(6) },
  ]), src('cisa'));
  assert.ok(!items.some((i) => /Adds Two/.test(i.title)));
  const feed = pickFeed(buildStories(items, [], NOW));
  assert.equal(feed.filter((s) => s.kind === 'ics').length, 3);
  assert.equal(feed.find((s) => s.kind === 'advisory').check, 'official');
  assert.ok(!('score' in feed[0]));
});
