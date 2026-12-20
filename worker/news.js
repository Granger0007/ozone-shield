/* Threat Watch news: what's happening in cyber security, for an analyst.
 *
 * Headlines come from the RSS and Atom feeds of two government agencies and
 * a set of established security newsrooms. We never rewrite a headline or
 * copy article text: each story is its original headline and a link to the
 * publisher.
 *
 * Every story carries a check anyone can repeat:
 *   official      published by the UK's NCSC or the US CISA
 *   corroborated  reported independently by two or more newsrooms
 *   single        one outlet so far: treat with care
 * and, separately, any CVE it names that's in CISA's Known Exploited
 * Vulnerabilities catalogue.
 *
 * "Top" is worked out from those signals, not from our opinion:
 *   - corroboration: how many independent outlets report the same story
 *   - an official source
 *   - a CVE that's in the CISA Known Exploited Vulnerabilities catalogue
 *   - words that mean active harm (exploited, zero-day, ransomware, breach)
 *   - freshness, over the last 72 hours
 * and no single outlet can fill more than two of the five places.
 *
 * Feeds are read like the KEV file: stream the start of the feed (newest
 * items come first) and stop, so the refresh stays within the free plan's
 * CPU. Links are only kept if they point at the outlet's own website.
 */

// Feed addresses checked against each publisher's own feed page or listing,
// December 2026. Order doesn't matter for ranking.
export const NEWS_SOURCES = [
  // Government agencies
  { id: 'ncsc', name: 'NCSC', url: 'https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml', hosts: ['www.ncsc.gov.uk'], official: true, home: 'GB' },
  { id: 'cisa', name: 'CISA', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml', hosts: ['www.cisa.gov'], official: true, home: 'US', bytes: 64 * 1024 },
  // Newsrooms with their own reporters
  { id: 'record', name: 'The Record', url: 'https://therecord.media/feed', hosts: ['therecord.media'] },
  { id: 'secweek', name: 'SecurityWeek', url: 'https://www.securityweek.com/feed/', hosts: ['www.securityweek.com'] },
  { id: 'krebs', name: 'Krebs on Security', url: 'https://krebsonsecurity.com/feed/', hosts: ['krebsonsecurity.com'] },
  { id: 'register', name: 'The Register', url: 'https://www.theregister.com/security/headlines.atom', hosts: ['www.theregister.com'] },
  { id: 'infosec', name: 'Infosecurity Magazine', url: 'https://www.infosecurity-magazine.com/rss/news/', hosts: ['www.infosecurity-magazine.com'] },
  { id: 'darkreading', name: 'Dark Reading', url: 'https://www.darkreading.com/rss.xml', hosts: ['www.darkreading.com'] },
  { id: 'cyberscoop', name: 'CyberScoop', url: 'https://cyberscoop.com/feed/', hosts: ['cyberscoop.com'] },
  { id: 'helpnet', name: 'Help Net Security', url: 'https://www.helpnetsecurity.com/feed/', hosts: ['www.helpnetsecurity.com'] },
  { id: 'thn', name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', hosts: ['thehackernews.com'] },
];

const FEED_BYTES = 28 * 1024;
const PER_SOURCE = 8;
const WINDOW_H = 72;
const TOP = 5;
const TOP_PER_SOURCE = 2;
const FEED_MAX = 40;
const ICS_MAX = 3;

/* ---------- reading a feed ---------- */
const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#8216': '‘', '#8217': '’', '#8220': '“', '#8221': '”', '#8211': '–', '#8212': '—', '#038': '&', '#039': "'", '#8230': '…' };
function decode(s) {
  return s.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (m, e) => {
    const k = e.toLowerCase();
    if (ENTITIES[k] !== undefined) return ENTITIES[k];
    const n = k[0] === '#' ? (k[1] === 'x' ? parseInt(k.slice(2), 16) : parseInt(k.slice(1), 10)) : NaN;
    return Number.isFinite(n) && n > 31 && n < 0x10ffff ? String.fromCodePoint(n) : ' ';
  });
}
function clean(s, max) {
  if (typeof s !== 'string') return '';
  s = s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1').replace(/<[^>]*>/g, ' ');
  // Some feeds escape their HTML, so strip again once the entities are decoded.
  s = decode(s).replace(/<[^>]*>/g, ' ').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim();
  return max ? s.slice(0, max) : s;
}
const TAGS = {};
['title', 'link', 'pubDate', 'description', 'published', 'updated', 'summary'].forEach((n) => { TAGS[n] = new RegExp('<' + n + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + n + '>', 'i'); });
const tag = (item, name) => { const m = TAGS[name].exec(item); return m ? m[1] : ''; };
// Atom gives the link as an attribute: <link rel="alternate" href="...">
function atomLink(entry) {
  const links = entry.match(/<link\b[^>]*>/gi) || [];
  for (const l of links) {
    const rel = /\brel=["']([^"']+)["']/i.exec(l);
    const href = /\bhref=["']([^"']+)["']/i.exec(l);
    if (href && (!rel || rel[1] === 'alternate')) return decode(href[1]);
  }
  return '';
}

/* ---------- what a story is about ---------- */
// Countries named in a headline, for the globe. Only clear, capitalised
// names: words that are also common names or US states (Georgia, Jordan,
// Chad, Jersey) are left out on purpose. Longer names are tried first, so
// "Northern Ireland" wins over "Ireland" and "South Africa" over "Africa".
const PLACES = {
  GB: ['United Kingdom', 'UK', 'U.K.', 'Britain', 'British', 'England', 'Scotland', 'Scottish', 'Wales', 'Welsh', 'Northern Ireland', 'London', 'NHS', 'HMRC', 'Ofcom', 'National Crime Agency', 'Action Fraud', 'Report Fraud', 'Met Police'],
  // CISA is left out on purpose: it comments on flaws everywhere, so "as CISA
  // sounds the alarm" says nothing about where an attack happened.
  US: ['United States', 'US', 'U.S.', 'FBI', 'NSA', 'Pentagon', 'Washington', 'Justice Department', 'DOJ', 'White House', 'Congress'],
  RU: ['Russia', 'Russian', 'Kremlin', 'Moscow'],
  CN: ['China', 'Chinese', 'Beijing', 'PRC'],
  KP: ['North Korea', 'North Korean', 'DPRK', 'Pyongyang'],
  KR: ['South Korea', 'South Korean', 'Seoul'],
  IR: ['Iran', 'Iranian', 'Tehran'],
  IL: ['Israel', 'Israeli'],
  UA: ['Ukraine', 'Ukrainian', 'Kyiv'],
  BY: ['Belarus', 'Belarusian'],
  IN: ['India', 'Indian', 'Delhi', 'Mumbai', 'Bengaluru'],
  PK: ['Pakistan', 'Pakistani'],
  BD: ['Bangladesh'], LK: ['Sri Lanka'], NP: ['Nepal'], AF: ['Afghanistan'],
  JP: ['Japan', 'Japanese', 'Tokyo'],
  TW: ['Taiwan', 'Taiwanese'],
  HK: ['Hong Kong'],
  SG: ['Singapore'], MY: ['Malaysia', 'Malaysian'], ID: ['Indonesia', 'Indonesian'],
  PH: ['Philippines', 'Filipino'], VN: ['Vietnam', 'Vietnamese'], TH: ['Thailand', 'Thai'],
  KH: ['Cambodia', 'Cambodian'], MM: ['Myanmar'], LA: ['Laos'],
  AU: ['Australia', 'Australian'], NZ: ['New Zealand'],
  CA: ['Canada', 'Canadian'], MX: ['Mexico', 'Mexican'], BR: ['Brazil', 'Brazilian'],
  AR: ['Argentina'], CO: ['Colombia'], CL: ['Chile'], PE: ['Peru'],
  DE: ['Germany', 'German'], FR: ['France', 'French'], ES: ['Spain', 'Spanish'], IT: ['Italy', 'Italian'],
  NL: ['Netherlands', 'Dutch'], BE: ['Belgium', 'Belgian'], CH: ['Switzerland', 'Swiss'], AT: ['Austria', 'Austrian'],
  SE: ['Sweden', 'Swedish'], NO: ['Norway', 'Norwegian'], DK: ['Denmark', 'Danish'], FI: ['Finland', 'Finnish'],
  PL: ['Poland'], CZ: ['Czech'], RO: ['Romania', 'Romanian'], HU: ['Hungary', 'Hungarian'], GR: ['Greece', 'Greek'],
  PT: ['Portugal', 'Portuguese'], IE: ['Ireland', 'Irish'], EE: ['Estonia', 'Estonian'], LV: ['Latvia', 'Latvian'],
  LT: ['Lithuania', 'Lithuanian'], MD: ['Moldova'], RS: ['Serbia', 'Serbian'], BG: ['Bulgaria', 'Bulgarian'], HR: ['Croatia', 'Croatian'],
  TR: ['Türkiye', 'Turkish'], SA: ['Saudi'], AE: ['UAE', 'United Arab Emirates', 'Dubai'], QA: ['Qatar'],
  EG: ['Egypt', 'Egyptian'], NG: ['Nigeria', 'Nigerian'], ZA: ['South Africa', 'South African'], KE: ['Kenya', 'Kenyan'],
  MA: ['Morocco'], ET: ['Ethiopia'], SY: ['Syria', 'Syrian'], IQ: ['Iraq', 'Iraqi'], LB: ['Lebanon'], YE: ['Yemen'],
};
const PLACE_OF = new Map();
const FIRST_WORDS = new Set(); // first words of multi-word names, so most words need one lookup
Object.keys(PLACES).forEach((cc) => PLACES[cc].forEach((w) => {
  PLACE_OF.set(w, cc);
  if (w.includes(' ')) FIRST_WORDS.add(w.split(' ')[0]);
}));
// Words, kept with their capitals: "US" the country, not "us"; "Chinese", not "chinese".
const tokens = (t) => (String(t).match(/[A-Za-z0-9\u00C0-\u024F][A-Za-z0-9\u00C0-\u024F.'’-]*/g) || []);
const bare = (w) => (w ? w.replace(/['’]s$/, '').replace(/[,'’-]+$/, '') : w);

export function countriesIn(title) {
  const w = tokens(title).map(bare);
  const out = [];
  for (let i = 0; i < w.length && out.length < 3; i++) {
    let cc = null, used = 1;
    if (FIRST_WORDS.has(w[i])) {
      const two = w[i] + ' ' + w[i + 1], three = two + ' ' + w[i + 2];
      if (PLACE_OF.has(three)) { cc = PLACE_OF.get(three); used = 3; }
      else if (PLACE_OF.has(two)) { cc = PLACE_OF.get(two); used = 2; }
    }
    if (!cc) cc = PLACE_OF.get(w[i]) || PLACE_OF.get(w[i].replace(/\.$/, '')) || null;
    if (cc && !out.includes(cc)) out.push(cc);
    i += used - 1;
  }
  return out;
}

// Topics for the filters on the page: plain word lists, easy to check.
const TOPIC_WORDS = {
  ransomware: 'ransomware extortion extorted extorts',
  breach: 'breach breaches breached leak leaks leaked stolen exposed hacked',
  vuln: 'vulnerability vulnerabilities flaw flaws patch patches patched zero-day 0-day bug bugs',
  scam: 'scam scams scammers fraud fraudsters fraudulent phishing smishing vishing impersonation impersonating impersonate',
  state: 'state-sponsored state-backed state-linked nation-state espionage apt china-linked russia-linked iran-linked china-nexus china-backed russia-backed',
  ai: 'llm llms deepfake deepfakes chatbot chatbots agentic genai',
  law: 'arrest arrested arrests charged sentenced extradited sanction sanctions sanctioned indicted indictment takedown takedowns seized guilty legislation regulator regulators regulation fined fines',
};
const TOPIC_OF = new Map();
Object.keys(TOPIC_WORDS).forEach((k) => TOPIC_WORDS[k].split(' ').forEach((w) => TOPIC_OF.set(w, k)));
const TOPIC_ORDER = Object.keys(TOPIC_WORDS);
export function topicsOf(text) {
  const found = new Set();
  for (const w of String(text).toLowerCase().match(/[a-z0-9][a-z0-9-]*/g) || []) {
    const k = TOPIC_OF.get(w) || (w.startsWith('apt') && /^apt\d+$/.test(w) ? 'state' : w.startsWith('cve-') ? 'vuln' : null);
    if (k) found.add(k);
  }
  if (/\b(AI|GenAI)\b/.test(text) || /\bartificial intelligence\b/i.test(text)) found.add('ai'); // capitals: not "ai" inside other words
  if (/\bdata (leak|theft|exposure)\b/i.test(text)) found.add('breach');
  if (/\blaw enforcement\b/i.test(text)) found.add('law');
  return TOPIC_ORDER.filter((k) => found.has(k));
}

// What kind of item an agency feed holds, from the link's path.
function kindOf(source, url) {
  const p = url.pathname;
  if (source.id === 'ncsc') { const m = /^\/(news|blog-post|report|guidance|collection|information)\//.exec(p); return m ? (m[1] === 'blog-post' ? 'blog' : m[1]) : 'other'; }
  if (source.id === 'cisa') {
    if (/\/ics-(medical-)?advisories\//.test(p)) return 'ics';
    if (/\/cybersecurity-advisories\//.test(p)) return 'advisory';
    if (/\/alerts\//.test(p)) return 'alert';
    return 'other';
  }
  return 'news';
}
// Agency items that count as news. Guidance updates and routine ICS
// advisories are listed, but don't get the "official" lift in the ranking.
const OFFICIAL_KINDS = new Set(['news', 'report', 'blog', 'advisory', 'alert']);
// CISA posts one of these for every KEV addition; the KEV panel covers them.
const KEV_NOTICE = /\badds?\b.*\bknown exploited vulnerabilit/i;

export function parseFeed(xml, source) {
  const out = [];
  let blocks = xml.match(/<item\b[\s\S]*?<\/item>/gi);
  const atom = !blocks || !blocks.length;
  if (atom) blocks = xml.match(/<entry\b[\s\S]*?<\/entry>/gi) || [];
  for (const it of blocks) {
    if (out.length >= PER_SOURCE) break;
    const title = clean(tag(it, 'title'), 180);
    const link = atom ? atomLink(it) : clean(tag(it, 'link'), 400);
    const when = new Date(clean(atom ? (tag(it, 'published') || tag(it, 'updated')) : tag(it, 'pubDate'), 60));
    let url;
    try { url = new URL(link.trim()); } catch { continue; }
    if (url.protocol !== 'https:' || !source.hosts.includes(url.hostname)) continue; // only the outlet's own site
    if (!title || isNaN(when)) continue;
    const kind = kindOf(source, url);
    if (source.id === 'cisa' && kind === 'alert' && KEV_NOTICE.test(title)) continue;
    // The summary is only scanned for signals, never stored or shown, so a
    // rough strip of markup is enough (and cheap on CPU).
    const blurb = (atom ? tag(it, 'summary') : tag(it, 'description')).slice(0, 600).replace(/<!\[CDATA\[|\]\]>|<[^>]*>|&lt;[^&]*&gt;/g, ' ');
    const text = title + ' ' + blurb;
    const lead = title + ' ' + blurb.slice(0, 240); // topics come from the headline and the first lines
    out.push({
      title, link: url.href, date: when.toISOString(), source: source.id, kind,
      cves: [...new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map((c) => c.toUpperCase()))].slice(0, 5),
      exploited: /\b(exploit(ed|ing|ation)?|zero-day|0-day|actively|in the wild)\b/i.test(text),
      harm: /\b(ransomware|breach|hack(ed|ers)?|stolen|leak(ed)?|attack)\b/i.test(text),
      places: countriesIn(title),
      topics: topicsOf(lead),
    });
  }
  return out;
}

export async function fetchFeed(source) {
  const res = await fetch(source.url, { headers: { 'User-Agent': 'ozone-shield-threat-watch (+https://ozone-shield.bbaranda055.workers.dev/live/)', Accept: 'application/rss+xml, application/atom+xml, application/xml, text/xml' } });
  if (!res.ok) throw new Error('HTTP ' + res.status);
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  const limit = source.bytes || FEED_BYTES;
  let xml = '';
  try {
    while (xml.length < limit) {
      const { done, value } = await reader.read();
      if (done) break;
      xml += dec.decode(value, { stream: true });
    }
  } catch (e) { if (!xml) throw e; }
  reader.cancel().catch(() => {});
  const items = parseFeed(xml, source);
  if (!items.length) throw new Error('no stories read');
  return items;
}

/* ---------- same story, different outlets ---------- */
const STOP = new Set('about after again against also amid among another back been before being between both could does down during each even every first from have here into just like look made make many more most much must news next only other over says same says should since some still such than that their them then there these they this those through under until very what when where which while will with within without would your year years week weeks report reports new news hackers hacker security cyber attack attacks flaw flaws vulnerability vulnerabilities users user data'.split(' '));
function words(title) {
  return new Set((title.toLowerCase().match(/[a-z0-9][a-z0-9.-]{2,}/g) || []).filter((w) => w.length >= 4 && !STOP.has(w)));
}
function sameStory(a, b) {
  if (a.cves.some((c) => b.cves.includes(c))) return true;
  let shared = 0;
  a.words.forEach((w) => { if (b.words.has(w)) shared++; });
  const union = a.words.size + b.words.size - shared;
  return shared >= 3 || (union > 0 && shared / union >= 0.34);
}
const isOfficial = (i) => !!NEWS_SOURCES.find((x) => x.id === i.source && x.official) && OFFICIAL_KINDS.has(i.kind);

// Group items into stories and score each one. Returns every story in the window.
export function buildStories(items, kevCves, now) {
  const t = now || Date.now();
  items.forEach((i) => { i.ts = Date.parse(i.date); });
  const recent = items.filter((i) => t - i.ts <= WINDOW_H * 3600e3 && i.ts <= t + 3600e3);
  const pool = recent.length >= TOP ? recent : items.filter((i) => t - i.ts <= 7 * 24 * 3600e3 && i.ts <= t + 3600e3);
  pool.forEach((i) => { i.words = words(i.title); });
  pool.sort((a, b) => a.ts - b.ts); // oldest first: the first report leads its story
  const stories = [];
  for (const it of pool) {
    const home = stories.find((s) => s.items.some((x) => x.source !== it.source && sameStory(x, it)));
    if (home) { if (!home.items.some((x) => x.source === it.source)) home.items.push(it); }
    else stories.push({ items: [it] });
  }
  const kev = new Set(kevCves || []);
  return stories.map((s) => {
    const srcs = new Set(s.items.map((i) => i.source));
    const official = s.items.some(isOfficial);
    const cves = [...new Set(s.items.flatMap((i) => i.cves))];
    const inKev = cves.filter((c) => kev.has(c));
    const exploited = s.items.some((i) => i.exploited);
    const harm = s.items.some((i) => i.harm);
    const newest = Math.max(...s.items.map((i) => i.ts));
    const fresh = Math.max(0, 1 - (t - newest) / (WINDOW_H * 3600e3));
    const score = 3 * (srcs.size - 1) + (official ? 3 : 0) + (inKev.length ? 3 : 0) + (exploited ? 2 : 0) + (harm ? 1 : 0) + 2 * fresh;
    const lead = s.items.find(isOfficial) || s.items[0];
    const places = [...new Set(s.items.flatMap((i) => i.places))].slice(0, 3);
    const topics = [...new Set(s.items.flatMap((i) => i.topics))];
    if (exploited && !topics.includes('exploited')) topics.push('exploited');
    if (places.includes('GB') && !topics.includes('uk')) topics.push('uk');
    if (s.items.some((i) => i.source === 'ncsc') && !topics.includes('uk')) topics.push('uk');
    return {
      score: Math.round(score * 100) / 100,
      title: lead.title, link: lead.link, source: lead.source, kind: lead.kind, date: lead.date, latest: new Date(newest).toISOString(),
      outlets: s.items.map((i) => ({ source: i.source, link: i.link })),
      check: official ? 'official' : srcs.size > 1 ? 'corroborated' : 'single',
      official, exploited, cves: cves.slice(0, 4), inKev, places, topics,
    };
  });
}

// The five most important, with no outlet taking more than two places.
export function pickTop(stories) {
  const sorted = stories.slice().sort((a, b) => b.score - a.score || (b.latest < a.latest ? -1 : b.latest > a.latest ? 1 : 0));
  const top = [], per = {};
  for (const s of sorted) {
    if (top.length >= TOP) break;
    if ((per[s.source] || 0) >= TOP_PER_SOURCE) continue;
    per[s.source] = (per[s.source] || 0) + 1;
    top.push(s);
  }
  for (const s of sorted) { // fewer than five outlets reporting: fill up anyway
    if (top.length >= TOP) break;
    if (!top.includes(s)) top.push(s);
  }
  return top;
}

// Everything else, newest first, for the newsroom list and the globe.
export function pickFeed(stories) {
  const out = [];
  let ics = 0;
  for (const s of stories.slice().sort((a, b) => (b.latest < a.latest ? -1 : b.latest > a.latest ? 1 : 0))) {
    if (out.length >= FEED_MAX) break;
    if (s.kind === 'ics' && ++ics > ICS_MAX) continue; // CISA posts these in batches
    const { score, ...rest } = s;
    out.push(rest);
  }
  return out;
}

export function rankNews(items, kevCves, now) { return pickTop(buildStories(items, kevCves, now)); }

/* ---------- fetch the sources, keep going if some fail ---------- */
// Each refresh reads one half of the sources (see refreshNews in index.js)
// and reuses the other half's stories from the last run, so no single run
// has to parse eleven feeds inside the free plan's 10 ms of CPU.
const CACHE_MAX_AGE = 3 * 3600e3;

export async function fetchNews(kevCves, group = NEWS_SOURCES, cache = {}, now = Date.now()) {
  const fetched = await Promise.allSettled(group.map(fetchFeed));
  const at = new Date(now).toISOString();
  const next = {};
  NEWS_SOURCES.forEach((s) => {
    const k = group.indexOf(s);
    if (k >= 0) {
      const r = fetched[k];
      const old = cache[s.id];
      next[s.id] = r.status === 'fulfilled'
        ? { at, ok: true, items: r.value }
        // keep the last good stories for a while, but report the failure
        : { at: old && old.at, ok: false, error: String(r.reason && r.reason.message || r.reason).slice(0, 60), items: (old && old.items) || [] };
    } else if (cache[s.id]) next[s.id] = cache[s.id];
  });
  const items = [], failed = [];
  NEWS_SOURCES.forEach((s) => {
    const c = next[s.id];
    if (!c) return;
    if (!c.ok) failed.push(s.name + ': ' + c.error);
    if (c.items && c.at && now - Date.parse(c.at) <= CACHE_MAX_AGE) items.push(...c.items);
  });
  if (!items.length) throw new Error(failed.join('; ') || 'no stories read');
  const stories = buildStories(items.map((i) => ({ ...i })), kevCves, now);
  return {
    top: pickTop(stories),
    feed: pickFeed(stories),
    sources: NEWS_SOURCES.map((s) => ({ id: s.id, name: s.name, official: !!s.official, ok: !!(next[s.id] && next[s.id].ok) })),
    failed,
    cache: next,
  };
}
