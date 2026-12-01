// Run with: node --test worker/test/stats.test.mjs
// A made-up catalogue in the same layout as CISA's (newest first).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { kevStats } from '../index.js';

const NOW = Date.parse('2026-12-01T10:00:00Z');
const day = (n) => new Date(Date.parse('2026-12-01T00:00:00Z') - n * 864e5).toISOString().slice(0, 10);
const entry = (vendor, ageDays, ransom) => JSON.stringify({
  cveID: 'CVE-2026-' + (10000 + ageDays), vendorProject: vendor, product: 'X', vulnerabilityName: 'Y',
  dateAdded: day(ageDays), shortDescription: 'Z', requiredAction: 'Patch', dueDate: day(ageDays - 21),
  knownRansomwareCampaignUse: ransom ? 'Known' : 'Unknown', notes: '', cwes: [],
});
const catalogue = (rows, cut) => {
  const s = '{"title":"t","catalogVersion":"2026.12.01","count":' + rows.length + ',"vulnerabilities":[' + rows.join(',') + ']}';
  return cut ? s.slice(0, cut) : s;
};

test('counts the last 7 and 30 days, the 30 before, and ransomware links', () => {
  const rows = [entry('Acme', 0, true), entry('Acme', 6, false), entry('Bolt', 7, false), entry('Cove', 29, true), entry('Dart', 30, false), entry('Echo', 59, false), entry('Fern', 95, false)];
  const s = kevStats(catalogue(rows), NOW);
  assert.equal(s.added7, 2);       // ages 0 and 6
  assert.equal(s.added30, 4);      // ages 0, 6, 7, 29
  assert.equal(s.prev30, 2);       // ages 30 and 59
  assert.equal(s.ransomware30, 2);
  assert.equal(s.asOf, '2026-12-01');
});

test('13 weekly counts, oldest first, ending today', () => {
  const rows = [entry('A', 0), entry('A', 3), entry('A', 8), entry('A', 90), entry('A', 100)];
  const s = kevStats(catalogue(rows), NOW);
  assert.equal(s.weeks.length, 13);
  assert.equal(s.weeks[12].end, '2026-12-01');
  assert.equal(s.weeks[12].start, '2026-11-25');
  assert.equal(s.weeks[12].count, 2);
  assert.equal(s.weeks[11].count, 1);
  assert.equal(s.weeks[0].count, 1);   // age 90 falls in the oldest week (84–90)
});

test('weeks the file did not reach are null, never zero', () => {
  const rows = [entry('A', 0), entry('A', 20)];
  const s = kevStats(catalogue(rows), NOW);
  assert.equal(s.coverDays, 21);
  assert.equal(s.weeks[12].count, 1);
  assert.equal(s.weeks[10].count, 1);  // days 14–20 fully covered
  assert.equal(s.weeks[9].count, null); // days 21–27 not reached
  assert.equal(s.prev30, null);
});

test('top vendors: most first, ties alphabetical, at most 6', () => {
  const rows = ['Zeta', 'Zeta', 'Alpha', 'Alpha', 'Beta', 'C1', 'C2', 'C3', 'C4', 'C5'].map((v, i) => entry(v, i));
  const s = kevStats(catalogue(rows), NOW);
  assert.deepEqual(s.vendors30.map((v) => v.name), ['Alpha', 'Zeta', 'Beta', 'C1', 'C2', 'C3']);
  assert.equal(s.vendorCount30, 8);
});

test('ignores a cut-off last entry and dates in the future; unescapes vendor names', () => {
  const rows = [entry('Future Co', -5), entry('Quote "Inc"', 1), entry('Cut Off', 2)];
  const src = catalogue(rows);
  const s = kevStats(src.slice(0, src.lastIndexOf('knownRansomwareCampaignUse') - 5), NOW);
  assert.equal(s.added30, 1);
  assert.equal(s.vendors30[0].name, 'Quote "Inc"');
});

test('returns null when nothing could be read', () => {
  assert.equal(kevStats('not json at all', NOW), null);
});
