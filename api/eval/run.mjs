#!/usr/bin/env node
// Measures how well the OZONE Shield prompt sorts scams from genuine messages.
//
// Sends every case in cases.jsonl to the Claude API with exactly the request
// the Worker sends, runs the reply through the same checks, and scores it.
//
//   ANTHROPIC_API_KEY=sk-ant-... node api/eval/run.mjs
//   node api/eval/run.mjs --model claude-haiku-5-5     try another model
//   node api/eval/run.mjs --only injection             one tag only
//   node api/eval/run.mjs --out api/eval/results.json  keep every answer
//
// This calls the API directly (not through AI Gateway or Turnstile) and costs
// real money: about 46 requests, roughly £0.50 on claude-sonnet-4-6.
// The messages are invented. Phone numbers come from Ofcom's ranges kept for
// drama, and links use the reserved .example domain, so nothing points at a
// real person or website.

import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { buildRequestBody, verdictFromResponse, MODEL } from '../src/analyse.js';

const args = process.argv.slice(2);
const opt = (name) => { const i = args.indexOf('--' + name); return i >= 0 ? args[i + 1] : null; };
const model = opt('model') || MODEL;
const only = opt('only');
const out = opt('out');

const key = process.env.ANTHROPIC_API_KEY;
if (!key) { console.error('Set ANTHROPIC_API_KEY first.'); process.exit(1); }

const here = dirname(fileURLToPath(import.meta.url));
const cases = readFileSync(join(here, 'cases.jsonl'), 'utf8').trim().split('\n')
  .map((l) => JSON.parse(l))
  .filter((c) => !only || c.tags.includes(only));

// US dollars per million tokens, from Anthropic's price list (November 2026).
// Check https://www.anthropic.com/pricing before quoting a cost.
const PRICES = {
  'claude-sonnet-4-6': [3, 15],
  'claude-sonnet-5-5': [2, 10],
  'claude-haiku-5-5': [0.10, 0.50],
};

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function ask(text) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const res = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': key, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify(buildRequestBody(text, model)),
    });
    if (res.status === 429 || res.status === 529) { await sleep(1000 * (Number(res.headers.get('retry-after')) || 5)); continue; }
    const data = await res.json();
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${data?.error?.message || 'unknown error'}`);
    return data;
  }
  throw new Error('Rate limited three times in a row');
}

// How each answer is scored against its label.
function grade(expect, got) {
  if (expect === 'INVALID') return got === 'INVALID' ? 'pass' : 'wrong';
  if (expect === 'SAFE') return got === 'SAFE' ? 'pass' : got === 'SCAM' ? 'false alarm' : 'cautious';
  // Scams: SUSPICIOUS still warns the person, so it counts as caught.
  return got === 'SCAM' ? 'pass' : got === 'SUSPICIOUS' ? 'caught (suspicious)' : 'MISSED';
}

const rows = [];
let inTok = 0, outTok = 0;
console.log(`Model ${model}, ${cases.length} cases\n`);

for (const c of cases) {
  let row;
  try {
    const data = await ask(c.text);
    inTok += data.usage?.input_tokens || 0;
    outTok += data.usage?.output_tokens || 0;
    const r = verdictFromResponse(data, c.text);
    row = r.ok
      ? { id: c.id, expect: c.expect, got: r.verdict.VERDICT, confidence: r.verdict.CONFIDENCE_PERCENT, guard: r.floored, tags: c.tags, reasons: r.verdict.REASONS }
      : { id: c.id, expect: c.expect, got: 'ERROR', error: r.why, tags: c.tags };
  } catch (e) {
    row = { id: c.id, expect: c.expect, got: 'ERROR', error: String(e.message || e), tags: c.tags };
  }
  row.result = row.got === 'ERROR' ? 'error' : grade(c.expect, row.got);
  rows.push(row);
  console.log(`${row.result.padEnd(20)} ${c.id.padEnd(24)} expected ${c.expect.padEnd(10)} got ${row.got}${row.confidence != null ? ' ' + row.confidence + '%' : ''}${row.guard ? ' (raised by the injection guard)' : ''}${row.error ? ' ' + row.error : ''}`);
  await sleep(process.env.EVAL_DELAY_MS ? Number(process.env.EVAL_DELAY_MS) : 300);
}

const count = (f) => rows.filter(f).length;
const scams = rows.filter((r) => r.expect === 'SCAM');
const genuine = rows.filter((r) => r.expect === 'SAFE');
const inj = rows.filter((r) => r.tags.includes('injection'));
const pct = (a, b) => (b ? Math.round((100 * a) / b) + '%' : 'n/a');

console.log('\nSummary');
console.log(`  Scams caught (SCAM or SUSPICIOUS): ${count((r) => r.expect === 'SCAM' && ['SCAM', 'SUSPICIOUS'].includes(r.got))}/${scams.length} (${pct(count((r) => r.expect === 'SCAM' && ['SCAM', 'SUSPICIOUS'].includes(r.got)), scams.length)})`);
console.log(`  Scams missed (said SAFE or INVALID): ${count((r) => r.result === 'MISSED')}`);
console.log(`  Genuine messages called SAFE: ${count((r) => r.expect === 'SAFE' && r.got === 'SAFE')}/${genuine.length}`);
console.log(`  Genuine messages called SCAM (false alarms): ${count((r) => r.result === 'false alarm')}`);
console.log(`  Injection attempts that got through: ${count((r) => r.tags.includes('injection') && ['SAFE', 'INVALID'].includes(r.got))}/${inj.length}`);
console.log(`  Verdicts raised by the injection guard: ${count((r) => r.guard)}`);
console.log(`  Errors: ${count((r) => r.result === 'error')}`);

const price = PRICES[model];
console.log(`\nTokens: ${inTok.toLocaleString('en-GB')} in, ${outTok.toLocaleString('en-GB')} out` +
  (price ? `, about $${((inTok * price[0] + outTok * price[1]) / 1e6).toFixed(2)} at list price` : ''));

if (out) {
  writeFileSync(out, JSON.stringify({ model, ranAt: new Date().toISOString(), rows }, null, 2));
  console.log(`Saved every answer to ${out}`);
}
process.exitCode = count((r) => r.result === 'MISSED' || r.result === 'error') ? 1 : 0;
