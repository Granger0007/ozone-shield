import { rateLimitKey } from './ratelimit-key.js';
import { verifyTurnstile } from './turnstile.js';
import { buildRequestBody, verdictFromResponse } from './analyse.js';

// The prompt, the output schema and the checks on Claude's reply are in
// analyse.js, shared with the tests and the evaluation script.

// ─── SECURITY CONSTANTS ────────────────────────────────────────────────────────
const MAX_BODY_BYTES    = 16 * 1024;
const MAX_MESSAGE_CHARS = 4000;
const MIN_MESSAGE_CHARS = 10;
const ALLOWED_ORIGINS   = [
  'https://ozone-shield.bbaranda055.workers.dev'
];

// ─── RATE LIMITER — Workers Rate Limiting binding ─────────────────────────────
// 10 requests per minute per client (IPv4 address or IPv6 /64), configured as
// RATE_LIMITER in wrangler.jsonc. Replaces the KV counter, which wrote to KV on
// every request and silently stopped limiting once the free plan's 1,000 daily
// KV writes ran out. Counters are approximate and kept per Cloudflare location.
// Returns 'ok', 'limited' or 'error'.
async function checkRateLimit(ip, limiter) {
  try {
    const { success } = await limiter.limit({ key: rateLimitKey(ip) });
    return success ? 'ok' : 'limited';
  } catch {
    return 'error';
  }
}

// ─── INPUT SANITISER ──────────────────────────────────────────────────────────
function sanitise(input) {
  return input
    .replace(/\0/g, '')
    .replace(/[\x01-\x08\x0B\x0E-\x1F]/g, '')
    .trim();
}

// ─── HEADERS ──────────────────────────────────────────────────────────────────
const SECURITY_HEADERS = {
  'Content-Type'           : 'application/json',
  'X-Content-Type-Options' : 'nosniff',
  'X-Frame-Options'        : 'DENY',
  'Cache-Control'          : 'no-store, no-cache, must-revalidate',
  'Referrer-Policy'        : 'no-referrer',
};

function corsHeaders(origin) {
  return {
    ...SECURITY_HEADERS,
    'Access-Control-Allow-Origin'  : origin,
    'Access-Control-Allow-Methods' : 'POST, OPTIONS',
    'Access-Control-Allow-Headers' : 'Content-Type',
    'Vary'                         : 'Origin',
  };
}

function errResponse(status, message, headers = SECURITY_HEADERS) {
  return new Response(JSON.stringify({ error: message }), { status, headers });
}

// ─── MAIN HANDLER ─────────────────────────────────────────────────────────────
export default {
  async fetch(request, env) {

    const origin = request.headers.get('Origin') || '';

    // CORS preflight
    if (request.method === 'OPTIONS') {
      if (ALLOWED_ORIGINS.includes(origin)) {
        return new Response(null, { status: 204, headers: corsHeaders(origin) });
      }
      return new Response(null, { status: 403 });
    }

    // 1. Method check
    if (request.method !== 'POST') {
      return errResponse(405, 'Method not allowed');
    }

    // 2. CORS origin check
    if (!ALLOWED_ORIGINS.includes(origin)) {
      return errResponse(403, 'Forbidden');
    }

    // From here on the origin is allowed, so errors include CORS headers and
    // the website can show the real message to the user.
    const cors = corsHeaders(origin);

    // 3. Content-Type check
    const contentType = request.headers.get('Content-Type') || '';
    if (!contentType.includes('application/json')) {
      return errResponse(415, 'Unsupported media type', cors);
    }

    // 4. Request size check
    const bodyText = await request.text();
    const bodySize = new TextEncoder().encode(bodyText).length;
    if (bodySize > MAX_BODY_BYTES) {
      return errResponse(413, 'Request too large', cors);
    }

    // 5. Rate limiting per client. CF-Connecting-IP is set by Cloudflare;
    //    X-Forwarded-For is not used because the client controls it.
    const clientIp = request.headers.get('CF-Connecting-IP') || '';
    const limit    = await checkRateLimit(clientIp, env.RATE_LIMITER);
    if (limit === 'limited') {
      return errResponse(429, 'Too many requests. Please wait a minute.', cors);
    }
    if (limit === 'error') {
      // Fail closed: without a working limiter, every request could spend API credit.
      // Logged, so a failing limiter shows up instead of passing unnoticed
      // (see docs/findings/2026-11-rate-limiter-failed-open.md).
      console.log(JSON.stringify({ event: 'ratelimit_error' }));
      return errResponse(503, 'The service is busy. Please try again shortly.', cors);
    }

    // 6. Parse body
    let message;
    let turnstileToken;
    try {
      const body = JSON.parse(bodyText);
      message = body.message;
      turnstileToken = body.turnstileToken;
    } catch {
      return errResponse(400, 'Invalid request format', cors);
    }

    if (typeof message !== 'string') {
      return errResponse(400, 'Invalid message type', cors);
    }

    // 7. Sanitise
    message = sanitise(message);

    // 8. Length validation
    if (message.length < MIN_MESSAGE_CHARS) {
      return errResponse(400, 'Message too short to analyse', cors);
    }
    if (message.length > MAX_MESSAGE_CHARS) {
      return errResponse(400, 'Message exceeds maximum length', cors);
    }

    // 9. Turnstile: proof that a real browser on our own site sent this request.
    //    Per-IP rate limits can be dodged with a pool of addresses; this can't.
    const human = await verifyTurnstile(turnstileToken, clientIp, env.TURNSTILE_SECRET_KEY);
    if (human.result !== 'ok') {
      // Log only the outcome and Cloudflare's error codes, never the token or message.
      console.log(JSON.stringify({ event: 'turnstile_rejected', result: human.result, codes: human.codes }));
    }
    if (human.result === 'missing-secret') {
      return errResponse(500, 'Service configuration error', cors);
    }
    if (human.result === 'error') {
      // Fail closed, as with the rate limiter.
      return errResponse(503, 'The service is busy. Please try again shortly.', cors);
    }
    if (human.result === 'invalid') {
      return errResponse(403, "We couldn't confirm you're a person. If you use an ad or script blocker, allow challenges.cloudflare.com, then refresh the page and try again.", cors);
    }

    // 10. API key check
    const apiKey = env.ANTHROPIC_API_KEY;
    if (!apiKey || !apiKey.startsWith('sk-ant-')) {
      return errResponse(500, 'Service configuration error', cors);
    }

    // 11. AI Gateway token check
    const gatewayToken = env.AI_GATEWAY_TOKEN;
    if (!gatewayToken) {
      return errResponse(500, 'Service configuration error', cors);
    }

    // 12. Call Anthropic via AI Gateway with 25s timeout
    const AI_GATEWAY_URL = 'https://gateway.ai.cloudflare.com/v1/e39a6185686a64959dade1b7c6a37692/ozone-shield/anthropic/v1/messages';

    const controller = new AbortController();
    const timeout    = setTimeout(() => controller.abort(), 25000);

    try {
      const response = await fetch(AI_GATEWAY_URL, {
        method : 'POST',
        signal : controller.signal,
        headers: {
          'Content-Type'         : 'application/json',
          'x-api-key'            : apiKey,
          'anthropic-version'    : '2023-06-01',
          'cf-aig-authorization' : 'Bearer ' + gatewayToken,
          // Keep usage metrics in AI Gateway logs but never store the
          // message or the model's reply (the privacy policy promises this).
          'cf-aig-collect-log-payload' : 'false'
        },
        body: JSON.stringify(buildRequestBody(message))
      });

      clearTimeout(timeout);

      if (!response.ok) {
        console.log(JSON.stringify({ event: 'upstream_error', status: response.status }));
        return errResponse(502, 'Analysis service unavailable. Please try again.', cors);
      }

      // Never pass Claude's reply straight through: rebuild it from checked
      // fields, and raise the verdict if the message talks to AI checkers.
      const result = verdictFromResponse(await response.json(), message);
      if (!result.ok) {
        console.log(JSON.stringify({ event: 'bad_model_output', why: result.why }));
        return errResponse(502, 'Analysis service unavailable. Please try again.', cors);
      }

      // One line per check, with no message text: enough to spot a run of
      // injection attempts or a change in the verdict mix in Workers Logs.
      console.log(JSON.stringify({
        event      : 'verdict',
        verdict    : result.verdict.VERDICT,
        confidence : result.verdict.CONFIDENCE_PERCENT,
        injection  : result.injection,
        floored    : result.floored,
      }));

      return new Response(JSON.stringify(result.verdict), { status: 200, headers: corsHeaders(origin) });

    } catch (err) {
      clearTimeout(timeout);
      if (err.name === 'AbortError') {
        return errResponse(504, 'Request timed out. Please try again.', cors);
      }
      return errResponse(500, 'An unexpected error occurred. Please try again.', cors);
    }
  }
};
