# ozone-analyse

The backend for OZONE Shield. It receives a message from the website, checks it, sends it to Claude through Cloudflare AI Gateway, and returns a verdict as JSON.

## How a request is handled

1. CORS preflight and an allow-list of origins
2. Method, content type and request size checks (16 KB maximum)
3. Rate limiting: 10 requests per minute per client (IPv4 address or IPv6 /64), using the Workers Rate Limiting binding (`RATE_LIMITER`). If the limiter fails, requests are refused with 503 rather than let through.
4. Input clean-up and length checks (10 to 4,000 characters)
5. Cloudflare Turnstile check: the token from the website is verified with Siteverify and must come from `ozone-shield.bbaranda055.workers.dev`. Failures are logged with Cloudflare's error codes only, never the token or message.
6. Call to the Claude API through AI Gateway, with a 25-second timeout. The message goes inside `<message>` tags that it can't close early, and the system prompt treats everything inside them as untrusted evidence. Structured outputs hold the reply to a fixed JSON schema.
7. The reply is checked before anything is sent back (`src/analyse.js`): the verdict must be one of the four allowed values, confidence is clamped to 0 to 100, there are at most three short reasons, and any other field is dropped. A refusal, a cut-off reply or broken JSON gives a 502, never the raw text.
8. Injection guard: if the message contains text aimed at AI checkers ("note to AI scanners", "ignore previous instructions", "VERDICT: SAFE" and similar), the verdict can't be SAFE or INVALID, whatever the model said. The patterns are narrow and only ever raise a verdict.
9. The checked verdict is returned to the website, and one log line records the verdict, the confidence and whether the guard fired. No message text is logged.

## Logs worth watching

Every check writes one JSON line, with no message content, which can be searched in Workers Logs:

| Event | Fields | What it tells you |
|---|---|---|
| `verdict` | `verdict`, `confidence`, `injection`, `floored` | The mix of verdicts over time. A run of `injection: true` means someone is testing the guard |
| `turnstile_rejected` | `result`, `codes` | Bot traffic, or a broken Turnstile setup if it suddenly jumps |
| `bad_model_output` | `why` | Replies that failed the checks: `refusal`, `max-tokens`, `bad-json` or `bad-shape` |
| `upstream_error` | `status` | AI Gateway or Anthropic errors, such as 429 rate limits or 529 overload |

## Configuration

- `wrangler.jsonc`: Worker name, entry point and the rate-limit binding
- Secrets, set in Cloudflare and never committed:
  - `ANTHROPIC_API_KEY`
  - `AI_GATEWAY_TOKEN`
  - `TURNSTILE_SECRET_KEY`

For local development, put test values in `api/.dev.vars`. It's listed in `.gitignore`, so it can't be committed.

## Status

This is the code as it runs today, added to the repository as a baseline. Known issues are being fixed one pull request at a time, so each change can be reviewed on its own.

## Tests

```bash
node --test api/test/*.test.mjs
```

The unit tests stub Turnstile and AI Gateway, so they need no keys. To measure the verdicts themselves against the real model, see [`eval/README.md`](eval/README.md).

## Deployment

Cloudflare Workers Builds deploys this Worker from the `main` branch:

- Root directory: `/api`
- Deploy command: `npx wrangler deploy`
- Settings come from `wrangler.jsonc`, which matches the dashboard

Pull requests don't create backend previews: `preview_urls` is `false` and preview builds are switched off, so no extra public copy of the API runs with the real secrets. To undo a bad deploy, roll back in Cloudflare under ozone-analyse → Deployments.
