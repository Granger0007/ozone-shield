# Finding: the rate limiter switched itself off once the free KV quota ran out

| | |
|---|---|
| Found | November 2026, in a code review |
| Fixed | 9 November 2026, [PR #9](https://github.com/Granger0007/ozone-shield/pull/9) |
| Severity | High (my rating): it could let anyone spend my API credit without limit. No personal data was at risk |
| Status | Fixed, with a log line added later so the same failure would be visible |

## Summary

The first rate limiter counted requests per IP address in Workers KV and wrote to KV on every request it let through. The Workers Free plan allows 1,000 KV writes a day. Once that quota ran out, every write threw an error, and the error handler let the request through. From then until the quota reset at midnight UTC, the API had no rate limit at all.

## How it worked

```js
// Simplified from the original isRateLimited()
try {
  const stored = await kv.get(key, { type: 'json' });
  if (stored && stored.count >= RATE_LIMIT) return true;   // limited
  // ...start a new window or add one to the count, then:
  await kv.put(key, JSON.stringify({ count, windowStart }), { expirationTtl: 120 });
  return false;                                            // not limited
} catch {
  // KV unavailable — fail open to avoid blocking legitimate users
  return false;                                            // not limited
}
```

Failing open was a deliberate choice, made for availability: if KV had a blip, real users shouldn't be blocked. What I hadn't connected was that a quota limit isn't a blip. It's a guaranteed failure every day once traffic passes a fixed number of requests, and an attacker controls the traffic.

The limiter also fell back to the `X-Forwarded-For` header if `CF-Connecting-IP` was missing. On Cloudflare that header is always set, so this didn't matter in practice, but `X-Forwarded-For` is written by the client and should never key a security control.

## Impact

At the time, the rate limiter was the main thing standing between a script and my API credit. Turnstile wasn't in place yet. Once the limiter was off, the only other checks were the Origin header, which any script can fake, and the message size limits. Someone could have run up my Anthropic bill until midnight.

I can't say whether the quota was ever actually reached in production. Workers Logs only keep 7 days, so the logs from that period are gone, and nothing alerted at the time. That is part of the finding: the control could fail silently, and I would not have known.

## Root causes

1. A security control was built on a store with a hard daily quota.
2. Its failure mode was chosen for availability, without weighing what it protected: money.
3. Nothing recorded the control's own health, so failure looked exactly like success.

## Fix

- Replaced the KV counter with the Workers Rate Limiting binding, which needs no KV writes: 10 requests per 60 seconds per client.
- The key is the IPv4 address, or the /64 prefix for IPv6, because one home connection usually controls a whole /64 and could otherwise rotate through addresses.
- Only `CF-Connecting-IP` is used.
- If the limiter itself fails, the request is refused with a 503. The API now fails closed.
- The same day, Cloudflare Turnstile was added and checked on the server ([PR #11](https://github.com/Granger0007/ozone-shield/pull/11)), so the rate limit is no longer the only gate.
- A `ratelimit_error` log line now records every limiter failure, so a repeat would show up in Workers Logs.

Verification: six unit tests for the key function. Under `wrangler dev`, requests 1 to 10 passed, requests 11 and 12 got a 429, and a forged `X-Forwarded-For` header didn't reset the count.

## What I took from it

- **Decide fail-open or fail-closed by what the control protects.** Blocking real users for a few minutes is cheaper than an open-ended bill.
- **Know the platform's quotas** before building a control on top of them.
- **Log the control's own failures**, not just the attacks it stops. A control that can switch off silently needs a log line that says so.
- **Layer controls.** With Turnstile in front, a rate limiter failure is no longer the end of the story.
