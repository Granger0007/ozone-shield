<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0b0b0d,50:1a1a2e,100:00d4ff&height=180&section=header&text=OZONE%20Shield&fontSize=52&fontColor=ffffff&fontAlignY=38&desc=A%20free%20second%20opinion%20on%20suspicious%20messages&descSize=18&descAlignY=58&descColor=00d4ff" />

[![Try it](https://img.shields.io/badge/Try_it-ozone--shield.bbaranda055.workers.dev-00d4ff?style=for-the-badge)](https://ozone-shield.bbaranda055.workers.dev)
[![Cloudflare Workers](https://img.shields.io/badge/Runs_on-Cloudflare_Workers-F38020?style=for-the-badge&logo=cloudflare&logoColor=white)](https://workers.cloudflare.com)
[![Tests](https://github.com/Granger0007/ozone-shield/actions/workflows/test.yml/badge.svg)](https://github.com/Granger0007/ozone-shield/actions/workflows/test.yml)

</div>

## Why I built this

Scam messages arrive on every channel now: email, text, WhatsApp, and more and more often as printed letters. The advice about them is spread across bank websites, government pages and news articles. Very little of it helps in the thirty seconds when someone is standing in their kitchen, wondering whether that text about a missed parcel is real.

Most people have good judgement. What they're missing is a quick, free second opinion at the moment they need one. So I built one.

You paste in the message, and OZONE Shield tells you whether it looks like a scam, why, and what to do next. There's no account to create, nothing to download and no technical knowledge needed.

**Try it here:** [ozone-shield.bbaranda055.workers.dev](https://ozone-shield.bbaranda055.workers.dev)

> **Please read this first.** OZONE Shield gives you guidance to help you decide. It can't guarantee anything. It reads the words of a message and points out warning signs, but it can't check who really sent it, whether a link is live, or what your situation is. A **SAFE** result means it found no obvious scam signs in the text, and that's all it means. Please don't rely on it alone for anything involving your money, your accounts or your identity. If something feels wrong, contact the organisation directly using a number you already have, never one from the message itself.

## What you get back

| Verdict | What it means | What to do |
|---|---|---|
| **SAFE** | No clear scam signs in the text | Carry on with your usual care, and keep the note above in mind |
| **SUSPICIOUS** | One to three warning signs | You'll be told exactly what to check before you reply |
| **SCAM** | Several strong warning signs | Don't click, call back or reply, and report it |
| **INVALID** | The text wasn't a real message | Paste the actual message and try again |

Every result also shows a confidence score from 0 to 100%, a severity of low, medium or critical, up to three reasons taken from the message itself, and one clear next step written for someone who isn't technical.

### Reporting a scam in the UK

Report Fraud replaced Action Fraud as the UK's official service for reporting fraud and cyber crime on 4 December 2025.

| Where you are | How to report |
|---|---|
| England, Wales and Northern Ireland | [reportfraud.police.uk](https://www.reportfraud.police.uk) or call 0300 123 2040 |
| Scotland | Police Scotland on 101 |

If you've lost money or think your bank account is at risk, call your bank straight away. Dialling **159** connects you safely to your bank, and it works for more than 99% of UK retail bank current accounts ([Stop Scams UK](https://stopscamsuk.org.uk/our-programmes/159-phone-number/)).

### Who really owns this link?

The home page also has a link checker. Paste a web address and it shows the name that really owns it, then flags the usual tricks: a brand name in front of someone else's domain, look-alike spellings, the `@` trick, raw IP addresses, punycode, link shorteners and fake GOV.UK addresses. It runs entirely in your browser (`public/js/link-check.js`). It never opens the link and nothing is sent anywhere, so it can't tell you whether a page is safe, only who it belongs to.

## How a check works

When you press the button, your message goes on a short journey. Each step has a job, and most of them are about keeping the service safe and keeping your data out of places it doesn't need to be.

```mermaid
sequenceDiagram
    actor You
    participant Site as OZONE Shield website
    participant Worker as Cloudflare Worker
    participant Gateway as Cloudflare AI Gateway
    participant Claude as Anthropic API
    You->>Site: Paste a message and press check
    Site->>Site: Turnstile bot check runs
    Site->>Worker: Message plus one-time bot token
    Worker->>Worker: Check origin, size and content
    Worker->>Worker: Rate limit, 10 per minute
    Worker->>Worker: Verify the bot token
    Worker->>Gateway: Send for analysis, payload logging off
    Gateway->>Claude: Analyse the message
    Claude-->>Worker: Verdict as structured JSON
    Worker->>Worker: Check the reply and apply the injection guard
    Worker-->>Site: Verdict, reasons and next step
    Site-->>You: Show the result
```

It's built from plain HTML, CSS and JavaScript, with no framework and no build step, served by Cloudflare Workers. The font, Atkinson Hyperlegible Next, is hosted on the site itself. The backend Worker is called `ozone-analyse` and is explained in [`api/README.md`](api/README.md). It uses Claude (`claude-sonnet-4-6`) through Cloudflare AI Gateway, and every push to `main` deploys automatically.

### Threat Watch

The [Threat Watch page](https://ozone-shield.bbaranda055.workers.dev/live/) is a live security dashboard: what's in the news, which software flaws are being exploited right now, and what's happening to the internet around the world. Visitors never contact the data sources directly. Scheduled jobs collect the data and the page reads a saved copy.

```mermaid
flowchart LR
    C1["Every 30 minutes"] --> KEV["CISA KEV<br/>newest exploited flaws"]
    C1 --> RADAR["Cloudflare Radar<br/>attacks and outages"]
    C2[":15 and :45<br/>half the feeds each time"] --> NEWS["NCSC, CISA and<br/>9 newsrooms"]
    KEV --> KV[("Saved snapshot<br/>Workers KV")]
    RADAR --> KV
    NEWS --> KV
    KV --> API["/api/threats"]
    API --> PAGE["Threat Watch page"]
```

What's on the page. It opens on a short summary, and everything else sits in four tabs, so nothing is shown twice:

- **Today.** A four-row summary in plain English, each row a bold headline with one line under it: what to patch (how many exploited flaws CISA confirmed this week, which are most urgent, and how many need a check for compromise), official notices from the NCSC and CISA, how much news there is and what's new since your last visit, and which countries are in the headlines. Tapping a row opens its tab. Beside them are the top 5 stories and short advice for home and work.
- **All news.** Headlines from two agencies (the UK's NCSC and the US CISA) and nine newsrooms with their own reporters, from the last three days, with topic filters and search. Each story is labelled **Official**, **Corroborated** (two or more newsrooms) or **Single source**, and any CVE it names is checked against CISA's exploited list. The top 5 favours official, corroborated and actively exploited stories, and no outlet can take more than two places.
- **Patch list.** For IT teams: the flaws CISA added to its exploited list in the last 7 days, grouped by product, soonest US federal deadline first (a 3-day deadline is CISA's most urgent tier under BOD 26-04), each with a link to the vendor's own advisory from CISA's notes and a **Check for compromise** label where CISA marks the entry for forensic triage, and the patch dates coming up (Microsoft and SAP on the second Tuesday, Oracle's quarterly updates). Under the list, **Watch your products** keeps a watchlist of vendors and products only in the browser: matches move to the top and are marked **Your stack** across the page. **Copy today's brief** gives a plain-text morning brief for a team chat or ticket. Folded away below: every recent KEV entry on one line each, and the trends (flaws added in the last 7 and 30 days, known ransomware use, a 13-week chart and the most-hit vendors). The Worker reads the newest ~240 KB of the catalogue (about 13 weeks), so weeks the file doesn't reach show as "no data", never zero.
- **World map.** A globe with the countries named in today's security headlines, internet outages Cloudflare's Radar team has confirmed in the last 7 days, and web attack flows. Tap a dot, or pick a country from the list, to see its stories.
- **Data health**, folded at the bottom: when each source last answered, and which news feeds didn't.

The free plan gives a scheduled job 10 ms of CPU, so each feed is read only as far as its newest stories, and each news run reads half the feeds, reusing the other half's stories from the run before (for up to 3 hours). The page reloads itself every 5 minutes while it's open.

If one source fails, the last good data stays on the page with its own timestamp. Radar needs a read-only API token saved as the `RADAR_TOKEN` secret; without it, the page says plainly that attack and outage data isn't connected. Radar data is licensed CC BY-NC 4.0 and credited on the page. Headlines are never rewritten or copied: each one links to the publisher.

## Keeping it secure

The reasoning behind these controls is in the [threat model](docs/threat-model.md): what I'm protecting, who might attack it, and what risk is left. The [rate limiter write-up](docs/findings/2026-11-rate-limiter-failed-open.md) covers a control that failed open, how it was found and how it was fixed.

| Control | How it's done |
|---|---|
| API key | Stored as an encrypted Cloudflare Worker secret and checked for the right format before use. It never appears in the code or reaches the browser |
| Allowed origins | The API answers only the live site's origin, so other websites' pages can't use it. A script can fake the Origin header, which is why Turnstile is the real gate |
| Rate limiting | 10 requests a minute per client, using Cloudflare's rate limiter. IPv6 addresses are grouped by /64 so one device can't dodge the limit by switching addresses. If the limiter itself fails, requests are refused rather than let through |
| Bot protection | Cloudflare Turnstile, checked on the server, and the token has to have been issued for this site |
| Input cleaning | Null bytes and control characters are removed first |
| Message length | Between 10 and 4,000 characters |
| Request size | 16 KB at most |
| Content type | Only `application/json` is accepted |
| Timeout | Calls to the AI are cut off after 25 seconds |
| Prompt injection | The message is wrapped in tags it can't close, and the prompt treats it as untrusted evidence. Text aimed at AI checkers ("note to AI scanners", "ignore previous instructions") means the verdict can never be SAFE, whatever the model says |
| AI output | Structured outputs hold the reply to a fixed schema, and the Worker checks it again: allowed verdicts only, confidence clamped, at most three short reasons, nothing else passed on. A refusal or broken reply gives an error, never raw text |
| API headers | `nosniff`, framing blocked, `no-store` caching and no referrer |
| Website headers | Set in [`public/_headers`](public/_headers): a strict Content Security Policy with no inline scripts or styles, where Turnstile is the only outside code allowed and the game page allows none. Every page except the home page also turns on Trusted Types and drops the outside hosts, so the browser refuses any HTML or script written from a string (the home page can't yet, because Turnstile's script isn't mine). Also HSTS, framing blocked, a Permissions Policy and cross-origin isolation |
| AI Gateway logs | Message text and verdicts are kept out of the gateway logs |
| Error messages | Internal details never reach the browser |
| Reporting a weakness | [`security.txt`](public/.well-known/security.txt), following RFC 9116 |

The tests run with `node --test api/test/*.test.mjs worker/test/*.test.mjs` and need no keys. A labelled set of 46 messages, including prompt injection attempts, measures the verdicts themselves against the real model: see [`api/eval/README.md`](api/eval/README.md).

## Your privacy

People paste some of their most sensitive messages into a tool like this: bank letters, "Hi Mum" texts, fake hospital appointments. I've treated privacy as part of the design from the start. Here's exactly what happens to what you paste.

| What | Why | Where it goes |
|---|---|---|
| The message you paste | It's what gets checked | Sent to the Anthropic API through Cloudflare AI Gateway, with gateway logging of the content switched off. Anthropic deletes API inputs and outputs within 30 days unless they're flagged or the law requires otherwise, and doesn't train on them. Real scam messages often contain names, phone numbers or account references, so it may include personal data |
| Your IP address | Rate limiting only | Used as the key for Cloudflare's rate limiter and not stored by OZONE Shield. Under UK GDPR an IP address counts as personal data, and it's treated that way |
| Request details | Spotting errors and tracking cost | Logged through Cloudflare without the message content |

A few choices I made on purpose:

* There's no account, no sign-up and no tracking. The tool asks nothing about you.
* There are no analytics or advertising scripts. The only outside code on the site is the Turnstile bot check.
* All AI calls happen on the server, so the API key never reaches your browser.
* Responses are marked `no-store`, so verdicts aren't cached along the way.
* Nothing you paste is used for training, and the tool keeps no database of messages.

**Before you paste**, it's a good idea to replace card numbers, passwords, one-time codes and account numbers with `XXXX`. The warning signs are in the wording and structure of a message, so the result will be just as good and you'll have shared less.

**What's still being worked on.** A full data protection impact assessment is in progress, covering the data flows, lawful basis, retention and processor terms, written against the Information Commission's guidance. It will be published here. I'm also writing up how long AI Gateway keeps its metadata logs, so it's documented rather than assumed. The privacy notice is already live on the site.

## What it looks for

The AI is guided to look at six kinds of warning sign:

1. **Payment red flags**: gift cards, cryptocurrency, wire transfers, "safe account" requests and small delivery or customs fees.
2. **Pressure tactics**: urgency, fear, greed, pretending to be someone in authority, curiosity hooks, guilt and sympathy.
3. **Odd links and identities**: look-alike web addresses, swapped characters, senders who don't match who they claim to be, and shortened links.
4. **Language clues**: deliberate misspellings, patchy grammar, generic greetings and phrasing that doesn't sound right.
5. **Typical scam shapes**: requests for passwords or one-time codes, moving you to another app, offers that are too good to be true, and requests for remote access.
6. **UK scams**, which count for the most: "Hi Mum" WhatsApp fraud, safe account fraud, courier fraud, fake HMRC, DVLA, Royal Mail, Parcelforce and NHS messages, investment and crypto scams, romance scams and energy rebate scams.

## What's in the repository

```
ozone-shield/
├── public/                         The website, and the only folder that's served
│   ├── index.html                  Welcome page and the message checker
│   ├── scams/index.html            Scam map and UK fraud figures
│   ├── live/index.html             Threat Watch
│   ├── network/index.html          How the internet works
│   ├── help/index.html             Already paid? Steps and official checks
│   ├── about/index.html            How it works, privacy policy and terms
│   ├── spot-the-scam/index.html    Spot the Scam training game
│   ├── 404.html                    Page for unknown addresses
│   ├── css/, js/, fonts/           Styles, scripts and the font
│   ├── _headers                    Security headers for every page
│   └── .well-known/security.txt    How to report a weakness
├── api/                            The ozone-analyse Worker and its tests
├── worker/                         The website Worker, /api/threats and the 30 minute refresh
├── docs/                           Threat model and security write-ups
├── .github/workflows/test.yml      Runs every test on each pull request
├── wrangler.jsonc                  Website Worker settings
└── README.md                       This file
```

## How it got here

I started this on my own laptop and it's grown one step at a time:

```mermaid
flowchart LR
    A["Prompt design<br/>six warning sign<br/>categories"] --> B["First website<br/>on Netlify"]
    B --> C["Moved to<br/>Cloudflare Workers"]
    C --> D["Security hardening<br/>rate limits, input checks,<br/>headers, Turnstile"]
    D --> E["Redesign<br/>WCAG AA contrast,<br/>Spot the Scam game"]
    E --> F["Threat Watch<br/>checked news, CISA KEV,<br/>outages and attacks"]
```

**How I work on it.** I wrote the first version myself between March and September 2026: the prompt, the Netlify site and the move to Cloudflare Workers. Since November I've used Claude Code, Anthropic's AI coding tool, as a pair programmer. I decide what to change and why, it drafts the change on a branch, and nothing reaches the live site until I've merged the pull request myself. The commits it wrote carry its name, so the history shows who did what.

The first version ran on Netlify until its free credit ran out, which is how it ended up on Cloudflare Workers. The redesign brought the contrast up to WCAG AA with no axe-core violations, and every figure on the site is checked against its source. The Spot the Scam game keeps your progress only on your own device.

## What's next

* [ ] Finish the DPIA and publish it here
* [x] Make the AI step tougher: defences against prompt injection, checked output and a proper test set
* [ ] Publish the test set results, and add cases as police and banks warn about new UK scams
* [ ] A custom domain
* [x] Show who really owns a link, checked in the browser
* [ ] Check links against live blocklists as well
* [ ] A browser extension, so you can right-click any message to check it
* [ ] A mobile app
* [ ] An API so other services can use OZONE Shield verdicts

## About me

I'm **Bhargav Baranda**. I hold an MSc in Information Security from Royal Holloway, University of London, CompTIA Security+ and ISC2 Certified in Cybersecurity (CC). OZONE Shield is a personal project that I run on my own, and it's free to use and always will be.

You can find me on [LinkedIn](https://linkedin.com/in/bhargav-baranda) and [YouTube](https://youtube.com/@Granger-Security), and the rest of my security work is in my [information security portfolio](https://github.com/Granger0007/Bhargav-Baranda-Portfolio).

<div align="center">

[![Try OZONE Shield](https://img.shields.io/badge/Try_OZONE_Shield-ozone--shield.bbaranda055.workers.dev-00d4ff?style=for-the-badge)](https://ozone-shield.bbaranda055.workers.dev)

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:00d4ff,50:1a1a2e,100:0b0b0d&height=100&section=footer"/>

</div>
