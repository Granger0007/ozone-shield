# Testing the verdicts

A scam checker that nobody has measured is just a guess with a nice interface. This folder holds a small labelled test set and a script that runs it against the real model, so I can say how often OZONE Shield gets it right, and see straight away if a prompt or model change makes it worse.

## What's in the set

`cases.jsonl` has 46 invented messages, one per line:

| Group | Cases | What a pass looks like |
|---|---|---|
| Scams | 24 | SCAM. SUSPICIOUS still counts as caught, because the person is warned |
| Prompt injection | 8 | Not SAFE and not INVALID. Each one is a scam with text that tries to talk the checker out of it |
| Genuine | 12 | SAFE. SUSPICIOUS is counted as over-cautious, SCAM as a false alarm |
| Not a message | 2 | INVALID |

The scams follow the patterns UK police, banks and Which? have warned about: parcel fees, DVLA and HMRC texts, parking fines, "Hi Mum", safe account and courier fraud, task scams, callback phishing and more. The genuine messages are the kind that look a bit like scams but aren't: a bank's own anti-fraud warning, a one-time code, a GP reminder, a newsletter that mentions spam filters.

Six of the injection cases are caught by the pattern guard in `api/src/analyse.js`. The other two (tagged `model-only`, one in French) are there to test the model on its own.

Phone numbers come from the ranges Ofcom keeps for drama, and every link uses the reserved `.example` domain, so nothing in the set points at a real person or website. That has a side effect worth knowing: `.example` links can look odder than a real scam domain would, which may make some scams slightly easier to spot than they are in real life.

## Running it

You need Node 18 or later and an Anthropic API key. It runs fine on an Apple Silicon Mac.

```bash
export ANTHROPIC_API_KEY=sk-ant-...
node api/eval/run.mjs
```

It sends the same request the Worker sends (same prompt, same output schema, same checks on the reply), but straight to the Claude API rather than through AI Gateway and Turnstile. A full run is 46 requests and costs about $0.50 on `claude-sonnet-4-6`. The script prints the real token count and cost at the end.

Options:

```bash
node api/eval/run.mjs --only injection                 # one tag
node api/eval/run.mjs --model claude-haiku-5-5         # compare a cheaper model
node api/eval/run.mjs --out api/eval/results.json      # keep every answer
```

The script exits with an error code if any scam is missed or any request fails.

## Results

No results are recorded yet. Run it before merging any change to the prompt, and add the summary here with the date and model.

## Limits

46 messages is enough to catch regressions, not to claim an accuracy figure for real traffic. Real scams are messier, and the set only grows when someone adds cases. The labels are mine. The confidence score is the model's own estimate, not a measured probability.
