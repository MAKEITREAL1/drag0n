# drag0n self-test range

A tiny **local** target for fast, offline iteration on drag0n's detectors — no
external sites, no Cloudflare, no network round-trips, no rate-limit waiting.
Runs in seconds and gives a deterministic pass/fail.

It plants three real vulnerabilities **and** the exact false-positive traps from
the live engagement, so one run tells you both that drag0n still catches real
bugs *and* that it stays silent where it should.

## What it contains

| Endpoint | Expected drag0n verdict |
|---|---|
| `/search?q=`  | **VALIDATED** — error-based, boolean, UNION, and time-based SQLi |
| `/echo?name=` | **VALIDATED** — reflected XSS (raw, unencoded) |
| `/go?url=`    | **VALIDATED** — open redirect |
| `/jitter?x=`  | **silent** — random latency (not a sleep) + HTML-encoded reflection |
| `/canon?p=`   | **silent** — WordPress `?p=` trap (value in a canonical link, not a sink) |
| `/static/app.js?ver=` | **excluded** — static asset, not injectable surface |

Expected summary: **4–5 validated (all true positives), 0 false positives**, the
static param excluded, and a NoSQL *candidate* on `/search`. Four validate
deterministically (error-SQLi, XSS, UNION, open-redirect); the **boolean-blind
SQLi** is the 5th and validates *only when its time-based corroboration is clean
this run* — otherwise drag0n conservatively keeps it `candidate` (timing-dependent,
not a failure). A `candidate` boolean is expected, honest behaviour.

## Run it

Two terminals, or use the one-shot script below.

```bash
# terminal 1 — start the deliberately-vulnerable target (loopback only)
python3 drag0n_selftest_target.py          # serves http://127.0.0.1:5000

# terminal 2 — point drag0n at it (seed every endpoint; skip the crawl with --depth 0)
cd ~/drag0n && . .venv/bin/activate
drag0n dast http://127.0.0.1:5000 --scope /path/to/selftest.scope.yaml --proxy auto \
  --seed-url 'http://127.0.0.1:5000/search?q=1' \
  --seed-url 'http://127.0.0.1:5000/echo?name=1' \
  --seed-url 'http://127.0.0.1:5000/go?url=http://a.test/1' \
  --seed-url 'http://127.0.0.1:5000/jitter?x=1' \
  --seed-url 'http://127.0.0.1:5000/canon?p=1' \
  --seed-url 'http://127.0.0.1:5000/static/app.js?ver=1' \
  --depth 0 --max-requests 500
```

### One-shot

`run_selftest.sh` starts the target, runs drag0n, prints the verdicts, and stops
the target. Edit the two paths at the top first.

```bash
chmod +x run_selftest.sh
./run_selftest.sh
```

A run is **PASS** when you see 4 validated findings (error-SQLi, XSS, UNION,
open-redirect), the static param excluded, and **no** validated finding on
`/jitter`, `/canon`, or `/echo`'s UNION check.

## Why this is faster than scanning the universities

The external scans are slow for reasons outside drag0n's control — real remote
sites, a CDN in front, and a fresh TLS tunnel per request. Use those only for the
final deliverable report. For iterating on detection logic, this range (and the
`pytest tests/test_dast_fp_reduction.py` suite) is the loop: seconds, not minutes,
and deterministic.

> The target is **deliberately vulnerable**. It binds to `127.0.0.1` only. Don't
> expose it on a routable interface.
