#!/usr/bin/env python3
"""drag0n self-test range — a tiny local target for fast, offline iteration.

Run this (python3 drag0n_selftest_target.py), point drag0n at http://127.0.0.1:5000
with the seed URLs in the README, and you get a deterministic pass/fail in seconds:

  TRUE POSITIVES (drag0n MUST flag these):
    /search?q=   error-based + boolean + UNION + time-based SQL injection
    /echo?name=  reflected XSS (raw, unencoded, HTML context)
    /go?url=     open redirect (param reflected straight into Location)

  FALSE-POSITIVE TRAPS (drag0n MUST stay silent — these are the engagement bugs):
    /static/app.js?ver=  static asset  -> excluded from injection checks
    /jitter?x=           random latency UNRELATED to the payload + HTML-encoded
                         reflection -> time-SQLi must NOT validate (jitter), XSS must not
    /canon?p=            value echoed URL-encoded into a canonical <link> with an
                         unrelated window.location in JS -> the WordPress ?p= trap:
                         open-redirect and XSS must both stay silent

No external network, no Cloudflare, no rate-limit pacing needed — just localhost.
This is a DELIBERATELY VULNERABLE app: run it only on a loopback interface.
"""
import html
import random
import re
import time
from urllib.parse import quote

from flask import Flask, Response, redirect, request

app = Flask(__name__)

_RESULTS = ("<html><body><h1>Results</h1><ul><li>Alpha</li><li>Bravo</li>"
            "<li>Charlie</li></ul>" + "x" * 600 + "</body></html>")
_EMPTY = "<html><body><h1>No results found</h1></body></html>"
_SQLERR = ("<html><body>Database error: You have an error in your SQL syntax; "
           "check the manual that corresponds to your MySQL server version for the "
           "right syntax to use near '%s' at line 1</body></html>")


def _sleep_secs(payload: str):
    m = re.search(r"(?:pg_sleep|sleep)\(\s*(\d+)\s*\)", payload, re.I)
    return min(int(m.group(1)), 12) if m else None


@app.route("/search")
def search():
    """Maximally injectable: error-based, boolean-blind, UNION, and time-based."""
    q = request.args.get("q", "")
    low = q.lower()

    # time-based: a REAL conditional sleep that scales with the requested seconds
    secs = _sleep_secs(q)
    if secs is not None:
        time.sleep(secs)
        return Response(_RESULTS, mimetype="text/html")

    # UNION: reflect the injected constant marker(s) in-band
    if "union select" in low:
        marks = re.findall(r"'([^']+)'", q)
        extra = "".join(f"<li>{html.escape(m)}</li>" for m in marks)
        return Response(_RESULTS.replace("</ul>", extra + "</ul>"), mimetype="text/html")

    # boolean-blind: contradiction diverges from baseline, tautology matches it
    if re.search(r"1=2|'1'='2|4==5|'7'='8|\|\|\s*false", low):
        return Response(_EMPTY, mimetype="text/html")
    if re.search(r"1=1|'1'='1|4==4|'7'='7|\bor\b\s+1=1|\|\|\s*true", low):
        return Response(_RESULTS, mimetype="text/html")

    # error-based: an unbalanced quote / breaker surfaces a SQL error string
    if (q.count("'") % 2 == 1) or ('"' in q) or ("`" in q) or q.endswith("\\"):
        return Response(_SQLERR % html.escape(q[:40]), mimetype="text/html")

    # baseline + any benign value: stable, deterministic results page
    return Response(_RESULTS, mimetype="text/html")


@app.route("/echo")
def echo():
    """Reflected XSS: value echoed RAW into an HTML context."""
    name = request.args.get("name", "")
    return Response(f"<html><body><h2>Hello {name}</h2></body></html>",
                    mimetype="text/html")


@app.route("/go")
def go():
    """Open redirect: param reflected straight into the Location header."""
    return redirect(request.args.get("url", "/"), code=302)


# ------------------------- false-positive traps -------------------------

@app.route("/static/app.js")
def static_js():
    """Static asset — is_probably_static() must exclude it from injection checks."""
    request.args.get("ver", "")
    return Response("console.log('app');", mimetype="application/javascript")


@app.route("/jitter")
def jitter():
    """Random latency UNRELATED to the payload (never scales with a sleep value) and
    an HTML-ENCODED reflection. Time-based SQLi must not validate; XSS must not."""
    x = request.args.get("x", "")
    time.sleep(random.uniform(0.0, 0.7))
    return Response(f"<html><body>You searched: {html.escape(x)}</body></html>",
                    mimetype="text/html")


@app.route("/quotefilter")
def quotefilter():
    """A naive input filter / WAF that shows a generic 'SQL error' page on ANY
    quote — balanced or not. The error is NOT quote-balance dependent, so it is not
    real injection: the balanced-quote control must downgrade it to a candidate, not
    validate it."""
    q = request.args.get("q", "")
    if "'" in q or '"' in q:
        return Response(_SQLERR % "input blocked", mimetype="text/html")
    return Response(_RESULTS, mimetype="text/html")


@app.route("/canon")
def canon():
    """The WordPress ?p= trap: value echoed URL-encoded into a canonical <link>,
    plus an UNRELATED window.location in inline JS. Open-redirect must not fire
    (marker not in a redirect sink) and XSS must not (no raw '<')."""
    p = request.args.get("p", "")
    body = (f'<html><head>'
            f'<link rel="canonical" href="http://127.0.0.1:5000/?p={quote(p)}">'
            f'</head><body><script>var u = window.location.href;</script>'
            f'Post {html.escape(p)}</body></html>')
    return Response(body, mimetype="text/html")


@app.route("/")
def index():
    return Response(
        "<html><body>drag0n self-test range. "
        "TP: /search?q= /echo?name= /go?url= | "
        "FP traps: /jitter?x= /canon?p= /static/app.js?ver=</body></html>",
        mimetype="text/html")


if __name__ == "__main__":
    # loopback only — this app is deliberately vulnerable.
    app.run(host="127.0.0.1", port=5000, threaded=True)
