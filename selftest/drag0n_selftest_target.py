#!/usr/bin/env python3
"""drag0n self-test range — a tiny local target for fast, offline iteration.

ZERO dependencies: pure Python standard library (http.server), so it runs on any
Python with nothing to install. Run it (python3 drag0n_selftest_target.py), point
drag0n at http://127.0.0.1:5000 with the seed URLs in the README, and you get a
deterministic pass/fail in seconds:

  TRUE POSITIVES (drag0n MUST flag these):
    /search?q=   error-based + boolean + UNION + time-based SQL injection
    /echo?name=  reflected XSS (raw, unencoded, HTML context)
    /go?url=     open redirect (param reflected straight into Location)

  FALSE-POSITIVE TRAPS (drag0n MUST stay silent — these are the engagement bugs):
    /static/app.js?ver=  static asset  -> excluded from injection checks
    /jitter?x=           random latency UNRELATED to the payload + HTML-encoded
                         reflection -> time-SQLi must NOT validate, XSS must not
    /canon?p=            value echoed URL-encoded into a canonical <link> with an
                         unrelated window.location in JS -> the WordPress ?p= trap
    /quotefilter?q=      SQL-error page on ANY quote (balanced or not) -> the
                         balanced-quote control must downgrade it to candidate

This is a DELIBERATELY VULNERABLE app: it binds to 127.0.0.1 only.
"""
import html
import random
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

_RESULTS = ("<html><body><h1>Results</h1><ul><li>Alpha</li><li>Bravo</li>"
            "<li>Charlie</li></ul>" + "x" * 600 + "</body></html>")
_EMPTY = "<html><body><h1>No results found</h1></body></html>"
_SQLERR = ("<html><body>Database error: You have an error in your SQL syntax; "
           "check the manual that corresponds to your MySQL server version for the "
           "right syntax to use near '%s' at line 1</body></html>")


def _sleep_secs(payload: str):
    m = re.search(r"(?:pg_sleep|sleep)\(\s*(\d+)\s*\)", payload, re.I)
    return min(int(m.group(1)), 12) if m else None


def _search(q: str):
    low = q.lower()
    secs = _sleep_secs(q)          # time-based: a real conditional sleep that scales
    if secs is not None:
        time.sleep(secs)
        return 200, "text/html", _RESULTS
    if "union select" in low:      # UNION: reflect injected constant marker(s)
        marks = re.findall(r"'([^']+)'", q)
        extra = "".join(f"<li>{html.escape(m)}</li>" for m in marks)
        return 200, "text/html", _RESULTS.replace("</ul>", extra + "</ul>")
    if re.search(r"1=2|'1'='2|4==5|'7'='8|\|\|\s*false", low):   # boolean contradiction
        return 200, "text/html", _EMPTY
    if re.search(r"1=1|'1'='1|4==4|'7'='7|\bor\b\s+1=1|\|\|\s*true", low):  # tautology
        return 200, "text/html", _RESULTS
    if (q.count("'") % 2 == 1) or ('"' in q) or ("`" in q) or q.endswith("\\"):  # error-based
        return 200, "text/html", _SQLERR % html.escape(q[:40])
    return 200, "text/html", _RESULTS


def _quotefilter(q: str):
    # naive filter: SQL-error page on ANY quote, balanced or not -> NOT real
    # injection (not quote-balance dependent). The balanced-quote control must
    # downgrade this to candidate, never validate it.
    if "'" in q or '"' in q:
        return 200, "text/html", _SQLERR % "input blocked"
    return 200, "text/html", _RESULTS


def _canon(p: str):
    # WordPress ?p= trap: value echoed URL-encoded into a canonical <link>, plus an
    # unrelated window.location in inline JS. Open-redirect must not fire (marker not
    # in a sink); XSS must not (no raw '<').
    body = (f'<html><head>'
            f'<link rel="canonical" href="http://127.0.0.1:5000/?p={quote(p)}">'
            f'</head><body><script>var u = window.location.href;</script>'
            f'Post {html.escape(p)}</body></html>')
    return 200, "text/html", body


_INDEX = ("<html><body>drag0n self-test range. "
          "TP: /search?q= /echo?name= /go?url= | "
          "FP traps: /jitter?x= /canon?p= /quotefilter?q= /static/app.js?ver=</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):          # quiet
        pass

    def _send(self, status, ctype, body, extra_headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query, keep_blank_values=True)

        def g(name):
            return q.get(name, [""])[0]

        if path == "/search":
            self._send(*_search(g("q")))
        elif path == "/quotefilter":
            self._send(*_quotefilter(g("q")))
        elif path == "/echo":
            # reflected XSS: value echoed RAW into HTML
            self._send(200, "text/html",
                       f"<html><body><h2>Hello {g('name')}</h2></body></html>")
        elif path == "/go":
            # open redirect: param reflected straight into the Location header
            self._send(302, "text/html", "", {"Location": g("url") or "/"})
        elif path == "/jitter":
            # random latency UNRELATED to payload; HTML-encoded reflection
            time.sleep(random.uniform(0.0, 0.7))
            self._send(200, "text/html",
                       f"<html><body>You searched: {html.escape(g('x'))}</body></html>")
        elif path == "/canon":
            self._send(*_canon(g("p")))
        elif path == "/static/app.js":
            # static asset — is_probably_static() excludes it from injection checks
            self._send(200, "application/javascript", "console.log('app');")
        elif path == "/":
            self._send(200, "text/html", _INDEX)
        else:
            self._send(404, "text/html", "<html><body>not found</body></html>")


def main():
    srv = ThreadingHTTPServer(("127.0.0.1", 5000), Handler)   # loopback only
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
