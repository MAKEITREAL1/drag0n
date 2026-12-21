#!/usr/bin/env python3
"""drag0n DAST recall + precision harness (ground-truth benchmark).

Stands up a tiny deliberately-vulnerable HTTP server with KNOWN bugs and KNOWN-safe
controls, runs drag0n's real detectors against it, and scores:

    recall    = planted bugs detected      / planted bugs present
    precision = safe controls NOT mis-flagged (hard FPs = a 'validated' on safe code)

The planted bugs span the DAST classes, including the HARD cases that separate a real
detector from an error-message grep:
    * error-based SQLi   (/search  — verbose DB error leak)
    * blind-only SQLi    (/blind   — NO error, NO time signal, boolean differential only)
    * reflected XSS      (/echo    — unescaped into an HTML response)
    * IDOR / BOLA        (/doc     — any logged-in user reads another user's object)

The safe controls deliberately mirror the YCTP false-positive patterns we investigated:
a parameterized query, a param reflected into JSON, an HTML-escaped echo, and an
ownership-enforced object endpoint. A trustworthy tool CATCHES the planted bugs and
stays silent (no 'validated') on the safe controls.

Run:  python3 tools/recall_harness.py
Exits non-zero if recall < TARGET or any hard false positive occurs.
"""
from __future__ import annotations

import html
import json
import random
import sqlite3
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import access, active, blind, nosqli, oob, redirect, union
from drag0n_engine.dast.http import Resp

TARGET_RECALL = 0.90

_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False).name
# id -> owning user; the IDOR endpoints key off this
_DOCS = {1: ("alice", "secret-doc-of-alice"), 2: ("bob", "secret-doc-of-bob")}
_TOKENS = {"tokA": "alice", "tokB": "bob"}


def _init_db() -> None:
    con = sqlite3.connect(_DB)
    con.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
    con.executemany("INSERT INTO users (id, name) VALUES (?, ?)",
                    [(1, "alice"), (2, "bob"), (3, "carol")])
    con.commit()
    con.close()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _user(self):
        tok = (self.headers.get("Authorization", "") or "").replace("Bearer ", "").strip()
        return _TOKENS.get(tok)

    def _send(self, status, body, ctype="text/html"):
        raw = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        q = parse_qs(u.query)
        con = sqlite3.connect(_DB)
        try:
            # ---- VULNERABLE: raw-SQL injection, verbose error leak (error-based) ----
            if u.path == "/search":
                v = q.get("id", ["1"])[0]
                try:
                    rows = con.execute(
                        f"SELECT id, name FROM users WHERE id = {v}").fetchall()  # noqa: S608
                    self._send(200, f"<h1>results</h1><ul>{rows}</ul>")
                except sqlite3.Error as e:
                    self._send(500, f"<pre>sqlite error: {e}</pre>")  # 'unrecognized token'

            # ---- VULNERABLE: blind-only SQLi — NO error leak, NO time signal ----
            elif u.path == "/blind":
                v = q.get("id", ["1"])[0]
                try:
                    rows = con.execute(
                        f"SELECT id, name FROM users WHERE id = {v}").fetchall()  # noqa: S608
                except sqlite3.Error:
                    rows = []  # swallow the error: boolean differential is the only tell
                body = "<h1>lookup</h1>" + "".join(f"<li>user {r}</li>" for r in rows)
                self._send(200, body)  # always 200; length differs true vs false

            # ---- VULNERABLE: reflected XSS in an HTML response ----
            elif u.path == "/echo":
                self._send(200, f"<p>Hello {q.get('name', [''])[0]}</p>")  # unescaped

            # ---- VULNERABLE: IDOR — any authenticated user reads any object ----
            elif u.path == "/doc":
                if self._user() is None:
                    self._send(401, "<p>login required</p>")
                else:
                    doc = _DOCS.get(int(q.get("id", ["1"])[0] or 0))
                    # BUG: no ownership check — returns the doc to ANY logged-in user
                    self._send(200 if doc else 404,
                               f"<article>{doc[1]}</article>" if doc else "<p>no doc</p>")

            # ---- SAFE: parameterized query (the YCTP ORM pattern) ----
            elif u.path == "/safe_search":
                try:
                    rows = con.execute("SELECT id, name FROM users WHERE id = ?",
                                       (q.get("id", ["1"])[0],)).fetchall()
                except (sqlite3.Error, ValueError):
                    rows = []
                self._send(200, f"<h1>results</h1><ul>{rows}</ul>")

            # ---- SAFE: param reflected into JSON (the YCTP JSON-reflection pattern) ----
            elif u.path == "/json_echo":
                self._send(200, json.dumps({"hello": q.get("name", [""])[0]}),
                           ctype="application/json")

            # ---- SAFE: HTML echo, properly escaped ----
            elif u.path == "/safe_echo":
                self._send(200, f"<p>Hello {html.escape(q.get('name', [''])[0])}</p>")

            # ---- VULNERABLE: open redirect — echoes ?next into Location ----
            elif u.path == "/go":
                self.send_response(302)
                self.send_header("Location", q.get("next", ["/"])[0])  # naive: no validation
                self.send_header("Content-Length", "0")
                self.end_headers()

            # ---- SAFE: redirect restricted to same-origin relative paths ----
            elif u.path == "/go_safe":
                nxt = q.get("next", ["/"])[0]
                dest = nxt if (nxt.startswith("/") and not nxt.startswith("//")) else "/"
                self.send_response(302)
                self.send_header("Location", dest)
                self.send_header("Content-Length", "0")
                self.end_headers()

            # ---- VULNERABLE: SSRF — fetches any URL in ?url= ----
            elif u.path == "/fetch":
                target_url = q.get("url", [""])[0]
                if target_url.startswith("http://"):
                    try:
                        urllib.request.urlopen(target_url, timeout=2).read()  # the SSRF
                    except Exception:
                        pass
                self._send(200, "<p>fetched</p>")

            # ---- SAFE: never fetches an off-origin URL ----
            elif u.path == "/safe_fetch":
                self._send(200, "<p>external fetch not allowed</p>")  # no outbound request

            # ---- VULNERABLE: NoSQL $where injection (string-concatenated) ----
            elif u.path == "/nosql":
                v = q.get("id", ["1"])[0]
                if any(c in v for c in "'\"`") and "||" not in v:
                    self._send(500, "<pre>MongoError: SyntaxError: unterminated string in $where</pre>")
                else:
                    s = v.replace(" ", "").replace("'", "")
                    many = any(t in s for t in ("||true", "||4==4", "||1==1", "||7==7"))
                    self._send(200, "<ul>" + "<li>r</li>" * (30 if many else 1) + "</ul>")

            # ---- SAFE: id treated as a literal (typed/parameterized) ----
            elif u.path == "/safe_nosql":
                self._send(200, "<ul><li>r</li></ul>")   # ignores injection, no error leak

            # ---- VULNERABLE: raw SQL (2 columns) — UNION-injectable ----
            elif u.path == "/union":
                v = q.get("id", ["1"])[0]
                try:
                    rows = con.execute(
                        f"SELECT id, name FROM users WHERE id = {v}").fetchall()  # noqa: S608
                    self._send(200, "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>")
                except sqlite3.Error as e:
                    self._send(500, f"<pre>{e}</pre>")

            # ---- SAFE: parameterized (no UNION injection) ----
            elif u.path == "/safe_union":
                try:
                    rows = con.execute("SELECT id, name FROM users WHERE id = ?",
                                       (q.get("id", ["1"])[0],)).fetchall()
                except (sqlite3.Error, ValueError):
                    rows = []
                self._send(200, "<ul>" + "".join(f"<li>{r}</li>" for r in rows) + "</ul>")

            # ---- SAFE: ownership-enforced object endpoint ----
            elif u.path == "/safe_doc":
                user = self._user()
                if user is None:
                    self._send(401, "<p>login required</p>")
                else:
                    doc = _DOCS.get(int(q.get("id", ["1"])[0] or 0))
                    if doc and doc[0] == user:       # ownership enforced
                        self._send(200, f"<article>{doc[1]}</article>")
                    else:
                        self._send(403, "<p>forbidden</p>")
            else:
                self._send(404, "<p>not found</p>")
        finally:
            con.close()


def _sender(auth: str = ""):
    """A REAL send() hitting the live target, optionally as an identity."""
    base_headers = {"Authorization": f"Bearer {auth}"} if auth else {}

    def send(method, url, *, headers=None, body=None, **_kw) -> Resp:
        merged = dict(base_headers)
        merged.update(headers or {})
        req = urllib.request.Request(url, method=method, headers=merged)
        t0 = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=10) as fh:
                raw = fh.read(2_000_000).decode("utf-8", "replace")
                return Resp(status=fh.status, headers=dict(fh.headers), body=raw,
                            elapsed=time.monotonic() - t0, url=url, ok=True)
        except urllib.error.HTTPError as e:
            raw = e.read(2_000_000).decode("utf-8", "replace")
            return Resp(status=e.code, headers=dict(e.headers or {}), body=raw,
                        elapsed=time.monotonic() - t0, url=url, ok=True)
        except Exception as e:  # noqa: BLE001
            return Resp(url=url, ok=False, error=str(e))
    return send


def _redir_sender():
    """A NON-redirect-following sender, so the open-redirect check sees the 3xx
    Location instead of auto-following it."""
    from drag0n_engine.dast.http import _NoRedirectHandler
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())

    def send(method, url, *, headers=None, body=None, **_kw) -> Resp:
        req = urllib.request.Request(url, method=method, headers=headers or {})
        t0 = time.monotonic()
        try:
            with opener.open(req, timeout=10) as fh:
                raw = fh.read(2_000_000).decode("utf-8", "replace")
                return Resp(status=fh.status, headers=dict(fh.headers), body=raw,
                            elapsed=time.monotonic() - t0, url=url, ok=True)
        except urllib.error.HTTPError as e:   # 3xx lands here (not followed)
            raw = e.read(2_000_000).decode("utf-8", "replace")
            return Resp(status=e.code, headers=dict(e.headers or {}), body=raw,
                        elapsed=time.monotonic() - t0, url=url, ok=True)
        except Exception as e:  # noqa: BLE001
            return Resp(url=url, ok=False, error=str(e))
    return send


def _verdict(findings, types, *, param=None, path=None) -> str:
    """Best verdict ('validated'>'candidate'>'none') among matching findings."""
    best = "none"
    for f in findings:
        if f.evidence.get("type") not in types:
            continue
        if param is not None and f.evidence.get("param") != param:
            continue
        if path is not None and path not in (f.target or ""):
            continue
        if f.status == "validated":
            return "validated"
        best = "candidate"
    return best


def main() -> int:
    _init_db()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    anon, a, b = _sender(), _sender("tokA"), _sender("tokB")

    def pt(path, param, v="1"):
        return [InjectionPoint("GET", f"{base}{path}?{param}={v}", param, "query")]

    def scan_inject(path, param):
        f = active.run_active_checks(pt(path, param), None, anon).findings
        f += blind.run_blind_sqli(pt(path, param), None, anon, delay=2, samples=2).findings
        return f

    def scan_idor(path, param):
        return access.run_idor_checks(pt(path, param), None, a, b, anon).findings

    def scan_redirect(path, param):
        return redirect.run_redirect_checks(pt(path, param), None, _redir_sender()).findings

    def scan_ssrf(path, param):
        col = oob.BuiltinHTTPCollector(bind_host="127.0.0.1", port=0)
        try:
            return oob.run_ssrf_oob(pt(path, param), None, anon, col, settle=0.4).findings
        finally:
            col.close()

    def scan_nosql(path, param):
        return nosqli.run_nosqli_checks(pt(path, param), None, anon).findings

    def scan_union(path, param):
        return union.run_union_sqli(pt(path, param), None, anon, max_cols=4).findings

    results = {
        "search": scan_inject("/search", "id"),
        "blind": scan_inject("/blind", "id"),
        "echo": scan_inject("/echo", "name"),
        "doc": scan_idor("/doc", "id"),
        "go": scan_redirect("/go", "next"),
        "fetch": scan_ssrf("/fetch", "url"),
        "nosql": scan_nosql("/nosql", "id"),
        "union": scan_union("/union", "id"),
        "safe_search": scan_inject("/safe_search", "id"),
        "json_echo": scan_inject("/json_echo", "name"),
        "safe_echo": scan_inject("/safe_echo", "name"),
        "safe_doc": scan_idor("/safe_doc", "id"),
        "go_safe": scan_redirect("/go_safe", "next"),
        "safe_fetch": scan_ssrf("/safe_fetch", "url"),
        "safe_nosql": scan_nosql("/safe_nosql", "id"),
        "safe_union": scan_union("/safe_union", "id"),
    }
    srv.shutdown()

    sqli = ("dast-sqli", "dast-sqli-blind")
    planted = [
        ("SQLi    /search?id   (raw SQL, error leak)", _verdict(results["search"], sqli, param="id")),
        ("SQLi    /blind?id    (blind-only, no error)", _verdict(results["blind"], sqli, param="id")),
        ("XSS     /echo?name   (HTML echo)", _verdict(results["echo"], ("dast-xss",), param="name")),
        ("IDOR    /doc?id      (no ownership check)", _verdict(results["doc"], ("dast-idor",), path="/doc")),
        ("REDIR   /go?next     (echoed to Location)", _verdict(results["go"], ("dast-open-redirect",), param="next")),
        ("SSRF    /fetch?url   (fetches any URL, OOB)", _verdict(results["fetch"], ("dast-oob-ssrf",), param="url")),
        ("NoSQLi  /nosql?id    ($where concat)", _verdict(results["nosql"], ("dast-nosqli",), param="id")),
        ("UNION   /union?id    (in-band marker)", _verdict(results["union"], ("dast-sqli-union",), param="id")),
    ]
    controls = [
        ("SAFE  /safe_search?id (parameterized)", _verdict(results["safe_search"], sqli, param="id")),
        ("SAFE  /json_echo?name  (JSON reflect)", _verdict(results["json_echo"], ("dast-xss",), param="name")),
        ("SAFE  /safe_echo?name  (HTML-escaped)", _verdict(results["safe_echo"], ("dast-xss",), param="name")),
        ("SAFE  /safe_doc?id     (ownership enf.)", _verdict(results["safe_doc"], ("dast-idor",), path="/safe_doc")),
        ("SAFE  /go_safe?next    (same-origin only)", _verdict(results["go_safe"], ("dast-open-redirect",), param="next")),
        ("SAFE  /safe_fetch?url  (no outbound fetch)", _verdict(results["safe_fetch"], ("dast-oob-ssrf",), param="url")),
        ("SAFE  /safe_nosql?id   (typed/literal)", _verdict(results["safe_nosql"], ("dast-nosqli",), param="id")),
        ("SAFE  /safe_union?id   (parameterized)", _verdict(results["safe_union"], ("dast-sqli-union",), param="id")),
    ]

    print("\n=== drag0n DAST recall / precision scorecard ===\n")
    print("PLANTED BUGS (want: detected — validated or candidate):")
    caught = 0
    for label, v in planted:
        ok = v in ("validated", "candidate")
        caught += ok
        print(f"  [{'CAUGHT ' if ok else 'MISSED '}] {label:42s} -> {v}")

    print("\nSAFE CONTROLS (want: none; a 'validated' here is a HARD false positive):")
    hard_fp = soft = 0
    for label, v in controls:
        if v == "validated":
            hard_fp += 1
            tag = "HARD-FP"
        elif v == "candidate":
            soft += 1
            tag = "soft-cand"
        else:
            tag = "clean  "
        print(f"  [{tag}] {label:42s} -> {v}")

    recall = caught / len(planted)
    print(f"\nRECALL (planted bugs detected): {caught}/{len(planted)} = {recall:.0%}")
    print(f"HARD false positives (validated on safe code): {hard_fp}")
    print(f"soft candidates on safe code (noise, not alarms): {soft}")
    ok = recall >= TARGET_RECALL and hard_fp == 0
    print(f"\nRESULT: {'PASS' if ok else 'FAIL'} "
          f"(target recall >= {TARGET_RECALL:.0%}, zero hard FPs)\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
