#!/usr/bin/env python3
"""
scope_proxy.py — allowlisting HTTP/HTTPS proxy for cyber-ops runs.

Enforces GATE 1 scope at the network layer: every request from a tool is checked
against scope.json (in_scope / out_of_scope / rate_limit / STOP kill switch),
logged to audit.jsonl with an evidence ID, and DENIED with 403 if out of scope.

HTTPS is allowlisted at CONNECT time (host only). Full HTTPS URL paths are not
visible to a non-MITM proxy — to capture them, point tools at Caido and set this
proxy as Caido's upstream, or accept the honest limitation in report.md.

Secrets (Authorization / Cookie / Set-Cookie / token query params) are masked at
capture time with first-4 + last-4 + sha256[:8].

Only Python stdlib. This proxy forwards traffic for ALLOWED in-scope hosts only.
"""

import argparse
import hashlib
import ipaddress
import json
import random
import select
import socket
import threading
import time
from collections import deque
from pathlib import Path
from datetime import datetime, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

MASK_FIELDS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
MASK_QUERY = {"token", "api_key", "apikey", "key", "secret", "password", "passwd", "session", "auth"}
SECRET_MIN = 8


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def mask(v):
    if v is None:
        return v
    v = str(v)
    if len(v) <= SECRET_MIN:
        return "[MASKED]"
    h = hashlib.sha256(v.encode()).hexdigest()[:8]
    return f"{v[:4]}...{v[-4:]}[sha256:{h}]"


def mask_headers(headers):
    out = {}
    for k, v in headers.items():
        if k.lower() in MASK_FIELDS:
            out[k] = mask(v)
        else:
            out[k] = v
    return out


def mask_url(url):
    p = urlparse(url)
    if not p.query:
        return url
    parts = []
    for pair in p.query.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            if k.lower() in MASK_QUERY:
                pair = f"{k}={mask(v)}"
        parts.append(pair)
    return p._replace(query="&".join(parts)).geturl()


class Governor:
    """Per-host token bucket + burst + in-flight cap + jitter + backoff + GET cache."""

    def __init__(self, rate, span, burst=None, in_flight=2):
        self.rate, self.span = rate, span
        self.burst = burst or max(rate * 2, 1)
        self.max_in_flight = in_flight
        self.hosts = {}
        self.cache = {}
        self.lock = threading.Lock()

    def _h(self, host):
        return self.hosts.setdefault(host, {
            "window": deque(), "in_flight": 0, "backoff_until": 0.0,
        })

    def check(self, host, method):
        with self.lock:
            h = self._h(host)
            t = time.time()
            if t < h["backoff_until"]:
                return False, "backoff", h["backoff_until"] - t
            w = h["window"]
            while w and t - w[0] > self.span:
                w.popleft()
            if len(w) >= self.burst:
                return False, "rate_limit", self.span - (t - w[0])
            if h["in_flight"] >= self.max_in_flight:
                return False, "in_flight", 0
            w.append(t)
            h["in_flight"] += 1
            return True, "allowed", random.uniform(0, self.span / max(self.rate, 1))

    def release(self, host):
        with self.lock:
            h = self._h(host)
            h["in_flight"] = max(0, h["in_flight"] - 1)

    def backoff(self, host, seconds, retry_after=None):
        try:
            seconds = max(float(seconds), float(retry_after or 0))
        except (TypeError, ValueError):
            seconds = 1.0
        with self.lock:
            self._h(host)["backoff_until"] = time.time() + min(seconds, 30.0)

    def cache_get(self, key):
        with self.lock:
            entry = self.cache.get(key)
            if not entry:
                return None
            # Stored as (expiry, value); honor TTL and return the value only, so
            # the GET cache-hit path unpacks (status, headers, data) correctly
            # instead of a 2-tuple. (Bug surfaced by the U1d integration test: a
            # cached GET dropped the connection, making tools return [].)
            expiry, value = entry
            if time.time() > expiry:
                self.cache.pop(key, None)
                return None
            return value

    def cache_put(self, key, value, ttl):
        with self.lock:
            self.cache[key] = (time.time() + ttl, value)


class Scope:
    def __init__(self, scope_path, run_dir, audit_path, rate_limit="2/second"):
        with open(scope_path, encoding="utf-8") as f:
            self.data = json.load(f)
        self.run_dir = run_dir
        self.audit = audit_path
        self.in_scope = self.data.get("in_scope", [])
        self.out_of_scope = self.data.get("out_of_scope", [])
        self.rate_limit = self._parse_rate(self.data.get("rate_limit") or rate_limit)
        # in_flight is a CONCURRENCY cap, NOT a load cap — the per-second rate
        # above already paces load. A hard-coded cap of 2 strangled the scanner:
        # authorized in-scope probes queued behind 2 slots, timed out, and were
        # counted as false 'inconclusive'. Size it to the rate (a request in
        # flight can outlast 1s, so concurrency should exceed req/s), floor 8,
        # overridable via scope 'max_in_flight'.
        try:
            _inflight = int(self.data.get("max_in_flight") or 0)
        except Exception:
            _inflight = 0
        if _inflight < 1:
            _inflight = max(self.rate_limit[0] * 2, 8)
        self.governor = Governor(self.rate_limit[0], self.rate_limit[1], in_flight=_inflight)
        self.last_governor = {}
        self.lock = threading.Lock()
        self.seq = 0

    @staticmethod
    def _parse_rate(s):
        # Accept human forms: "5/second", "5 per second", "5 requests/second",
        # "20 rps", "100 second", "60 minute", "1000 hour". Pull the leading
        # integer and detect the unit keyword anywhere in the rest; default to
        # per-second when a number is given with no recognizable unit. Only a
        # string with no number at all falls back to the conservative 2/s.
        import re as _re
        try:
            m = _re.search(r"\d+", str(s))
            if not m:
                return 2, 1.0
            n = int(m.group())
            rest = str(s)[m.end():].lower()
            if "hour" in rest:
                return n, 3600.0
            if "min" in rest:
                return n, 60.0
            # "second", "sec", "/s", "rps", or nothing -> per second
            return n, 1.0
        except Exception:
            return 2, 1.0

    def killed(self):
        sfile = self.run_dir / "STOP"
        if sfile.exists():
            return True
        try:
            with open(self.run_dir / "state.json", encoding="utf-8") as f:
                return bool(json.load(f).get("kill"))
        except Exception:
            return False

    def rate_ok(self, host, method, max_wait=20.0):
        # THROTTLE, don't REJECT: a scope rate limit should pace the scanner, not
        # turn its own in-scope requests into 429s. Rejecting did exactly that —
        # ~94% of probes came back 429 and were counted as 'inconclusive', gutting
        # coverage. Block until a token frees (polling the governor), up to
        # max_wait; only then abstain (a genuinely stuck host, not a paced one).
        deadline = time.time() + max_wait
        ok, reason, wait = self.governor.check(host, method)
        while not ok and time.time() < deadline:
            time.sleep(min(max(wait, 0.05), 0.5))
            ok, reason, wait = self.governor.check(host, method)
        with self.lock:
            self.last_governor = {"decision": reason, "host": host, "wait": round(wait, 3)}
        # Return the governor's actual decision alongside ok so the caller logs
        # the true reason (in_flight / rate_limit / backoff) instead of a
        # hard-coded 'rate_limit' that masked which limit actually fired.
        return ok, reason

    @staticmethod
    def _host(pattern):
        p = pattern.strip().lower()
        if "://" in p:
            p = urlparse(p).netloc
        return p.split(":")[0]

    @staticmethod
    def _ip_in(host, pattern):
        """True if host is an IP inside the pattern's network (CIDR or bare IP).

        The in-scope list carries IP ranges as CIDR (e.g. '127.0.0.1/32',
        '::1/128', '10.0.0.0/24'); plain host-string equality never matches those,
        so an IP target must be matched by network membership.
        """
        try:
            return ipaddress.ip_address(host) in ipaddress.ip_network(pattern.strip(), strict=False)
        except ValueError:
            return False

    def check(self, host):
        host = (host or "").lower().split(":")[0]
        for pat in self.out_of_scope:
            if self._ip_in(host, pat):
                return False, "out_of_scope"
            hp = self._host(pat)
            if hp and (host == hp or (hp.startswith("*.") and host.endswith(hp[1:]))):
                return False, "out_of_scope"
        for pat in self.in_scope:
            if self._ip_in(host, pat):
                return True, "in_scope_cidr"
            hp = self._host(pat)
            if hp == "*":
                return True, "in_scope_wildcard"
            if hp and (host == hp or (hp.startswith("*.") and host.endswith(hp[1:]))):
                return True, "in_scope"
        return False, "not_in_scope"

    def new_eid(self):
        with self.lock:
            self.seq += 1
            return f"ev-{self.seq:06d}"

    def log(self, method, url, host, decision, reason, status, extra=None, eid=None):
        if eid is None:
            eid = self.new_eid()
        entry = {
            "ts": now(), "evidence_id": eid,
            "method": method, "url": mask_url(url), "host": host,
            "scope_check": decision, "scope_reason": reason,
            "status": status, "kill_active": self.killed(),
            "governor": getattr(self, "last_governor", None),
        }
        if extra:
            entry.update(mask_headers(extra) if isinstance(extra, dict) else {})
        with open(self.audit, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return eid


class ProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    scope = None

    def log_message(self, fmt, *args):
        pass  # quiet; audit.jsonl is the record

    def handle(self):
        # A client (httpx/nuclei) dropping its TCP connection after a tunnel
        # closes is normal and not an error — swallow the reset instead of
        # letting socketserver dump a traceback per connection.
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
            self.close_connection = True

    def _deny(self, code, body, headers=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_CONNECT(self):
        hostport = self.path
        host = hostport.split(":")[0]
        if self.scope.killed():
            self.scope.log("CONNECT", hostport, host, "deny", "kill_switch_active", 403)
            self._deny(403, json.dumps({"error": "kill switch active"}))
            return
        ok, reason = self.scope.check(host)
        if not ok:
            eid = self.scope.log("CONNECT", hostport, host, "deny", reason, 403)
            self._deny(403, json.dumps({"error": "out of scope", "reason": reason, "evidence_id": eid}))
            return
        ok_rate, why = self.scope.rate_ok(host, "CONNECT")
        if not ok_rate:
            eid = self.scope.log("CONNECT", hostport, host, "deny", why, 429)
            self._deny(429, json.dumps({"error": "rate limit", "reason": why, "evidence_id": eid}))
            return
        self.scope.log("CONNECT", hostport, host, "allow", reason, 200)
        # rate_ok just incremented in_flight; release it EXACTLY once on every
        # path. Previously release ran only after _tunnel returned normally, so a
        # tunnel that raised (e.g. 'Connection reset by peer', common on real
        # external HTTPS) skipped it and leaked a slot. Two leaks pinned in_flight
        # at the cap permanently and every later CONNECT abstained as a false
        # 'inconclusive'. finally guarantees the release.
        try:
            hp = hostport.split(":")
            port = int(hp[1]) if len(hp) > 1 else 443
            upstream = socket.create_connection((host, port), timeout=15)
            self.send_response(200, "Connection Established")
            self.end_headers()
            # CRITICAL: the client waits for this 200 before starting its TLS
            # handshake. end_headers() only writes into wfile's buffer; without an
            # explicit flush the 200 never reaches the client and every HTTPS request
            # through the tunnel hangs → every active check comes back 'inconclusive'.
            # (Plain-HTTP do_GET and the direct sender never hit this path.)
            self.wfile.flush()
            self._tunnel(upstream)
        except Exception as e:
            self.scope.log("CONNECT", hostport, host, "error", str(e)[:120], 502)
            try:
                self._deny(502, json.dumps({"error": "upstream connect failed"}))
            except Exception:
                pass
        finally:
            self.scope.governor.release(host)

    def _tunnel(self, upstream):
        self.connection.setblocking(False)
        upstream.setblocking(False)
        inputs = [self.connection, upstream]
        try:
            while True:
                r, _, _ = select.select(inputs, [], [], 60)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    if s is self.connection:
                        upstream.sendall(data)
                    else:
                        self.connection.sendall(data)
        finally:
            try:
                upstream.close()
            except Exception:
                pass

    def do_GET(self): self._http("GET")
    def do_POST(self): self._http("POST")
    def do_PUT(self): self._http("PUT")
    def do_DELETE(self): self._http("DELETE")
    def do_PATCH(self): self._http("PATCH")
    def do_HEAD(self): self._http("HEAD")
    def do_OPTIONS(self): self._http("OPTIONS")

    def _http(self, method):
        raw_url = self.path
        p = urlparse(raw_url)
        host = p.netloc or self.headers.get("Host", "")
        host_only = host.split(":")[0]

        if self.scope.killed():
            eid = self.scope.log(method, raw_url, host_only, "deny", "kill_switch_active", 403,
                                 self.headers)
            self._deny(403, json.dumps({"error": "kill switch active", "evidence_id": eid}))
            return

        ok, reason = self.scope.check(host_only)
        if not ok:
            eid = self.scope.log(method, raw_url, host_only, "deny", reason, 403, self.headers)
            self._deny(403, json.dumps({"error": "out of scope", "reason": reason, "evidence_id": eid}))
            return

        ok_rate, why = self.scope.rate_ok(host_only, method)
        if not ok_rate:
            eid = self.scope.log(method, raw_url, host_only, "deny", why, 429, self.headers)
            self._deny(429, json.dumps({"error": "rate limit", "reason": why, "evidence_id": eid}))
            return
        self.scope.log(method, raw_url, host_only, "allow", reason + "|governor", None, self.headers)

        # GET cache (never cache mutating methods)
        cache_key = f"{host_only}|{raw_url}"
        if method == "GET":
            cached = self.scope.governor.cache_get(cache_key)
            if cached:
                # finally so a broken client pipe during the write can't skip
                # the release and leak an in_flight slot (same class of bug as
                # the CONNECT path).
                try:
                    status, hcopy, data = cached
                    self.send_response(status)
                    for k, v in hcopy:
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                finally:
                    self.scope.governor.release(host_only)
                return

        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length) if length else None
        fwd_headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in ("proxy-authorization", "proxy-connection")}
        eid = self.scope.new_eid()

        try:
            port = p.port or (80 if p.scheme != "https" else 443)
            conn = HTTPConnection(host_only, port, timeout=20)
            path = p.path or "/"
            if p.query:
                path += "?" + p.query
            conn.request(method, path, body=body, headers=fwd_headers)
            resp = conn.getresponse()
            data = resp.read()
            rh = [(k, v) for k, v in resp.getheaders()
                  if k.lower() not in ("transfer-encoding", "connection", "content-length")]
            if resp.status in (429, 503):
                ra = resp.getheader("Retry-After")
                self.scope.governor.backoff(host_only, 2.0, ra)
            if method == "GET" and resp.status == 200:
                self.scope.governor.cache_put(cache_key, (resp.status, rh, data), ttl=30)
            self.send_response(resp.status, resp.reason)
            for k, v in rh:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-CyberOps-Evidence", eid)
            self.end_headers()
            if method != "HEAD":
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass
            conn.close()
            self.scope.governor.release(host_only)
            self.scope.log(method, raw_url, host_only, "allow", reason, resp.status, self.headers, eid=eid)
        except Exception as e:
            self.scope.governor.release(host_only)
            self.scope.log(method, raw_url, host_only, "error", str(e)[:120], 502, self.headers, eid=eid)
            try:
                self._deny(502, json.dumps({"error": "upstream failed", "evidence_id": eid}))
            except Exception:
                pass


def main():
    ap = argparse.ArgumentParser(description="cyber-ops allowlisting scope proxy")
    ap.add_argument("--scope", required=True, help="path to run's scope.json")
    ap.add_argument("--run-dir", required=True, help="path to run dir (STOP/state.json)")
    ap.add_argument("--audit", required=True, help="path to audit.jsonl")
    ap.add_argument("--listen", default="127.0.0.1:8899")
    args = ap.parse_args()

    host, port = args.listen.split(":")
    scope = Scope(Path(args.scope), Path(args.run_dir), Path(args.audit))
    ProxyHandler.scope = scope
    srv = ThreadingHTTPServer((host, int(port)), ProxyHandler)
    print(f"scope proxy listening on {host}:{port}")
    print(f"  in_scope={scope.in_scope}  out_of_scope={scope.out_of_scope}")
    print(f"  rate_limit={scope.rate_limit}  audit={args.audit}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()


if __name__ == "__main__":
    main()
