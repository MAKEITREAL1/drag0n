"""Scope-gated HTTP sender for DAST active checks.

The one place active checks reach the network. It enforces, on EVERY request:

  * scope — ``scope.check(url)`` must pass, or the request is refused (defense in
    depth: surface points are already in-scope, but a check must never be able to
    reach off-scope even by constructing a URL);
  * method — only GET/HEAD/OPTIONS unless ``allow_state_changing`` is explicitly
    passed (which the engine only sets when scope + CLI gates are all on);
  * rate — one request per ``1/rate_limit_per_host`` seconds, so a run stays polite.

A failed request (network error, blocked, timeout) returns a Resp with
``ok=False`` and a reason — NEVER an exception that a caller might read as "no
finding". The caller turns that into an honest "inconclusive / not tested".

The sender is a plain callable so tests inject a fake responder and never touch
the network.
"""
from __future__ import annotations

import http.client
import os
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

from ..scope import Scope, ScopeError

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

# Transport failures that a keep-alive/pooled connection can hit transiently —
# the proxy or target dropped a reused connection under load. These are worth a
# bounded retry on a fresh connection; the old behaviour (one try → abstain) turned
# every flaky reset into a spurious "inconclusive".
_TRANSIENT_ERRORS = (
    http.client.RemoteDisconnected,   # server closed a kept-alive conn (BadStatusLine)
    http.client.BadStatusLine,
    http.client.IncompleteRead,
    ConnectionResetError,
    ConnectionAbortedError,
    BrokenPipeError,
)


def _is_transient(exc: BaseException) -> bool:
    """True for a transport drop worth retrying. A TIMEOUT is deliberately NOT
    transient: elapsed time is the signal the blind-SQLi checks depend on, so a
    slow/timed-out response must never be silently retried away."""
    e = exc
    if isinstance(e, urllib.error.URLError) and isinstance(e.reason, BaseException):
        e = e.reason
    if isinstance(e, (socket.timeout, TimeoutError)):
        return False
    return isinstance(e, _TRANSIENT_ERRORS)

# Signatures of drag0n's OWN scope proxy refusing a request (vs the target's own
# 403). A proxy refusal must surface loudly (inconclusive), never be mistaken for
# a target auth/authz wall.
_PROXY_REFUSAL_MARKERS = ("egress refused", "out of scope", "not_in_scope", "out_of_scope")


def _is_proxy_refusal(status: int, body: str) -> bool:
    if status != 403:
        return False
    b = (body or "")[:400].lower()
    return any(m in b for m in _PROXY_REFUSAL_MARKERS)


@dataclass
class Resp:
    status: int = 0
    headers: dict = field(default_factory=dict)
    body: str = ""
    elapsed: float = 0.0
    url: str = ""
    ok: bool = True        # False => request did not complete; treat as abstain
    error: str = ""

    @property
    def content_type(self) -> str:
        return str(self.headers.get("Content-Type", self.headers.get("content-type", ""))).lower()


def with_query(url: str, param: str, value: str) -> str:
    """Return `url` with `param` set to `value` in its query string (pure)."""
    parts = urlparse(url)
    q = dict(parse_qsl(parts.query, keep_blank_values=True))
    q[param] = value
    return urlunparse(parts._replace(query=urlencode(q)))


# File extensions a server returns as static bytes (no server-side query handling),
# and CDN/infra path prefixes that are never the target application. A query param
# on these — a ?ver= cache-buster on a stylesheet, Cloudflare's ?ray= on
# /cdn-cgi/ — is NOT injectable surface: probing it only manufactures false
# positives, e.g. a time-based "SQLi" on a static .js served from a CDN edge, where
# the latency is pure network jitter, not a query sleeping. Active injection checks
# skip these points and disclose the exclusion (never counted as "clean").
_STATIC_EXTENSIONS = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".webp", ".ico", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg", ".pdf", ".zip", ".gz", ".tgz",
)
_INFRA_PATH_MARKERS = ("/cdn-cgi/",)


def is_probably_static(url: str) -> bool:
    """True if the URL's PATH is a static asset or CDN/infra endpoint — not
    injectable application surface. Pure. Judges the path only (ignores the query),
    so '/app.css?ver=1' is static but '/download?file=x.css' is not (its path is
    '/download')."""
    try:
        path = urlparse(url).path.lower()
    except Exception:
        return False
    if any(m in path for m in _INFRA_PATH_MARKERS):
        return True
    return path.endswith(_STATIC_EXTENSIONS)


def identity_headers(cookie: str = "", bearer: str = "",
                     header_list: Optional[list] = None) -> dict:
    """Assemble auth headers for an identity (pure, testable).

    cookie -> 'Cookie'; bearer -> 'Authorization: Bearer ...'; each 'K: V' in
    header_list -> that header. These are CREDENTIALS: the sender holds them in
    memory only; they are never written into a finding, report, or log.
    """
    h: dict = {}
    if cookie.strip():
        h["Cookie"] = cookie.strip()
    if bearer.strip():
        h["Authorization"] = f"Bearer {bearer.strip()}"
    for item in (header_list or []):
        if ":" in item:
            k, v = item.split(":", 1)
            if k.strip():
                h[k.strip()] = v.strip()
    return h


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Do NOT follow 3xx — return the redirect response as-is (via HTTPError) so an
    open-redirect check can read the Location header the target returned."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_sender(scope: Scope, timeout: int = 15, extra_headers: Optional[dict] = None,
                opener=None, direct: bool = False, follow_redirects: bool = True):
    """Build the default sender (urllib through the scope proxy, rate-limited).

    extra_headers (e.g. an authenticated identity's Cookie/Authorization) are
    merged into every request, so an authenticated scan runs as that identity.
    opener is injectable for tests; the default routes through the scope proxy.

    direct=True skips the proxy (urllib talks straight to the host) — for
    read-only recon like the OpenAPI spec fetch, which the threaded scope proxy
    chokes on for large responses. Scope is still enforced by scope.check() on
    every request, so a direct sender can never reach off-scope.
    """
    proxy = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
    if opener is None:
        handlers = [urllib.request.ProxyHandler({})] if direct \
            else [urllib.request.ProxyHandler({"http": proxy, "https": proxy})]
        if not follow_redirects:
            handlers.append(_NoRedirectHandler())
        opener = urllib.request.build_opener(*handlers)
    base_headers = dict(extra_headers or {})
    rate = max(1, int(getattr(scope.limits, "rate_limit_per_host", 5) or 5))
    min_interval = 1.0 / rate
    last = {"t": 0.0}
    # Bounded retries on transient transport drops (idempotent methods only).
    max_retries = max(0, int(os.getenv("DRAG0N_DAST_RETRIES", "2")))

    def send(method: str, url: str, *, headers: Optional[dict] = None,
             data: Optional[bytes] = None, allow_state_changing: bool = False) -> Resp:
        ok, reason = scope.check(url)
        if not ok:
            raise ScopeError(f"DAST sender refused out-of-scope URL '{url}': {reason}")
        m = (method or "GET").upper()
        if m not in _SAFE_METHODS and not allow_state_changing:
            raise ValueError(f"DAST sender refused state-changing method {m} (gate off)")

        wait = min_interval - (time.monotonic() - last["t"])
        if wait > 0:
            time.sleep(wait)
        last["t"] = time.monotonic()

        merged = dict(base_headers)
        merged.update(headers or {})   # per-request headers win over identity defaults
        req = urllib.request.Request(url, method=m, data=data, headers=merged)

        # Retry a transient transport drop on a fresh connection, but ONLY for
        # idempotent methods (a state-changing request is never silently re-sent)
        # and NEVER for a timeout (its elapsed time is signal, not noise).
        safe = m in _SAFE_METHODS
        attempt = 0
        while True:
            t0 = time.monotonic()
            try:
                with opener.open(req, timeout=timeout) as fh:
                    raw = fh.read(2_000_000)   # cap body; we only need signatures/markers
                    body = raw.decode("utf-8", "replace")
                    return Resp(status=fh.status, headers=dict(fh.headers), body=body,
                                elapsed=time.monotonic() - t0, url=url, ok=True)
            except urllib.error.HTTPError as e:
                # An HTTP error status is still a real response we can analyze.
                body = ""
                try:
                    body = e.read(2_000_000).decode("utf-8", "replace")
                except Exception:
                    pass
                if _is_proxy_refusal(e.code, body):
                    # Our own scope proxy refused this host — loud, never a silent
                    # "auth-blocked"/"clean". Means proxy misconfig or truly off-scope.
                    return Resp(status=e.code, url=url, ok=False,
                                error="scope proxy refused this host (out of scope / proxy misconfig)",
                                elapsed=time.monotonic() - t0)
                return Resp(status=e.code, headers=dict(e.headers or {}), body=body,
                            elapsed=time.monotonic() - t0, url=url, ok=True)
            except Exception as e:                  # network/timeout/blocked -> abstain
                if safe and attempt < max_retries and _is_transient(e):
                    attempt += 1
                    time.sleep(min(0.2 * (2 ** (attempt - 1)), 1.0))  # 0.2s, 0.4s, …
                    continue
                err = str(e)[:200]
                if attempt:
                    err = f"{err} (after {attempt} retr{'y' if attempt == 1 else 'ies'})"
                return Resp(url=url, ok=False, error=err, elapsed=time.monotonic() - t0)

    return send
