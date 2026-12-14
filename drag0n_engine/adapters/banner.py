"""Error-page / banner version probe — L3.

httpx reads the ``Server`` header and tech-detect from a host's ROOT response.
But some servers suppress the Server header and disclose their product and
version only on an ERROR page — e.g. a Tomcat 404 whose footer reads
"Apache Tomcat/9.0.91". This adapter requests ONE non-existent path per host to
elicit that error page, then runs the same fingerprint extraction over the
Server header AND the response body. Any (product, version) found is emitted as
a candidate "version-banner" finding, which the scan's auto-correlation turns
into candidate CVEs — closing the gap where a version is visible only on an
error page.

Honest and bounded:
  * Exactly ONE extra request per host: a GET to a random non-existent path.
    Non-destructive — no writes, no auth, no injection; it only reads what the
    server volunteers in an error response.
  * Routed through the scope-enforcing proxy (HTTP_PROXY/HTTPS_PROXY), exactly
    like httpx, and it refuses to run if the proxy is down (never bypass scope).
  * A version match is candidate-only; applicability still depends on config.

The network call is injectable (``fetch=``) so the unit tests run with no
network and no proxy.
"""
from __future__ import annotations

import os
import secrets
import urllib.error
import urllib.request
from typing import Callable, Optional
from urllib.parse import urlparse

from ..findings import Finding
from ..proxy_preflight import require_proxy
from ..scope import Scope, ScopeError
from . import fingerprint as _fp

# Cap how much of the error body we read — a footer banner is near the top/end,
# and we never want to pull a huge response through the proxy.
_MAX_BODY = 131072


def is_available() -> bool:
    """Pure-HTTP probe; needs no external binary."""
    return True


def _target_url(target: str) -> tuple[str, str]:
    """Return (base_url, host). A bare host defaults to https://."""
    t = (target or "").strip()
    if "://" in t:
        u = urlparse(t)
        return f"{u.scheme}://{u.netloc}", (u.hostname or "")
    host = t.split("/")[0]
    return f"https://{host}", host.split(":")[0]


def _proxy_env() -> dict:
    proxy = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
    return {"http": proxy, "https": proxy}


def _default_fetch(base_url: str, path: str, scope: Scope, timeout: float):
    """GET base_url+path through the scope proxy. Returns (status, server, body)
    or (None, None, None) on any network error. Fails loud if the proxy is down
    so a scan never silently bypasses scope."""
    proxy = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
    require_proxy(proxy)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler(_proxy_env()))
    req = urllib.request.Request(base_url + path, method="GET",
                                 headers={"User-Agent": "drag0n/0.2 banner-probe"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            server = resp.headers.get("Server")
            body = resp.read(_MAX_BODY).decode("utf-8", "replace")
            return resp.status, server, body
    except urllib.error.HTTPError as e:   # an error page IS the point — read it
        server = e.headers.get("Server") if e.headers else None
        try:
            body = e.read(_MAX_BODY).decode("utf-8", "replace")
        except Exception:
            body = ""
        return e.code, server, body
    except Exception:
        return None, None, None


def run(
    target: str,
    scope: Scope,
    *,
    timeout: float = 30.0,
    artifacts_dir: Optional[str] = None,
    fetch: Optional[Callable] = None,
    path: Optional[str] = None,
    **_kw,
) -> list[Finding]:
    """Probe one error page on ``target`` and emit candidate version findings."""
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"banner refused '{target}': {reason}")
    fetch = fetch or _default_fetch
    base_url, host = _target_url(target)
    if not host:
        return []
    probe_path = path or ("/" + secrets.token_hex(12))

    status, server, body = fetch(base_url, probe_path, scope, timeout)
    if status is None:
        return []   # host unreachable through the proxy; nothing to report

    fps = _fp.extract(server or "", body or "")
    findings: list[Finding] = []
    for fp in fps:
        findings.append(Finding(
            title=f"Version disclosed via error page: {fp.product} {fp.version} ({host})",
            target=host,
            source_tool="banner",
            evidence={
                "type": "version-banner",
                "product": fp.product,          # explicit -> correlation reads it directly
                "version": fp.version,
                "banner": fp.evidence,
                "host": host,
                "probe_path": probe_path,
                "status_code": status,
                "server_header": server or None,
            },
            severity="informational",
            confidence=0.7,
            status="candidate",
            description=(
                f"An error response at {probe_path} (HTTP {status}) disclosed "
                f"{fp.product} {fp.version} (matched: \"{fp.evidence}\"). The root "
                f"page did not expose this version. VERSION DISCLOSURE only — the "
                f"running version is now known; known CVEs for it are correlated "
                f"separately and remain candidate until validated."
            ),
            remediation=("Suppress product/version details in error pages and the "
                         "Server header; keep the component patched."),
        ))
    return findings
