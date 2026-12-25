"""Open-redirect check (B2.18), detection-only, §1-compliant.

A parameter whose value becomes the target of an HTTP redirect lets an attacker
send a victim to an off-origin site (phishing, token leak via Referer). The check
is the honest, non-destructive one:

* **Non-destructive.** One GET per point with a benign off-origin marker URL in the
  parameter. We never follow the redirect and never request the marker host — we
  only read the Location header the target itself returns.
* **candidate → validated.** `validated` ONLY when the target answers 3xx with a
  Location whose host IS our attacker-controlled marker host (the app literally
  sent the user off-origin). A marker URL echoed into a client-side redirect
  context (meta-refresh / JS `location`) in the body is a `candidate` — the real
  redirect happens in the browser, unconfirmed server-side.
* **No evasion.** One straight off-origin URL. We do NOT try allowlist-bypass
  tricks (`https://evil/?allowed-url`, `//evil`, double-encoding) — defeating a
  weak allowlist is evasion, outside the contract. So an app with even a sloppy
  allowlist that rejects our plain probe is reported as not-redirecting, honestly,
  not bypassed. (A documented recall boundary, not a silent miss.)

Pure detection logic (no network); the runner injects the sender.
"""
from __future__ import annotations

import re as _re
import secrets as _secrets
from typing import Callable
from urllib.parse import urlparse

from ..findings import Finding
from ..scope import ScopeError
from .active import ActiveResult, is_auth_wall
from .http import with_query

# A syntactically valid, obviously off-origin URL on a host that cannot be ours or
# the target's. We only ever read it back out of a Location header; it is never
# requested, so the host need not resolve.
_MARKER_TLD = "drag0n-openredirect-check.invalid"


def make_redirect_probe() -> tuple[str, str]:
    """Return (marker_host, payload_url). The host carries a nonce so a reflected
    Location is unambiguously ours, not a coincidence."""
    marker_host = f"{_secrets.token_hex(4)}.{_MARKER_TLD}"
    return marker_host, f"https://{marker_host}/drag0n"


def host_of(location: str) -> str:
    """Host a Location header points at. Handles absolute, protocol-relative
    (//host/..), and relative (/path → no host). Pure."""
    loc = (location or "").strip()
    if not loc:
        return ""
    # protocol-relative //host/path → give urlparse a scheme to find the netloc
    if loc.startswith("//"):
        return urlparse("http:" + loc).netloc
    return urlparse(loc).netloc


def analyze_redirect(marker_host: str, resp) -> tuple[str, str]:
    """Classify a redirect probe response. Pure.

    validated — 3xx whose Location host is our marker host (open redirect proven).
    candidate — marker URL appears in a client-side redirect context in the body.
    none — same-origin redirect, no redirect, or marker absent.
    """
    if 300 <= getattr(resp, "status", 0) < 400:
        loc = resp.headers.get("Location", resp.headers.get("location", "")) \
            if getattr(resp, "headers", None) else ""
        host = host_of(loc)
        if host and marker_host.lower() == host.lower():
            return ("validated",
                    f"HTTP {resp.status} Location sends the user to attacker-controlled "
                    f"host '{host}' (off-origin)")
    body = getattr(resp, "body", "") or ""
    if marker_host and marker_host in body:
        # The marker must sit INSIDE an actual client-side redirect SINK, not merely
        # be co-present somewhere on a page that happens to also contain the word
        # "location" in unrelated inline JS (true of almost every WordPress page —
        # the cause of the ?p= open-redirect false-positive storm). Require the
        # marker within a meta-refresh content=...url=, or assigned to
        # (window.)location / location.href / location.replace|assign(...).
        mh = _re.escape(marker_host)
        meta = _re.search(
            r'http-equiv\s*=\s*["\']?\s*refresh[^>]*content\s*=\s*["\'][^"\']*' + mh,
            body, _re.I)
        js = _re.search(
            r'(?:window\.)?location(?:\.(?:href|replace|assign))?\s*(?:=|\()\s*'
            r'["\'][^"\']*' + mh, body, _re.I)
        if meta or js:
            return ("candidate",
                    "marker URL sits inside a client-side redirect sink "
                    "(meta-refresh / JS location) — browser-side, unconfirmed")
        return ("none",
                "marker value reflected in the body but not inside a redirect sink — "
                "not an open redirect (e.g. echoed into a canonical link)")
    return "none", ""


def _mk_finding(param: str, url: str, verdict: str, note: str, poc: str = "") -> Finding:
    sev, conf, status = ("medium", 0.9, "validated") if verdict == "validated" \
        else ("low", 0.5, "candidate")
    ev = {"type": "dast-open-redirect", "param": param, "location": "query",
          "verdict": verdict, "note": note}
    if verdict == "validated":
        ev["poc"] = poc
        ev["evidence_ids"] = ["redir-" + _secrets.token_hex(4)]
    return Finding(
        title=f"Open redirect ({'confirmed' if status == 'validated' else 'candidate'}) in '{param}'",
        target=url, source_tool="dast", evidence=ev,
        cwe="CWE-601", severity=sev, confidence=conf, status=status,
        description=(f"Parameter '{param}': {note}. Probe is a single benign off-origin "
                     f"URL; the redirect was never followed. "
                     f"{'Confirmed by the Location header.' if verdict == 'validated' else 'Review.'}"),
        remediation=("Validate redirect targets against an allowlist of absolute, "
                     "same-origin paths; reject absolute/protocol-relative URLs."),
    )


def run_redirect_checks(points, scope, send: Callable, *, max_requests: int = 300,
                        allow_state_changing: bool = False) -> ActiveResult:
    """Open-redirect check over query-param points. One off-origin probe per point;
    validated only on a 3xx Location to our marker host."""
    res = ActiveResult()
    for p in points:
        if not getattr(p, "param", ""):
            continue
        if p.location != "query":
            if p.location in ("body", "cookie", "header") and not allow_state_changing:
                res.skipped_state_changing += 1
            continue
        if res.requests_made >= max_requests:
            res.capped = True
            break
        try:
            marker_host, payload = make_redirect_probe()
            r = send("GET", with_query(p.url, p.param, payload))
            res.requests_made += 1
            if not r.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(r):
                res.auth_required += 1
                continue
            verdict, note = analyze_redirect(marker_host, r)
            if verdict == "none":
                res.tested += 1
                continue
            res.tested += 1
            poc = f"GET {with_query(p.url, p.param, payload)} -> HTTP {r.status} Location to {marker_host}"
            res.findings.append(_mk_finding(p.param, p.url, verdict, note, poc))
        except ScopeError:
            res.inconclusive += 1
            continue
    res.findings.append(Finding(
        title="DAST open-redirect coverage",
        target="(redirect checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": "redirect", "tested": res.tested,
                  "inconclusive": res.inconclusive, "auth_required": res.auth_required,
                  "requests": res.requests_made, "capped": res.capped},
        severity="informational", confidence=0.9, status="candidate",
        description=(f"Open-redirect checks: tested {res.tested} query param(s) across "
                     f"{res.requests_made} request(s); {res.auth_required} behind an auth "
                     f"wall; {res.inconclusive} inconclusive. No allowlist-bypass attempted "
                     f"(no evasion)."),
    ))
    return res
