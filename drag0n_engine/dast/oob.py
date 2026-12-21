"""Out-of-band (OOB / OAST) detection core — B2.5a, SSRF tier (§1-compliant).

A callback is unambiguous proof: inject a unique canary URL, and if the target
reaches out to it, only the vulnerability could have caused that. This module is the
collector-agnostic core — a `Canary` model, an `OOBClient` protocol (satisfied by a
real Interactsh client or the in-memory mock here), a pure `correlate`, and the SSRF
runner.

SSRF tier is INSIDE the §1 contract: the injected payload is a **benign URL**
(`http://<canary>/`) — we ask the app to fetch a harmless address; if it does, that's
SSRF. No command, no query, no evasion — the same spirit as the inert XSS marker. The
exploit-payload OOB classes (blind cmdi / SQLi-DNS / XXE) are NOT here; they are gated
behind an explicit opt-in (see `claude/drag0n-b2-5-oob-design.md`, Tier B) and not built
until the user opts in.

Abstain, never clean: a param with no callback is NOT proven safe (SSRF may need a
scheme/host the canary didn't match) — it is recorded as tested, never as "no vuln".
"""
from __future__ import annotations

import secrets as _secrets
import time
from dataclasses import dataclass
from typing import Callable

from ..findings import Finding
from ..scope import ScopeError
from .active import ActiveResult, is_auth_wall
from .http import with_query


@dataclass
class Canary:
    id: str
    host: str
    url: str


class MockOOBClient:
    """In-memory OOB client for tests. `fire(host|id)` simulates the target contacting
    the canary (a back-end request); `poll()` returns the ids that have fired."""
    def __init__(self, domain: str = "oob.test.invalid"):
        self._domain = domain
        self._by_host: dict = {}
        self._fired: set = set()

    def new_canary(self) -> Canary:
        cid = _secrets.token_hex(6)
        host = f"{cid}.{self._domain}"
        self._by_host[host] = cid
        return Canary(id=cid, host=host, url=f"http://{host}/")

    def fire(self, host_or_id: str) -> None:
        self._fired.add(self._by_host.get(host_or_id, host_or_id))

    def poll(self) -> set:
        return set(self._fired)

    def close(self) -> None:
        pass


_OOB_META = {
    "ssrf": ("CWE-918", "Server-Side Request Forgery (confirmed)",
             "Validate/allowlist outbound request targets; block internal addresses; "
             "do not fetch user-supplied URLs where not required."),
    "cmdi": ("CWE-78", "Blind OS command injection (confirmed)",
             "Never pass user input to a shell; use parameterized exec APIs with an "
             "argument vector (no shell), and an allowlist of permitted operations."),
}


def _cmdi_payloads(host: str) -> list:
    """Benign command-injection canaries for several shell contexts. Each merely makes
    a lookup to our canary host — NEVER a destructive command. Gated behind
    allow_oob_exploit (see run_cmdi_oob)."""
    u = f"http://{host}/d"
    return [f";curl {u};", f"|curl {u}", f"$(curl {u})", f"`curl {u}`", f"&nslookup {host}&"]


def _mk_oob_finding(url: str, param: str, kind: str, canary_id: str) -> Finding:
    cwe, title, remediation = _OOB_META.get(
        kind, ("CWE-918", f"Out-of-band interaction ({kind})", "Validate outbound requests."))
    return Finding(
        title=f"{title} in '{param}'",
        target=url, source_tool="dast",
        evidence={"type": f"dast-oob-{kind}", "param": param, "location": "query",
                  "verdict": "validated", "canary": canary_id,
                  "poc": (f"a unique canary injected at '{param}' received an out-of-band "
                          f"callback — the target contacted our collector"),
                  "evidence_ids": ["oob-" + canary_id]},
        cwe=cwe, severity="high", confidence=0.95, status="validated",
        description=(f"Parameter '{param}': an out-of-band canary injected here triggered a "
                     f"callback to our collector — proof the server made a request it should "
                     f"not. Benign URL canary only; nothing fetched or changed on our side."),
        remediation=remediation,
    )


def correlate(mapping: dict, fired: set) -> list:
    """Pure: map fired canary ids back to their injection point → validated findings.

    mapping: canary_id -> (url, param, kind). A fired id with no mapping is ignored
    (not ours / stale). One finding per fired, mapped canary.
    """
    out = []
    for cid in fired:
        if cid in mapping:
            url, param, kind = mapping[cid]
            out.append(_mk_oob_finding(url, param, kind, cid))
    return out


def run_ssrf_oob(points, scope, send: Callable, oob, *,
                 max_requests: int = 200, settle: float = 2.0,
                 allow_state_changing: bool = False) -> ActiveResult:
    """SSRF via OOB (Tier A, in-contract). Inject a benign canary URL per query point,
    let the target settle, then poll the collector. A callback = validated SSRF."""
    res = ActiveResult()
    mapping: dict = {}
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
            c = oob.new_canary()
            r = send("GET", with_query(p.url, p.param, c.url))
            res.requests_made += 1
            if not r.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(r):
                res.auth_required += 1
                continue
            res.tested += 1
            mapping[c.id] = (p.url, p.param, "ssrf")
        except ScopeError:
            res.inconclusive += 1
            continue

    if mapping:
        if settle > 0:
            time.sleep(settle)   # give the target time to make the back-end request
        res.findings.extend(correlate(mapping, oob.poll()))

    _append_oob_coverage(res, "oob-ssrf")
    return res


def _append_oob_coverage(res: ActiveResult, stage: str) -> None:
    callbacks = len([f for f in res.findings if f.status == "validated"])
    res.findings.append(Finding(
        title=f"DAST {stage} coverage",
        target="(oob checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": stage, "tested": res.tested,
                  "inconclusive": res.inconclusive, "auth_required": res.auth_required,
                  "requests": res.requests_made, "capped": res.capped, "callbacks": callbacks},
        severity="informational", confidence=0.9, status="candidate",
        description=(f"{stage} checks: tested {res.tested} query param(s); {callbacks} "
                     f"callback(s); {res.auth_required} behind an auth wall; "
                     f"{res.inconclusive} inconclusive. A param with no callback is NOT "
                     f"proven safe."),
    ))


def run_cmdi_oob(points, scope, send: Callable, oob, *, allow_oob_exploit: bool = False,
                 max_requests: int = 200, settle: float = 2.0,
                 allow_state_changing: bool = False) -> ActiveResult:
    """Blind OS command injection via OOB — EXPLOIT TIER, GATED.

    This injects working (if benign) command-injection payloads, so it is OFF unless
    the caller passes allow_oob_exploit=True (wired to --confirm-oob-exploit AND a scope
    allow_oob_exploit:true). Disabled → nothing is sent; an honest coverage note says so.
    Enabled → one canary per point, benign lookup payloads across shell contexts; a
    callback = validated command injection.
    """
    res = ActiveResult()
    if not allow_oob_exploit:
        res.findings.append(Finding(
            title="DAST oob-cmdi coverage",
            target="(oob checks)", source_tool="dast",
            evidence={"type": "coverage", "stage": "oob-cmdi", "tested": 0,
                      "enabled": False},
            severity="informational", confidence=0.9, status="candidate",
            description=("OOB command-injection (exploit tier) is DISABLED — it requires "
                         "--confirm-oob-exploit AND scope allow_oob_exploit:true. No "
                         "command-injection payloads were sent."),
        ))
        return res

    mapping: dict = {}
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
        c = oob.new_canary()
        sent_ok = False
        for payload in _cmdi_payloads(c.host):
            if res.requests_made >= max_requests:
                res.capped = True
                break
            try:
                r = send("GET", with_query(p.url, p.param, payload))
                res.requests_made += 1
                if not r.ok:
                    res.inconclusive += 1
                    continue
                if is_auth_wall(r):
                    res.auth_required += 1
                    continue
                sent_ok = True
            except ScopeError:
                res.inconclusive += 1
                continue
        if sent_ok:
            res.tested += 1
            mapping[c.id] = (p.url, p.param, "cmdi")

    if mapping:
        if settle > 0:
            time.sleep(settle)
        res.findings.extend(correlate(mapping, oob.poll()))
    _append_oob_coverage(res, "oob-cmdi")
    return res
