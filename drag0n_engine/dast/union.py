"""UNION-based SQL injection confirmation (B2.20) — in-band proof.

The strongest, least-arguable SQLi evidence: inject `UNION SELECT '<marker>'…` and if the
unique marker comes back in the response, attacker-controlled SQL output reached the page —
confirmed, no inference. Complements the error-based and blind checks by UPGRADING a param
to `validated` with a reproducible in-band PoC.

CRITICAL precision guard — the reflection control: the marker is part of the injected
*value*, so an endpoint that simply echoes input back (any reflective / XSS-style page)
would return the marker with NO SQL executing. Before validating, the same marker is sent as
a BARE value (no UNION syntax); if it still reflects, the page just mirrors input and the
UNION reflection is NOT proof. Only a marker that appears via the UNION payload but NOT via
plain reflection is counted as in-band SQL injection.

Non-destructive and in-contract: a `UNION SELECT` of constant markers is a read-only query —
no data written, no evasion. We brute the column count up to `max_cols` across a couple of
quoting contexts, break on the first reflection, and respect the request budget. No marker
reflected is NOT "not injectable" — a blind injection shows no UNION reflection (recorded,
never called clean).
"""
from __future__ import annotations

import secrets as _secrets
from typing import Callable

from ..findings import Finding
from ..scope import ScopeError
from .active import ActiveResult, is_auth_wall
from .http import with_query


def make_union_marker() -> str:
    return "dr4g0nU" + _secrets.token_hex(5)


# {v} = original value, {cols} = comma-joined marker constants. `-- -` comments the tail.
_UNION_CONTEXTS = [
    ("numeric", "{v} UNION SELECT {cols}-- -"),
    ("squote", "{v}' UNION SELECT {cols}-- -"),
]


def _mk(p, marker: str, ncols: int, payload_url: str) -> Finding:
    return Finding(
        title=f"SQL injection — UNION (confirmed) in '{p.param}'",
        target=p.url, source_tool="dast",
        evidence={"type": "dast-sqli-union", "param": p.param, "location": "query",
                  "verdict": "validated", "marker": marker,
                  "poc": f"GET {payload_url} -> marker '{marker}' reflected ({ncols} column(s))",
                  "evidence_ids": ["union-" + marker[-6:]]},
        cwe="CWE-89", severity="high", confidence=0.97, status="validated",
        description=(f"Parameter '{p.param}': a UNION-injected constant marker was reflected "
                     f"in the response — in-band proof that attacker-controlled SQL output "
                     f"reaches the page ({ncols}-column query)."),
        remediation=("Use parameterized queries / prepared statements; never concatenate user "
                     "input into SQL."),
    )


def run_union_sqli(points, scope, send: Callable, *, max_cols: int = 8,
                   max_requests: int = 400, allow_state_changing: bool = False) -> ActiveResult:
    """UNION-reflection check over query params. Validated only when a unique marker that
    is absent from the baseline appears in a UNION-injected response."""
    res = ActiveResult()
    for p in points:
        if not getattr(p, "param", ""):
            continue
        if p.location != "query":
            if p.location in ("body", "cookie", "header") and not allow_state_changing:
                res.skipped_state_changing += 1
            continue
        if res.requests_made + 1 > max_requests:
            res.capped = True
            break
        try:
            base = send("GET", with_query(p.url, p.param, "1"))
            res.requests_made += 1
            if not base.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(base):
                res.auth_required += 1
                continue
            base_body = base.body or ""
            marker = make_union_marker()
            found = False
            for _ctx, tmpl in _UNION_CONTEXTS:
                if found or res.capped:
                    break
                for ncols in range(1, max_cols + 1):
                    if res.requests_made + 1 > max_requests:
                        res.capped = True
                        break
                    cols = ",".join([f"'{marker}'"] * ncols)
                    purl = with_query(p.url, p.param, tmpl.format(v="1", cols=cols))
                    r = send("GET", purl)
                    res.requests_made += 1
                    if not r.ok:
                        continue
                    if is_auth_wall(r):
                        res.auth_required += 1
                        break
                    if marker in (r.body or "") and marker not in base_body:
                        # Reflection control: send the SAME marker as a BARE value
                        # (no UNION SQL). If it still comes back, the endpoint echoes
                        # input verbatim (reflective/XSS-style) and the marker is NOT
                        # proof a UNION query ran. Only a marker returned via the UNION
                        # payload but NOT via plain reflection is in-band SQL proof.
                        if res.requests_made + 1 > max_requests:
                            res.capped = True
                            break
                        ctrl = send("GET", with_query(p.url, p.param, marker))
                        res.requests_made += 1
                        if (not ctrl.ok) or (marker in (ctrl.body or "")):
                            found = True   # echoed verbatim (or can't disprove) → abstain
                            break
                        res.findings.append(_mk(p, marker, ncols, purl))
                        found = True
                        break
            res.tested += 1
        except ScopeError:
            res.inconclusive += 1
            continue

    res.findings.append(Finding(
        title="DAST UNION-SQLi coverage", target="(union checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": "union", "tested": res.tested,
                  "inconclusive": res.inconclusive, "auth_required": res.auth_required,
                  "requests": res.requests_made, "capped": res.capped},
        severity="informational", confidence=0.9, status="candidate",
        description=(f"UNION-SQLi checks: tested {res.tested} query param(s) up to {max_cols} "
                     f"columns; {res.auth_required} behind an auth wall; {res.inconclusive} "
                     f"inconclusive. No reflection does NOT mean not injectable (blind "
                     f"injection shows no UNION reflection)."),
    ))
    return res
