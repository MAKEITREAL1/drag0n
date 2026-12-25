"""NoSQL injection detection (B2.19) — MongoDB-style `$where` / logic injection.

Mirrors drag0n's SQL approach for document stores. Two checks, detection-only and
non-destructive:

* **Error-based** — a broken `$where` / JS expression surfaces a Mongo/MarsDB/parser
  error absent from the baseline → `validated`.
* **Boolean-differential** — inject a logic tautology (`… || '1'=='1'`) vs its negation
  (`… || '1'=='2'`); if exactly one branch matches the baseline result set and the other
  diverges, that is a NoSQL boolean. Same precision gates as blind SQL (B2.15):
  status-consistency + two-pair reproduction. There is no time-based tier here (DBMS- and
  driver-specific, risky), so a reproduced boolean WITHOUT an error is reported as a
  CANDIDATE, not validated — keeping precision high and honest.

Value-based injection only (into the parameter value, the `$where` string-concat vector —
Juice Shop JS-03/04/05). Operator-injection via the parameter NAME (`p[$ne]=`) is a
separate vector, not covered here.
"""
from __future__ import annotations

import re
import secrets as _secrets
from typing import Callable

from ..findings import Finding
from ..scope import ScopeError
from .active import ActiveResult, is_auth_wall
from .blind import _same
from .http import with_query

# NoSQL-SPECIFIC error signatures only. The previous list also carried generic
# JS/parser errors — SyntaxError, "not a function", "unexpected token",
# "unterminated string", "failed to parse" — which are NOT NoSQL-specific: a
# reflected quote that trips any inline JS, or a generic framework 500 page, emits
# them with no database involved. On their own they validated a "NoSQL injection"
# on ordinary pages (the same cry-wolf class as a time-SQLi on a static CDN asset).
# A real Mongo/engine error always carries one of these engine-specific markers, so
# keeping only these holds precision without losing a genuine NoSQL error.
_NOSQL_SIGNATURES = [re.compile(p, re.I) for p in (
    r"mongo\w*error", r"MongoServerError", r"MongoNetworkError", r"\$where",
    r"\bBSON\b", r"marsdb", r"\bE11000\b", r"CastError",
)]

# Breaks a JS `$where` string context to elicit a parser/engine error.
_NOSQL_ERR_PROBE = "'\"`"

# Two independent tautology/contradiction pairs per context (reproduction gate).
_NOSQL_BOOL_CONTEXTS = [
    ("logic", [("{v} || true", "{v} || false"),
               ("{v} || 4==4", "{v} || 4==5")]),
    ("squote", [("{v}' || '1'=='1", "{v}' || '1'=='2"),
                ("{v}' || '7'=='7", "{v}' || '7'=='8")]),
]


def detect_nosql_error(baseline, probe) -> tuple:
    """True + matched pattern if the probe body carries a NoSQL error signature the
    baseline does not. Pure."""
    bl, pr = (baseline.body or ""), (probe.body or "")
    for rx in _NOSQL_SIGNATURES:
        if rx.search(pr) and not rx.search(bl):
            return True, rx.pattern
    return False, ""


def nosql_boolean_verdict(base, true_r, false_r) -> tuple:
    """Classify a NoSQL boolean pair. Handles either orientation (`|| true` may open the
    filter OR match baseline, depending on the sink). Pure."""
    if not (base.status == true_r.status == false_r.status):
        return "none", "HTTP status differs across payloads — input validation, not injection"
    if _same(true_r, false_r):
        return "none", ""
    tb, fb = _same(base, true_r), _same(base, false_r)
    if tb != fb:   # exactly one branch matches baseline; the other diverges
        return "validated", "one boolean branch matches baseline while the other diverges"
    return "candidate", "neither/both branches align with baseline — unclear"


def _mk(p, status: str, note: str, poc: str = "") -> Finding:
    sev, conf = ("high", 0.9) if status == "validated" else ("medium", 0.5)
    ev = {"type": "dast-nosqli", "param": p.param, "location": p.location,
          "verdict": status, "note": note}
    if status == "validated":
        ev["poc"] = poc
        ev["evidence_ids"] = ["nosqli-" + _secrets.token_hex(4)]
    return Finding(
        title=f"NoSQL injection ({'confirmed' if status == 'validated' else 'candidate'}) in '{p.param}'",
        target=p.url, source_tool="dast", evidence=ev, cwe="CWE-943",
        severity=sev, confidence=conf, status=status,
        description=f"Parameter '{p.param}': {note}. Detection-only (logic/error probes).",
        remediation=("Use typed query operators / an ODM with parameterized queries; never "
                     "build a `$where` or query from concatenated user input; validate input types."),
    )


def _coverage(res: ActiveResult) -> Finding:
    return Finding(
        title="DAST NoSQL-injection coverage", target="(nosqli checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": "nosqli", "tested": res.tested,
                  "inconclusive": res.inconclusive, "auth_required": res.auth_required,
                  "requests": res.requests_made, "capped": res.capped},
        severity="informational", confidence=0.9, status="candidate",
        description=(f"NoSQL-injection checks: tested {res.tested} query param(s); "
                     f"{res.auth_required} behind an auth wall; {res.inconclusive} "
                     f"inconclusive. A param with no signal is NOT proven safe."),
    )


def run_nosqli_checks(points, scope, send: Callable, *, max_requests: int = 400,
                      allow_state_changing: bool = False) -> ActiveResult:
    """Error-based + boolean-reproduction NoSQL injection over query params."""
    res = ActiveResult()
    for p in points:
        if not getattr(p, "param", ""):
            continue
        if p.location != "query":
            if p.location in ("body", "cookie", "header") and not allow_state_changing:
                res.skipped_state_changing += 1
            continue
        if res.requests_made + 3 > max_requests:
            res.capped = True
            break
        try:
            base1 = send("GET", with_query(p.url, p.param, "1"))
            res.requests_made += 1
            if not base1.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(base1):
                res.auth_required += 1
                continue
            base2 = send("GET", with_query(p.url, p.param, "1"))
            res.requests_made += 1
            if not base2.ok or not _same(base1, base2):
                res.inconclusive += 1   # non-deterministic → can't trust a differential
                continue

            # --- error-based ---
            err_r = send("GET", with_query(p.url, p.param, "1" + _NOSQL_ERR_PROBE))
            res.requests_made += 1
            if err_r.ok and not is_auth_wall(err_r):
                is_err, sig = detect_nosql_error(base1, err_r)
                if is_err:
                    res.tested += 1
                    poc = (f"GET {with_query(p.url, p.param, '1' + _NOSQL_ERR_PROBE)} -> NoSQL "
                           f"error /{sig}/ absent in baseline")
                    res.findings.append(_mk(p, "validated",
                                            f"NoSQL error signature /{sig}/ triggered, absent in baseline", poc))
                    continue

            # --- boolean reproduction (two pairs per context, short-circuited) ---
            reproduced, first_poc = False, ""
            for _name, pairs in _NOSQL_BOOL_CONTEXTS:
                if res.requests_made + 2 > max_requests:
                    res.capped = True
                    break
                verdicts, errored = [], False
                for t_tmpl, f_tmpl in pairs:
                    if res.requests_made + 2 > max_requests:
                        res.capped = True
                        errored = True
                        break
                    tr = send("GET", with_query(p.url, p.param, t_tmpl.format(v="1")))
                    fr = send("GET", with_query(p.url, p.param, f_tmpl.format(v="1")))
                    res.requests_made += 2
                    if not (tr.ok and fr.ok):
                        errored = True
                        break
                    v, _n = nosql_boolean_verdict(base1, tr, fr)
                    verdicts.append(v)
                    if not first_poc:
                        first_poc = (f"TRUE  {with_query(p.url, p.param, t_tmpl.format(v='1'))}\n"
                                     f"FALSE {with_query(p.url, p.param, f_tmpl.format(v='1'))}")
                    if len(verdicts) == 1 and v != "validated":
                        break   # nothing to reproduce
                if not errored and len(verdicts) == len(pairs) and all(x == "validated" for x in verdicts):
                    reproduced = True
                    break

            res.tested += 1
            if reproduced:
                # No error/time proof → candidate, not validated (honest, precision-first).
                res.findings.append(_mk(p, "candidate",
                                        "NoSQL boolean differential reproduced across two payload "
                                        "pairs — likely injectable; confirm manually", first_poc))
        except ScopeError:
            res.inconclusive += 1
            continue

    res.findings.append(_coverage(res))
    return res
