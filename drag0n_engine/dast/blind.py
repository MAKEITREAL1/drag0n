"""Blind SQL injection — boolean + time-based differential (B2.3), detection-only.

Error-based SQLi (active.py) only catches apps that leak a DB error. Blind SQLi
infers the flaw from *behaviour* when the app shows no error:

* **Boolean-based** — append a TRUE condition (``AND 1=1``) and a FALSE one
  (``AND 1=2``). If the TRUE response matches the benign baseline and the FALSE
  response differs, the parameter is injectable. The conditions are read-only and
  use ``AND`` (narrows a SELECT), never ``OR`` (which could widen a set) — nothing
  is read out or changed.
* **Time-based** — append a conditional delay (``SLEEP(d)`` / ``pg_sleep(d)``) and
  measure. The honesty hazard is obvious: a slow server is not a vulnerability. So
  every delay probe is paired with a ``SLEEP(0)`` **control**, and a verdict needs
  the delay probes to consistently exceed baseline+threshold WHILE the control does
  not. A server that's just slow fails that test and we abstain.

Both obey the §1 contract: non-destructive probes (a delay or a boolean changes no
data), scope-gated via the sender, no evasion (a small set of canonical context
templates — numeric / single-quote — not filter-bypass mutations), candidate→
validated only on a reproducible differential, and any failed request is an
abstain, never "clean".

The verdict functions are pure (operate on responses / latency lists) so the
security logic is unit-tested without network or real sleeps.
"""
from __future__ import annotations

import secrets as _secrets
import statistics
from typing import Callable

from ..findings import Finding
from ..scope import ScopeError
from .active import ActiveResult, is_auth_wall
from .http import Resp, with_query

# Boolean contexts: (name, true_template, false_template); {v} = the base value.
_BOOL_CONTEXTS = [
    ("numeric", "{v} AND 1=1", "{v} AND 1=2"),
    ("squote", "{v}' AND '1'='1", "{v}' AND '1'='2"),
]

# Time contexts: (name, delay_template, control_template); {v}=value, {d}=delay.
_TIME_CONTEXTS = [
    ("mysql-numeric", "{v} AND SLEEP({d})", "{v} AND SLEEP(0)"),
    ("mysql-squote", "{v}' AND SLEEP({d})-- -", "{v}' AND SLEEP(0)-- -"),
    ("pg-numeric", "{v} AND (SELECT 1 FROM pg_sleep({d}))",
     "{v} AND (SELECT 1 FROM pg_sleep(0))"),
]


def _same(a: Resp, b: Resp, tol: float = 0.02) -> bool:
    """Two responses look 'the same' (same status, body length within tolerance)."""
    if a.status != b.status:
        return False
    la, lb = len(a.body), len(b.body)
    return abs(la - lb) <= max(2, int(tol * max(la, lb)))


def boolean_verdict(base: Resp, true_r: Resp, false_r: Resp) -> tuple[str, str]:
    """Classic boolean-blind differential. Pure.

    validated — TRUE ≈ baseline and FALSE differs from both (the signature of an
    injectable boolean). candidate — TRUE and FALSE differ but don't line up with
    the baseline cleanly. none — TRUE and FALSE are indistinguishable.
    """
    if _same(true_r, false_r):
        return "none", ""
    if _same(base, true_r) and not _same(base, false_r):
        return ("validated",
                "TRUE condition matches baseline while FALSE differs — boolean-blind differential")
    return ("candidate",
            "TRUE and FALSE responses differ but baseline alignment is unclear — review")


def timing_confirms(base: list, probe: list, control: list, delay: float) -> tuple[str, str]:
    """Time-based differential with a SLEEP(0) control. Pure.

    validated — every delay probe exceeds baseline + 0.6·delay AND the control
    (SLEEP(0)) does NOT (so the latency tracks the injected delay, not a slow box).
    candidate — the median delay probe exceeds the threshold but not every trial.
    none — no delay signal, too few samples, or the control was also slow (noise).
    """
    if len(probe) < 2 or not base:
        return "none", "insufficient timing samples"
    b = statistics.median(base)
    thr = b + delay * 0.6
    if control and statistics.median(control) >= b + delay * 0.5:
        return "none", "SLEEP(0) control was also slow — latency is noise, not injection"
    if all(p >= thr for p in probe):
        return ("validated",
                f"all {len(probe)} delay probes exceeded baseline+{delay * 0.6:.1f}s; "
                f"SLEEP(0) control did not")
    if statistics.median(probe) >= thr:
        return "candidate", "median delay exceeded threshold but not every trial — review"
    return "none", ""


def _mk_finding(param: str, url: str, verdict: str, kind: str, note: str,
                poc: str = "") -> Finding:
    sev, conf, status = ("high", 0.9, "validated") if verdict == "validated" \
        else ("medium", 0.5, "candidate")
    ev = {"type": "dast-sqli-blind", "subtype": kind, "param": param,
          "location": "query", "verdict": verdict, "note": note}
    if verdict == "validated":
        ev["poc"] = poc
        ev["evidence_ids"] = ["blind-" + _secrets.token_hex(4)]
        ev["proof"] = {"method": kind, "detail": poc}
    return Finding(
        title=f"Blind SQL injection ({kind}, "
              f"{'confirmed' if status == 'validated' else 'candidate'}) in '{param}'",
        target=url, source_tool="dast", evidence=ev,
        cwe="CWE-89", severity=sev, confidence=conf, status=status,
        description=(f"Parameter '{param}': {note}. Probes are read-only "
                     f"({'boolean AND' if kind == 'boolean' else 'conditional delay'}) — "
                     f"nothing read out or changed. "
                     f"{'Confirmed by differential.' if verdict == 'validated' else 'Review.'}"),
        remediation="Use parameterized queries / prepared statements; never concatenate input into SQL.",
    )


def run_blind_sqli(points, scope, send: Callable, *, delay: int = 3, samples: int = 2,
                   max_requests: int = 400, allow_state_changing: bool = False) -> ActiveResult:
    """Boolean- then time-based blind SQLi over query-param points.

    Time-based (expensive, with real delays live) runs only where boolean didn't
    already confirm the param, to bound cost. Non-query points are skipped (and
    state-changing ones counted) exactly as the error-based runner does.
    """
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

        confirmed = False
        try:
            # --- auth-wall gate: a 401/403 baseline means we can't test the
            # endpoint's logic; record auth-required (NOT clean) and skip. ---
            probe0 = send("GET", with_query(p.url, p.param, "1"))
            res.requests_made += 1
            if not probe0.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(probe0):
                res.auth_required += 1
                continue

            # --- boolean-based ---
            for _name, t_tmpl, f_tmpl in _BOOL_CONTEXTS:
                if res.requests_made + 3 > max_requests:
                    res.capped = True
                    break
                base = send("GET", with_query(p.url, p.param, "1"))
                tr = send("GET", with_query(p.url, p.param, t_tmpl.format(v="1")))
                fr = send("GET", with_query(p.url, p.param, f_tmpl.format(v="1")))
                res.requests_made += 3
                if not (base.ok and tr.ok and fr.ok):
                    res.inconclusive += 1
                    continue
                verdict, note = boolean_verdict(base, tr, fr)
                if verdict != "none":
                    res.tested += 1
                    poc = (f"TRUE  GET {with_query(p.url, p.param, t_tmpl.format(v='1'))}\n"
                           f"FALSE GET {with_query(p.url, p.param, f_tmpl.format(v='1'))}")
                    res.findings.append(_mk_finding(p.param, p.url, verdict, "boolean", note, poc))
                    if verdict == "validated":
                        confirmed = True
                    break

            # --- time-based (only if boolean didn't confirm) ---
            if not confirmed:
                for _name, d_tmpl, c_tmpl in _TIME_CONTEXTS:
                    need = 2 * samples + 1
                    if res.requests_made + need > max_requests:
                        res.capped = True
                        break
                    base_lat, probe_lat, ctrl_lat = [], [], []
                    failed = False
                    for _ in range(samples):
                        rb = send("GET", with_query(p.url, p.param, "1"))
                        rp = send("GET", with_query(p.url, p.param, d_tmpl.format(v="1", d=delay)))
                        res.requests_made += 2
                        if not (rb.ok and rp.ok):
                            failed = True
                            break
                        base_lat.append(rb.elapsed)
                        probe_lat.append(rp.elapsed)
                    if failed:
                        res.inconclusive += 1
                        continue
                    rc = send("GET", with_query(p.url, p.param, c_tmpl.format(v="1")))
                    res.requests_made += 1
                    if rc.ok:
                        ctrl_lat.append(rc.elapsed)
                    verdict, note = timing_confirms(base_lat, probe_lat, ctrl_lat, delay)
                    if verdict != "none":
                        res.tested += 1
                        poc = (f"delay GET {with_query(p.url, p.param, d_tmpl.format(v='1', d=delay))} "
                               f"→ {probe_lat}s vs baseline {base_lat}s, control {ctrl_lat}s")
                        res.findings.append(_mk_finding(p.param, p.url, verdict, "time", note, poc))
                        break
        except ScopeError:
            res.inconclusive += 1
            continue

    note = (f"Blind SQLi checks: tested {res.tested} result(s) across "
            f"{res.requests_made} request(s); {res.auth_required} param(s) behind an "
            f"auth wall (NOT tested); {res.inconclusive} inconclusive (blocked/errored); "
            f"{res.skipped_state_changing} state-changing point(s) skipped.")
    if res.capped:
        note += f" Request budget {max_requests} reached — coverage partial."
    res.findings.append(Finding(
        title="DAST blind-SQLi coverage",
        target="(blind checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": "blind", "tested": res.tested,
                  "inconclusive": res.inconclusive,
                  "skipped_state_changing": res.skipped_state_changing,
                  "requests": res.requests_made, "capped": res.capped},
        severity="informational", confidence=0.9, status="candidate",
        description=note,
    ))
    return res
