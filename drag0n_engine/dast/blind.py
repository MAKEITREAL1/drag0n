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
# Two INDEPENDENT payload pairs per context. A real boolean-blind SQLi reproduces
# the same differential for BOTH pairs (the DB evaluates 1=1 and 17=17 as true,
# 1=2 and 17=18 as false). A content coincidence — the app merely handling two
# different input strings differently, with no SQL involved — almost never
# reproduces across an unrelated second pair. Requiring both pairs is the single
# biggest false-positive reducer for boolean-blind.
_BOOL_CONTEXTS = [
    ("numeric", [("{v} AND 1=1", "{v} AND 1=2"),
                 ("{v} AND 17=17", "{v} AND 17=18")]),
    ("squote", [("{v}' AND '1'='1", "{v}' AND '1'='2"),
                ("{v}' AND '7'='7", "{v}' AND '7'='8")]),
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
    # Status-consistency gate: a real boolean-blind SQLi keeps the SAME HTTP status
    # across baseline / TRUE / FALSE — the query executes either way, only the rows
    # returned differ. A status flip (200 vs 400/422/500) means the app validated or
    # errored on the payload STRING itself; that is input validation, not a SQL
    # boolean being evaluated. Treat it as a non-signal, not a differential.
    if not (base.status == true_r.status == false_r.status):
        return "none", "HTTP status differs across payloads — input validation/error, not SQL"
    if _same(true_r, false_r):
        return "none", ""
    if _same(base, true_r) and not _same(base, false_r):
        return ("validated",
                "TRUE matches baseline while FALSE differs at the same HTTP status — boolean-blind differential")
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


def _time_probe(p, send: Callable, delay: int, samples: int) -> tuple:
    """Run the time-based contexts over one param. Returns (verdict, note, poc, nreq).

    Stops at the first context that yields a non-'none' verdict. Pure of res —
    the caller folds nreq into the request budget.
    """
    nreq = 0
    for _name, d_tmpl, c_tmpl in _TIME_CONTEXTS:
        base_lat, probe_lat, ctrl_lat = [], [], []
        failed = False
        for _ in range(samples):
            rb = send("GET", with_query(p.url, p.param, "1"))
            rp = send("GET", with_query(p.url, p.param, d_tmpl.format(v="1", d=delay)))
            nreq += 2
            if not (rb.ok and rp.ok):
                failed = True
                break
            base_lat.append(rb.elapsed)
            probe_lat.append(rp.elapsed)
        if failed:
            continue
        rc = send("GET", with_query(p.url, p.param, c_tmpl.format(v="1")))
        nreq += 1
        if rc.ok:
            ctrl_lat.append(rc.elapsed)
        verdict, note = timing_confirms(base_lat, probe_lat, ctrl_lat, delay)
        if verdict != "none":
            poc = (f"delay GET {with_query(p.url, p.param, d_tmpl.format(v='1', d=delay))} "
                   f"→ {probe_lat}s vs baseline {base_lat}s, control {ctrl_lat}s")
            return verdict, note, poc, nreq
    return "none", "", "", nreq


def run_blind_sqli(points, scope, send: Callable, *, delay: int = 3, samples: int = 2,
                   max_requests: int = 400, allow_state_changing: bool = False) -> ActiveResult:
    """Boolean + time-based blind SQLi over query-param points, CORROBORATED.

    A boolean differential alone is NOT proof — it false-positives on
    non-deterministic endpoints (live/changing data) and non-SQL handling. So a
    boolean signal must survive four gates before it is reported at all:
      1. Stability gate — the baseline is fetched twice; if it isn't stable, the
         boolean differential can't be trusted and the param is inconclusive.
      2. Status-consistency — baseline/TRUE/FALSE must share the same HTTP status;
         a status flip is input validation, not a SQL boolean (in boolean_verdict).
      3. Reproduction gate — the differential must appear for BOTH independent
         payload pairs in a context (1=1/1=2 AND 17=17/17=18). A differential on
         only one pair is the app reacting to the string, not SQL → suppressed.
      4. Time corroboration — a reproduced boolean 'validated' is kept as VALIDATED
         only if a time-based delay (impossible without SQL execution) confirms it;
         otherwise it is downgraded to a candidate labelled "not corroborated".
    Time-based can also validate on its own where boolean stays silent.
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

        try:
            # --- auth-wall gate (also baseline #1) ---
            base1 = send("GET", with_query(p.url, p.param, "1"))
            res.requests_made += 1
            if not base1.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(base1):
                res.auth_required += 1
                continue

            # --- stability gate: a non-deterministic endpoint (live/changing
            # data) makes a boolean differential meaningless. Prove the baseline
            # is stable before trusting any TRUE/FALSE difference. ---
            base2 = send("GET", with_query(p.url, p.param, "1"))
            res.requests_made += 1
            if not base2.ok:
                res.inconclusive += 1
                continue
            if not _same(base1, base2):
                res.inconclusive += 1   # unstable — can't trust a boolean diff, not 'clean'
                continue

            # --- boolean-based: reproduction gate (short-circuited) ---
            # A trustworthy boolean signal must reproduce across BOTH independent
            # payload pairs in a context. But running the second pair on every
            # param would double the request cost for the clean majority that show
            # no differential at all. So we fire the first pair always and the
            # SECOND pair only when the first actually validated — i.e. we spend the
            # reproduction budget only on what is worth reproducing. Clean params
            # cost one pair; only a genuine-looking differential costs two.
            bverdict, bnote, bpoc = "none", "", ""
            for _name, pairs in _BOOL_CONTEXTS:
                if res.requests_made + 2 > max_requests:
                    res.capped = True
                    break
                pair_verdicts, first_poc, errored = [], "", False
                for i, (t_tmpl, f_tmpl) in enumerate(pairs):
                    if i > 0 and res.requests_made + 2 > max_requests:
                        res.capped = True
                        errored = True   # couldn't attempt reproduction → abstain, not report
                        break
                    tr = send("GET", with_query(p.url, p.param, t_tmpl.format(v="1")))
                    fr = send("GET", with_query(p.url, p.param, f_tmpl.format(v="1")))
                    res.requests_made += 2
                    if not (tr.ok and fr.ok):
                        errored = True
                        break
                    v, _n = boolean_verdict(base1, tr, fr)
                    pair_verdicts.append(v)
                    if not first_poc:
                        first_poc = (f"TRUE  GET {with_query(p.url, p.param, t_tmpl.format(v='1'))}\n"
                                     f"FALSE GET {with_query(p.url, p.param, f_tmpl.format(v='1'))}")
                    # Only a clean first-pair differential is worth reproducing. If
                    # the first pair shows no differential, there is nothing to
                    # confirm — stop here and keep the budget for other params.
                    if i == 0 and v != "validated":
                        break
                if errored:
                    res.inconclusive += 1
                    continue
                # Reproduced across EVERY pair (and every pair was run) → trustworthy.
                if len(pair_verdicts) == len(pairs) and all(pv == "validated" for pv in pair_verdicts):
                    bverdict = "validated"
                    bnote = (f"boolean differential reproduced across "
                             f"{len(pairs)} independent payload pairs")
                    bpoc = first_poc
                    break
                # Differential on only some pairs → not reproduced → treat as noise
                # and keep scanning other contexts (don't emit a finding).

            if bverdict == "validated":
                # CORROBORATE: a boolean 'validated' is only trustworthy if a
                # time-based delay confirms it. Otherwise downgrade to candidate.
                if res.requests_made + (2 * samples + 1) <= max_requests:
                    tv, tn, tpoc, nreq = _time_probe(p, send, delay, samples)
                    res.requests_made += nreq
                    res.tested += 1
                    if tv == "validated":
                        res.findings.append(_mk_finding(
                            p.param, p.url, "validated", "boolean",
                            bnote + "; corroborated by a time-based delay", bpoc + "\n" + tpoc))
                    else:
                        res.findings.append(_mk_finding(
                            p.param, p.url, "candidate", "boolean",
                            bnote + "; NOT corroborated by a time-based probe — unconfirmed, "
                            "likely a false positive (dynamic content / non-SQL handling)", bpoc))
                else:
                    res.capped = True
                    res.tested += 1
                    res.findings.append(_mk_finding(
                        p.param, p.url, "candidate", "boolean",
                        bnote + "; time-based corroboration skipped (budget) — unconfirmed", bpoc))
            elif bverdict == "candidate":
                res.tested += 1
                res.findings.append(_mk_finding(p.param, p.url, "candidate", "boolean", bnote, bpoc))
            else:
                # boolean silent -> try time-based on its own
                if res.requests_made + (2 * samples + 1) <= max_requests:
                    tv, tn, tpoc, nreq = _time_probe(p, send, delay, samples)
                    res.requests_made += nreq
                    if tv != "none":
                        res.tested += 1
                        res.findings.append(_mk_finding(p.param, p.url, tv, "time", tn, tpoc))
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
