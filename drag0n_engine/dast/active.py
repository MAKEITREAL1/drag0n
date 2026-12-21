"""Active checks — reflected XSS + error-based SQLi (B2.2), detection-only.

Both checks obey the §1 contract:

* **Non-destructive.** The XSS probe is an INERT marker tag (``<dr4g0n…>``), not a
  working ``<script>`` payload — its unencoded reflection *proves* HTML-injection
  without executing anything. The SQLi probe is a single quote that elicits a
  database *error*; there is no ``OR 1=1``, no UNION, no stacked query, nothing
  that reads or alters data. Read-only inference only.
* **candidate → validated.** A weak signal (marker reflected but encoded; an error
  page with no DB signature) is a `candidate`. Promotion to `validated` needs
  reproducible proof: the marker reflected *unencoded in HTML*, or a known DB-error
  signature that appears with the quote probe but NOT in the benign baseline.
* **Abstain, never clean.** A request that didn't complete (blocked/timeout) makes
  the check inconclusive for that point — recorded, never counted as "no vuln".
* **No evasion.** One straight probe per point. If it's blocked, we disclose it; we
  do not mutate/encode to slip past a filter.

The detection functions are pure (no network) so they carry the security logic
under test; the runner wires them to a sender (injected in tests).
"""
from __future__ import annotations

import re
import secrets as _secrets
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..findings import Finding
from ..scope import ScopeError
from .http import Resp, with_query

# --- reflected XSS ----------------------------------------------------------

def make_xss_probe() -> tuple[str, str]:
    """Return (marker, payload). The payload is an INERT tag carrying a unique
    nonce — if it reflects unencoded we have HTML injection, with nothing that
    executes. Never a working script payload."""
    marker = "dr4g0n" + _secrets.token_hex(4)
    return marker, f"<{marker}>"


def analyze_reflection(marker: str, body: str, content_type: str) -> tuple[str, str]:
    """Classify how an XSS marker came back. Pure.

    Returns (verdict, note): 'none' | 'candidate' | 'validated'.
      * validated — the raw ``<marker>`` appears in an HTML response: the special
        chars survived unencoded in HTML context → injection proven.
      * candidate — the marker reflects in an HTML (or unknown) content type but
        encoded (``&lt;marker&gt;``) or not as a tag: reflected, unconfirmed.
      * none — the marker does not appear, OR it appears only in a response that a
        browser never renders as HTML (JSON/plain/XML/CSV/binary). Reflected input
        in a non-HTML response is NOT reflected-XSS: the content type decides
        whether markup can execute, so we do not even raise a candidate for it.
    """
    if not marker or marker not in body:
        return "none", ""
    ct = (content_type or "").lower()
    # A browser executes HTML, not these. Input echoed into a JSON/plain/XML/CSV
    # body cannot run as script in that response → definitively not reflected-XSS.
    # Suppress entirely rather than emit noise (this is the single biggest source
    # of XSS false positives against JSON APIs).
    if any(x in ct for x in ("json", "/plain", "xml", "csv", "octet-stream",
                             "application/javascript", "text/javascript")):
        return "none", "reflected only in a non-HTML response — not XSS-executable"
    is_html = ("html" in ct) or (ct == "")
    if is_html and f"<{marker}>" in body:
        return "validated", "inert marker tag reflected UNENCODED in HTML context"
    if (f"&lt;{marker}&gt;" in body) or (f"&lt;{marker}" in body):
        # The angle brackets came back HTML-encoded (&lt; / &gt;). The <marker>
        # probe cannot execute as markup when its own delimiters are entities, so
        # this is positive evidence of correct output-encoding, NOT reflected XSS.
        # Suppress it (same principle as JSON suppression) rather than raise noise.
        return "none", "reflected but HTML-encoded (&lt;&gt;) — correctly escaped, not executable"
    return "candidate", "marker value reflected; context not confirmed executable"


# --- error-based SQL injection ---------------------------------------------

SQL_PROBE = "'"   # a single quote: elicits a syntax error, changes nothing

# Signatures of a database complaining about the broken quote. Kept specific to
# avoid matching ordinary text; each is a real DBMS error fragment.
_SQL_SIGNATURES = [
    (r"you have an error in your sql syntax", "MySQL"),
    (r"warning:\s*mysqli?_", "MySQL"),
    (r"unclosed quotation mark after the character string", "MSSQL"),
    (r"quoted string not properly terminated", "Oracle"),
    (r"ora-0\d{4}", "Oracle"),
    (r"pg::syntaxerror|pg_query\(\)|postgresql.*error", "PostgreSQL"),
    (r"sqlite3?::|sqlite_error|unrecognized token", "SQLite"),
    (r"sql syntax.*near", "SQL"),
    (r"odbc .* driver.*error", "ODBC"),
]


def detect_sql_error(baseline_body: str, probe_body: str) -> tuple[str, str]:
    """Differential error-based SQLi detection. Pure.

    Returns (verdict, signature): 'none' | 'candidate' | 'validated'.
      * validated — a DB-error signature is present in the quote-probe response
        and ABSENT from the benign baseline: the quote broke a query.
      * candidate — a DB-error signature is present in both (can't attribute to our
        probe) — flagged for manual review, not asserted.
      * none — no DB-error signature in the probe response.
    """
    probe = (probe_body or "").lower()
    base = (baseline_body or "").lower()
    for pat, dbms in _SQL_SIGNATURES:
        if re.search(pat, probe):
            if not re.search(pat, base):
                return "validated", f"{dbms} error triggered by quote probe (absent in baseline)"
            return "candidate", f"{dbms} error present in both baseline and probe — review"
    return "none", ""


# --- runner -----------------------------------------------------------------

@dataclass
class ActiveResult:
    findings: list[Finding] = field(default_factory=list)
    tested: int = 0            # (point, check) pairs actually exercised
    inconclusive: int = 0      # blocked/errored requests — abstains
    skipped_state_changing: int = 0  # body/cookie points not tested (gate off)
    auth_required: int = 0     # params behind a 401/403 wall — NOT tested, NOT clean
    requests_made: int = 0
    capped: bool = False


def is_auth_wall(r) -> bool:
    """True if a response is an authentication/authorization wall — so probing it
    tests nothing, and it must read as 'not tested (auth required)', never 'clean'.

    STATUS-BASED ONLY (401/403). Body-text matching ('token', 'login', …) was
    tried and removed: it false-positives badly on legitimate content, and
    CATASTROPHICALLY on a security-training platform whose pages are full of that
    vocabulary (every authenticated 200 would be mis-flagged as a wall). A 200 is
    a real response regardless of the words in it.
    """
    return getattr(r, "status", 0) in (401, 403)


def _sev_for(verdict: str) -> tuple[str, float, str]:
    """(severity, confidence, status) for a verdict."""
    if verdict == "validated":
        return "high", 0.9, "validated"
    return "medium", 0.5, "candidate"


def run_active_checks(points, scope, send: Callable, *, max_requests: int = 500,
                      allow_state_changing: bool = False) -> ActiveResult:
    """Run reflected-XSS + error-SQLi over attack-surface InjectionPoints.

    Only GET-testable points (query/path with a param) are probed by default.
    Body/cookie/header points are state-changing or out of B2.2 scope and are
    recorded as skipped (coverage, not silence) unless allow_state_changing.
    """
    res = ActiveResult()

    for p in points:
        if not getattr(p, "param", ""):
            continue  # a bare path has no param to inject into (future: traversal)
        if p.location not in ("query",):
            if p.location in ("body", "cookie", "header") and not allow_state_changing:
                res.skipped_state_changing += 1
            continue
        if res.requests_made >= max_requests:
            res.capped = True
            break

        host = ""
        try:
            # --- auth-wall gate: if the baseline is 401/403, we can't test this
            # endpoint's logic. Record it as auth-required (NOT clean) and move on.
            base_url = with_query(p.url, p.param, "1")
            base = send("GET", base_url)
            res.requests_made += 1
            if not base.ok:
                res.inconclusive += 1
                continue
            if is_auth_wall(base):
                res.auth_required += 1
                continue

            # --- reflected XSS: one GET with an inert marker ---
            marker, payload = make_xss_probe()
            xss_url = with_query(p.url, p.param, payload)
            r = send("GET", xss_url)
            res.requests_made += 1
            if not r.ok:
                res.inconclusive += 1
            else:
                verdict, note = analyze_reflection(marker, r.body, r.content_type)
                if verdict != "none":
                    sev, conf, status = _sev_for(verdict)
                    res.tested += 1
                    ev = {"type": "dast-xss", "param": p.param, "location": "query",
                          "verdict": verdict, "marker": marker, "note": note,
                          "status_code": r.status}
                    if verdict == "validated":
                        # Real, pointed-at proof — reproduction request + what proved it.
                        eid = "xss-" + _secrets.token_hex(4)
                        ev["poc"] = (f"GET {xss_url} -> response reflects <{marker}> "
                                     f"unencoded in HTML (HTTP {r.status})")
                        ev["evidence_ids"] = [eid]
                        ev["proof"] = {"request": xss_url, "method": "GET",
                                       "reflected": f"<{marker}>", "status": r.status}
                    res.findings.append(Finding(
                        title=f"Reflected XSS ({'confirmed' if status == 'validated' else 'candidate'}) "
                              f"in '{p.param}'",
                        target=p.url, source_tool="dast", evidence=ev,
                        cwe="CWE-79", severity=sev, confidence=conf, status=status,
                        description=(f"Parameter '{p.param}' reflects an injected marker — {note}. "
                                     f"Probe was an inert marker tag (no executable payload). "
                                     f"{'Confirmed HTML injection.' if verdict=='validated' else 'Verify manually.'}"),
                        remediation="Context-encode output and apply a strict Content-Security-Policy.",
                    ))
                else:
                    res.tested += 1

            # --- error-based SQLi: reuse the benign baseline vs a quote probe ---
            if res.requests_made + 1 > max_requests:
                res.capped = True
                break
            probe_url = with_query(p.url, p.param, "1" + SQL_PROBE)
            rp = send("GET", probe_url)
            res.requests_made += 1
            if not rp.ok:
                res.inconclusive += 1
            else:
                verdict, sig = detect_sql_error(base.body, rp.body)
                if verdict != "none":
                    sev, conf, status = _sev_for(verdict)
                    res.tested += 1
                    ev = {"type": "dast-sqli", "param": p.param, "location": "query",
                          "verdict": verdict, "signature": sig, "status_code": rp.status}
                    if verdict == "validated":
                        eid = "sqli-" + _secrets.token_hex(4)
                        ev["poc"] = (f"GET {probe_url} -> {sig}; baseline GET {base_url} "
                                     f"shows no such error (HTTP {rp.status})")
                        ev["evidence_ids"] = [eid]
                        ev["proof"] = {"baseline": base_url, "probe": probe_url,
                                       "signature": sig, "status": rp.status}
                    res.findings.append(Finding(
                        title=f"SQL injection ({'confirmed' if status == 'validated' else 'candidate'}) "
                              f"in '{p.param}'",
                        target=p.url, source_tool="dast", evidence=ev,
                        cwe="CWE-89", severity=sev, confidence=conf, status=status,
                        description=(f"Parameter '{p.param}': {sig}. Probe was a single quote "
                                     f"(error-eliciting, non-destructive — no data read or changed). "
                                     f"{'Confirmed by baseline differential.' if verdict=='validated' else 'Review.'}"),
                        remediation="Use parameterized queries / prepared statements; never concatenate input into SQL.",
                    ))
                else:
                    res.tested += 1
        except ScopeError:
            # a point whose URL somehow fails the scope gate is refused, not tested
            res.inconclusive += 1
            continue

    # coverage disclosure — what was tested, skipped, inconclusive
    note = (f"Active checks: tested {res.tested} point/check result(s) across "
            f"{res.requests_made} request(s); {res.auth_required} param(s) behind an "
            f"auth wall (NOT tested — need credentials, not 'clean'); "
            f"{res.inconclusive} inconclusive (blocked/errored); "
            f"{res.skipped_state_changing} state-changing point(s) skipped (gate off).")
    if res.capped:
        note += f" Request budget {max_requests} reached — coverage partial."
    res.findings.append(Finding(
        title="DAST active-check coverage",
        target="(active checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": "active", "tested": res.tested,
                  "inconclusive": res.inconclusive, "auth_required": res.auth_required,
                  "skipped_state_changing": res.skipped_state_changing,
                  "requests": res.requests_made, "capped": res.capped},
        severity="informational", confidence=0.9, status="candidate",
        description=note,
    ))
    return res
