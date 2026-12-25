"""False-positive reduction for the live-web (DAST) suite.

These regressions pin the fixes made after an external engagement surfaced a
false 'validated' blind-SQLi on a Cloudflare static asset and dozens of
duplicate reflected-XSS / open-redirect candidates on one WordPress parameter.
Each test uses the SHAPE of the real false-positive data so a regression that
reopens the hole fails here.

Fixes under test:
  1. static-asset / CDN-infra params are not injectable surface (http);
  2. time-based blind SQLi is variance-aware + dose-response corroborated (blind);
  3. open-redirect candidate requires the marker inside a redirect SINK (redirect);
  4. reflected-XSS requires a surviving raw '<' delimiter, not a bare value (active);
  5. near-identical candidates differing only by a query value are coalesced (active).
"""
from urllib.parse import parse_qs, urlparse

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import http, blind, redirect, active, nosqli
from drag0n_engine.dast.http import Resp
from drag0n_engine.findings import Finding


def _qv(url):
    return parse_qs(urlparse(url).query).get("q", [""])[0]


def test_error_sqli_persisting_on_balanced_quote_is_candidate_not_validated():
    # a quote-rejecting filter / WAF: shows a SQL-error page on ANY quote, balanced
    # or not. The error is not quote-balance dependent, so it is NOT real injection
    # — the balanced-quote control must downgrade validated -> candidate.
    def fake(method, url, **kw):
        v = _qv(url)
        if "'" in v or '"' in v:
            return Resp(status=200, body="You have an error in your SQL syntax near x", url=url)
        return Resp(status=200, body="results " + "x" * 60, url=url)
    pts = [InjectionPoint("GET", "https://ex.invalid/f?q=1", "q", "query")]
    res = active.run_active_checks(pts, None, fake, max_requests=50)
    sqli = [f for f in res.findings if f.evidence.get("type") == "dast-sqli"]
    assert sqli and all(f.status == "candidate" for f in sqli), [f.status for f in sqli]


def test_error_sqli_recovering_on_balanced_quote_still_validates():
    # a REAL error-based injection: errors on an unbalanced quote (1') but recovers
    # on a balanced pair (1'') — the control confirms, verdict stays validated.
    def fake(method, url, **kw):
        v = _qv(url)
        if v.count("'") % 2 == 1:
            return Resp(status=200, body="You have an error in your SQL syntax near x", url=url)
        return Resp(status=200, body="results " + "x" * 60, url=url)
    pts = [InjectionPoint("GET", "https://ex.invalid/f?q=1", "q", "query")]
    res = active.run_active_checks(pts, None, fake, max_requests=50)
    sqli = [f for f in res.findings if f.evidence.get("type") == "dast-sqli"]
    assert sqli and any(f.status == "validated" for f in sqli), [f.status for f in sqli]


# --- 1. static-asset / CDN-infra exclusion ---------------------------------

def test_cdn_and_static_assets_are_not_injectable():
    # the exact two endpoints that produced the false SQLi signals
    assert http.is_probably_static(
        "https://uni-b.example/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=abc")
    assert http.is_probably_static(
        "https://uni-a.example/wp-content/plugins/cl_testimonial/css/hover-min.css?ver=1f80")


def test_dynamic_endpoints_are_still_injectable():
    assert not http.is_probably_static("https://uni-a.example/?p=6747")
    assert not http.is_probably_static("https://uni-a.example/api/users?id=5")
    # judged by PATH, not query: a dynamic endpoint with a .css-looking value stays in
    assert not http.is_probably_static("https://uni-a.example/download?file=a.css")


# --- 2. variance-aware time-based blind SQLi -------------------------------

def test_ray_false_positive_is_not_validated():
    # the REAL numbers from the engagement's bogus 'validated' finding
    base = [5.937040709, 8.12184844]
    probe = [10.358863456, 9.553276482]
    control = [8.435460736]
    verdict, _ = blind.timing_confirms(base, probe, control, 3)
    assert verdict != "validated", "jitter on a CDN path must not validate as SQLi"


def test_clean_consistent_sleep_still_validates():
    # tight baseline, every probe a clear ~3s above the worst baseline, quiet control
    base = [0.20, 0.22, 0.21]
    probe = [3.25, 3.30, 3.28]
    control = [0.23]
    verdict, _ = blind.timing_confirms(base, probe, control, 3)
    assert verdict == "validated"


def test_dose_response_distinguishes_sql_from_jitter():
    # real: doubling the sleep roughly doubles the excess delay
    assert blind.dose_response_confirms([5.0, 5.1], [8.0, 8.1], [2.0, 2.0], 3, 6)
    # jitter: the "delay" does not grow when the requested sleep doubles
    assert not blind.dose_response_confirms([9.5, 10.3], [9.6, 10.1], [7.0, 8.0], 3, 6)


# --- 3. open-redirect sink requirement -------------------------------------

class _R:
    def __init__(self, status=200, headers=None, body=""):
        self.status = status
        self.headers = headers or {}
        self.body = body


_MH = "abcd1234.drag0n-openredirect-check.invalid"


def test_redirect_marker_only_co_present_is_not_candidate():
    # marker echoed into a canonical link while the page merely also has inline JS
    body = (f'<link rel="canonical" href="https://uni-a.example/?p=https://{_MH}/x">'
            f'<script>var u = window.location.href;</script>')
    assert redirect.analyze_redirect(_MH, _R(body=body))[0] == "none"


def test_redirect_marker_in_sink_is_candidate():
    body = f'<meta http-equiv="refresh" content="0;url=https://{_MH}/x">'
    assert redirect.analyze_redirect(_MH, _R(body=body))[0] == "candidate"


def test_redirect_3xx_location_to_marker_is_validated():
    r = _R(status=302, headers={"Location": f"https://{_MH}/x"})
    assert redirect.analyze_redirect(_MH, r)[0] == "validated"


# --- 4. reflected-XSS delimiter requirement --------------------------------

def test_xss_value_without_surviving_bracket_is_suppressed():
    m = "dr4g0ndead"
    # value echoed into a canonical href URL-encoded (%3C/%3E) — '<' did not survive
    body = f'<link rel="canonical" href="https://uni-a.example/?p=%3C{m}%3E">'
    assert active.analyze_reflection(m, body, "text/html")[0] == "none"


def test_xss_raw_tag_still_validates():
    m = "dr4g0ndead"
    assert active.analyze_reflection(m, f"<p><{m}></p>", "text/html")[0] == "validated"


def test_xss_partial_raw_bracket_stays_candidate():
    m = "dr4g0ndead"
    # a raw '<' before the marker survived but not the full tag (attribute/truncated)
    assert active.analyze_reflection(m, f'<input value="<{m}">', "text/html")[0] == "candidate"


def test_xss_html_encoded_is_suppressed():
    m = "dr4g0ndead"
    assert active.analyze_reflection(m, f"&lt;{m}&gt;", "text/html")[0] == "none"


# --- 5. coalescing duplicate candidates ------------------------------------

def _xss_candidate(pid):
    return Finding(
        title="Reflected XSS (candidate) in 'p'",
        target=f"https://uni-a.example/?p={pid}", source_tool="dast",
        evidence={"type": "dast-xss", "param": "p"},
        cwe="CWE-79", severity="medium", confidence=0.5, status="candidate")


def test_duplicate_candidates_on_one_param_collapse_to_one():
    fs = [_xss_candidate(p) for p in (6747, 6805, 8969, 20633, 20659)]
    out = active.coalesce_findings(fs)
    assert len(out) == 1
    assert out[0].evidence["coalesced_count"] == 5


def test_coalesce_prefers_validated_representative():
    fs = [_xss_candidate(6747), _xss_candidate(6805)]
    fs[1].status = "validated"
    out = active.coalesce_findings(fs)
    assert len(out) == 1 and out[0].status == "validated"


def test_nosql_generic_js_error_does_not_validate():
    # a generic JS/parser error with NO Mongo/engine marker must NOT validate as
    # NoSQL injection — these strings appear on ordinary pages via reflected input.
    class _B:
        def __init__(self, body):
            self.body = body
    base = _B("home page, all fine")
    for generic in ("Uncaught SyntaxError: unexpected token",
                    "TypeError: x is not a function",
                    "unterminated string literal",
                    "failed to parse the request"):
        ok, _sig = nosqli.detect_nosql_error(base, _B(generic))
        assert ok is False, f"generic JS error wrongly validated: {generic!r}"


def test_nosql_real_mongo_error_still_validates():
    class _B:
        def __init__(self, body):
            self.body = body
    base = _B("ok")
    ok, _sig = nosqli.detect_nosql_error(_B("ok"), _B("MongoServerError: $where bad"))
    assert ok is True


def test_coalesce_leaves_coverage_and_distinct_params_untouched():
    cov = Finding(title="DAST active-check coverage", target="(active checks)",
                  source_tool="dast", evidence={"type": "coverage"},
                  severity="informational", confidence=0.9, status="candidate")
    a = _xss_candidate(1)
    b = Finding(title="Reflected XSS (candidate) in 'q'",
                target="https://uni-a.example/search?q=1", source_tool="dast",
                evidence={"type": "dast-xss", "param": "q"},
                cwe="CWE-79", severity="medium", confidence=0.5, status="candidate")
    out = active.coalesce_findings([cov, a, b])
    assert len(out) == 3  # different params + coverage all preserved
