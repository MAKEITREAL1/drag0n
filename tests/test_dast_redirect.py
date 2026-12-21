"""Open-redirect check (B2.18) — pure verdict + runner with injected sender."""

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import redirect
from drag0n_engine.dast.http import Resp


def _r(status=200, headers=None, body=""):
    return Resp(status=status, headers=headers or {}, body=body)


# --- host_of ---------------------------------------------------------------

def test_host_of_absolute_protocol_relative_and_relative():
    assert redirect.host_of("https://evil.example/x") == "evil.example"
    assert redirect.host_of("//evil.example/x") == "evil.example"
    assert redirect.host_of("/just/a/path") == ""        # same-origin, no host
    assert redirect.host_of("") == ""


# --- analyze_redirect ------------------------------------------------------

def test_redirect_validated_on_3xx_location_to_marker():
    v, _ = redirect.analyze_redirect(
        "abcd.drag0n-openredirect-check.invalid",
        _r(302, {"Location": "https://abcd.drag0n-openredirect-check.invalid/drag0n"}))
    assert v == "validated"


def test_redirect_none_on_same_origin_redirect():
    # app bounced the user to its OWN path, not our host -> not an open redirect
    v, _ = redirect.analyze_redirect(
        "abcd.drag0n-openredirect-check.invalid", _r(302, {"Location": "/home"}))
    assert v == "none"


def test_redirect_none_when_marker_rejected():
    # app refused the off-origin target (e.g. allowlist) and returned 200 -> none
    v, _ = redirect.analyze_redirect(
        "abcd.drag0n-openredirect-check.invalid", _r(200, body="Unrecognized target URL"))
    assert v == "none"


def test_redirect_candidate_on_client_side_reflection():
    host = "abcd.drag0n-openredirect-check.invalid"
    body = f'<meta http-equiv="refresh" content="0;url=https://{host}/drag0n">'
    v, _ = redirect.analyze_redirect(host, _r(200, {"Content-Type": "text/html"}, body))
    assert v == "candidate"


# --- runner ----------------------------------------------------------------

def _pt(url="https://example.invalid/go?next=1"):
    return [InjectionPoint("GET", url, "next", "query")]


def test_runner_validates_naive_open_redirect():
    def fake(method, url, **kw):
        # echo whatever ?next= value back into a 302 Location (naive open redirect)
        from urllib.parse import parse_qs, urlparse
        nxt = parse_qs(urlparse(url).query).get("next", [""])[0]
        return Resp(status=302, headers={"Location": nxt}, url=url)
    res = redirect.run_redirect_checks(_pt(), scope=None, send=fake)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-open-redirect"]
    assert hits and hits[0].status == "validated"
    assert hits[0].evidence.get("poc") and hits[0].evidence.get("evidence_ids")
    assert hits[0].cwe == "CWE-601"


def test_runner_clean_when_same_origin_only():
    def fake(method, url, **kw):
        return Resp(status=302, headers={"Location": "/dashboard"}, url=url)  # always same-origin
    res = redirect.run_redirect_checks(_pt(), scope=None, send=fake)
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-open-redirect"]


def test_runner_blocked_is_inconclusive_not_clean():
    def fake(method, url, **kw):
        return Resp(url=url, ok=False, error="blocked")
    res = redirect.run_redirect_checks(_pt(), scope=None, send=fake)
    assert res.inconclusive >= 1
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-open-redirect"]
