"""DAST active checks (B2.2) — pure detection + runner with an injected sender.
No network: the sender is a canned responder."""

import pytest

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import active, http
from drag0n_engine.dast.http import Resp, make_sender, with_query
from drag0n_engine.scope import ScopeError


# --- pure detection ---------------------------------------------------------

def test_xss_probe_is_inert_marker():
    marker, payload = active.make_xss_probe()
    assert payload == f"<{marker}>"
    assert "script" not in payload.lower() and "alert" not in payload.lower()


def test_reflection_validated_unencoded_html():
    m = "dr4g0nabcd"
    v, _ = active.analyze_reflection(m, f"<div><{m}></div>", "text/html")
    assert v == "validated"


def test_reflection_encoded_is_suppressed():
    """B2.16: angle brackets returned HTML-encoded (&lt;&gt;) can't execute as markup
    — that's evidence of correct escaping, so it's suppressed, not raised."""
    m = "dr4g0nabcd"
    v, note = active.analyze_reflection(m, f"<div>&lt;{m}&gt;</div>", "text/html")
    assert v == "none" and "escaped" in note.lower()


def test_reflection_none_when_absent():
    assert active.analyze_reflection("dr4g0nabcd", "clean page", "text/html")[0] == "none"


def test_reflection_in_json_is_suppressed():
    """B2.14 FP class: a marker echoed into a JSON response is NOT reflected-XSS —
    a browser never renders JSON as HTML. Even as a raw <marker>, it is suppressed."""
    m = "dr4g0nabcd"
    body = f'{{"scope":"template_type=<{m}>"}}'
    assert active.analyze_reflection(m, body, "application/json")[0] == "none"
    # same payload in an HTML response IS a validated hit — proves it's the
    # content type doing the suppression, not the payload.
    assert active.analyze_reflection(m, f"<p><{m}></p>", "text/html")[0] == "validated"


def test_sql_error_validated_differential():
    v, sig = active.detect_sql_error("normal results", "You have an error in your SQL syntax; near '1''")
    assert v == "validated" and "MySQL" in sig


def test_sql_error_candidate_when_in_both():
    v, _ = active.detect_sql_error("ORA-01756 somewhere", "ORA-01756 somewhere else")
    assert v == "candidate"


def test_sql_error_none():
    assert active.detect_sql_error("ok", "also ok")[0] == "none"


# --- runner with a fake sender ---------------------------------------------

def _points(*specs):
    return [InjectionPoint("GET", u, p, loc) for (u, p, loc) in specs]


def test_runner_finds_validated_xss_and_sqli():
    pt = _points(("https://example.invalid/s?q=1", "q", "query"))

    from urllib.parse import urlparse, parse_qs

    def fake_send(method, url, **kw):
        q = parse_qs(urlparse(url).query).get("q", [""])[0]  # server-side decoded value
        # XSS probe: the inert marker tag arrives decoded; reflect it unencoded
        if q.startswith("<dr4g0n") and q.endswith(">"):
            marker = q[1:-1]
            return Resp(status=200, headers={"Content-Type": "text/html"},
                        body=f"<p><{marker}></p>", url=url)
        # SQLi: a REAL quote-dependent break — an UNBALANCED quote (1') errors, a
        # BALANCED pair (1'') recovers. (The balanced-quote control re-sends 1'' and
        # requires the error to clear before validating.)
        if q.count("'") % 2 == 1:
            return Resp(status=500, headers={"Content-Type": "text/html"},
                        body="You have an error in your SQL syntax near", url=url)
        return Resp(status=200, headers={"Content-Type": "text/html"}, body="normal", url=url)

    res = active.run_active_checks(pt, scope=None, send=fake_send)
    kinds = {f.evidence.get("type"): f for f in res.findings}
    assert kinds["dast-xss"].status == "validated"
    assert kinds["dast-sqli"].status == "validated"
    assert kinds["dast-xss"].cwe == "CWE-79" and kinds["dast-sqli"].cwe == "CWE-89"


def test_runner_blocked_request_is_inconclusive_not_clean():
    pt = _points(("https://example.invalid/s?q=1", "q", "query"))

    def blocked_send(method, url, **kw):
        return Resp(url=url, ok=False, error="connection reset")  # WAF/block

    res = active.run_active_checks(pt, scope=None, send=blocked_send)
    assert res.inconclusive >= 1
    # no vuln finding fabricated from a blocked probe
    assert not any(f.evidence.get("type") in ("dast-xss", "dast-sqli") for f in res.findings)
    cov = [f for f in res.findings if f.evidence.get("type") == "coverage"][0]
    assert "not 'clean'" in cov.description


def test_runner_skips_state_changing_points_by_default():
    pt = [InjectionPoint("POST", "https://example.invalid/login", "user", "body")]
    calls = []

    def rec_send(method, url, **kw):
        calls.append((method, url))
        return Resp(status=200, body="x", url=url)

    res = active.run_active_checks(pt, scope=None, send=rec_send)
    assert res.skipped_state_changing == 1
    assert calls == []  # body point never sent while gate is off


def test_runner_respects_request_budget():
    pts = _points(*[(f"https://example.invalid/p?q={i}", "q", "query") for i in range(10)])

    def ok_send(method, url, **kw):
        return Resp(status=200, headers={"Content-Type": "text/html"}, body="clean", url=url)

    res = active.run_active_checks(pts, scope=None, send=ok_send, max_requests=3)
    assert res.capped is True
    assert res.requests_made <= 4  # stops at/just over the cap


# --- sender gates (no network reached; refusals happen before send) --------

class _AllowScope:
    """Minimal scope stub: allows only example.invalid."""
    class limits:  # noqa
        rate_limit_per_host = 1000
    def check(self, url):
        return ("example.invalid" in url, "stub")


def test_sender_refuses_out_of_scope_url():
    send = make_sender(_AllowScope())
    with pytest.raises(ScopeError):
        send("GET", "https://google.com/")


def test_sender_refuses_state_changing_when_gate_off():
    send = make_sender(_AllowScope())
    with pytest.raises(ValueError):
        send("POST", "https://example.invalid/x")


def test_with_query_sets_param():
    assert "q=42" in with_query("https://h/s?q=1&x=2", "q", "42")
    assert "x=2" in with_query("https://h/s?q=1&x=2", "q", "42")


# --- B2.4a: authenticated session support ----------------------------------

from drag0n_engine.dast.http import identity_headers  # noqa: E402


def test_identity_headers_assembly():
    assert identity_headers(cookie="session=abc") == {"Cookie": "session=abc"}
    assert identity_headers(bearer="TOK") == {"Authorization": "Bearer TOK"}
    assert identity_headers(header_list=["X-Api-Key: k", "nocolon", "Y: z"]) == \
        {"X-Api-Key": "k", "Y": "z"}
    assert identity_headers() == {}


class _FakeResp:
    def __init__(self, status=200, body=b"ok"):
        self.status = status
        self._b = body
        self.headers = {"Content-Type": "text/html"}
    def read(self, n=-1):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


class _CapturingOpener:
    """Fake opener that records the Request it was given."""
    def __init__(self):
        self.seen = []
    def open(self, req, timeout=None):
        self.seen.append(req)
        return _FakeResp()


def test_sender_injects_identity_headers_on_every_request():
    fake = _CapturingOpener()
    send = make_sender(_AllowScope(), extra_headers={"Cookie": "session=abc"}, opener=fake)
    send("GET", "https://example.invalid/a")
    send("GET", "https://example.invalid/b", headers={"X-Extra": "1"})
    # identity header present on both requests (urllib capitalizes keys)
    assert all(r.get_header("Cookie") == "session=abc" for r in fake.seen)
    # per-request header merged too (look case-insensitively)
    vals = {k.lower(): v for k, v in fake.seen[1].headers.items()}
    assert vals.get("x-extra") == "1"


def test_sender_still_gates_scope_and_method_when_authed():
    fake = _CapturingOpener()
    send = make_sender(_AllowScope(), extra_headers={"Cookie": "s=1"}, opener=fake)
    with pytest.raises(ScopeError):
        send("GET", "https://google.com/")           # off-scope still refused
    with pytest.raises(ValueError):
        send("POST", "https://example.invalid/x")    # state-changing still gated
    assert fake.seen == []                            # neither reached the opener


def test_direct_sender_still_scope_gates():
    fake = _CapturingOpener()
    send = make_sender(_AllowScope(), direct=True, opener=fake)
    with pytest.raises(ScopeError):
        send("GET", "https://google.com/")        # off-scope refused even direct
    r = send("GET", "https://example.invalid/openapi.json")
    assert r.ok and len(fake.seen) == 1           # in-scope request went through


# --- B2.10: auth-wall honesty (401/403 != clean) ---------------------------

def test_is_auth_wall():
    assert active.is_auth_wall(Resp(status=401, body='{"detail":"Not authenticated"}'))
    assert active.is_auth_wall(Resp(status=403, body="forbidden"))
    # status-based ONLY: a 200 is never a wall, whatever words it contains
    assert not active.is_auth_wall(Resp(status=200, body="here are your results"))
    assert not active.is_auth_wall(Resp(status=200, body="Please log in"))


def test_is_auth_wall_does_not_flag_security_content():
    """Regression: YCTP (a security platform) serves 200s full of 'token',
    'credentials', 'login' as legitimate content — these must NOT read as walls."""
    body = ("Lesson 3: how JWT tokens work. Never log your credentials. "
            "Unauthorized access and login security basics.")
    assert not active.is_auth_wall(Resp(status=200, body=body))


def test_runner_auth_wall_not_counted_clean():
    pt = _points(("https://example.invalid/api/data?id=1", "id", "query"))

    def wall(method, url, **kw):
        return Resp(status=401, headers={"Content-Type": "application/json"},
                    body='{"detail":"Not authenticated"}', url=url)

    res = active.run_active_checks(pt, scope=None, send=wall)
    assert res.auth_required == 1
    assert res.tested == 0                      # nothing really tested
    assert not [f for f in res.findings if f.evidence.get("type") in ("dast-xss", "dast-sqli")]
    cov = [f for f in res.findings if f.evidence.get("type") == "coverage"][0]
    assert "auth wall" in cov.description and "not 'clean'" in cov.description


# --- B2.12: proxy-refusal must be loud (inconclusive), never auth-blocked ---

def test_is_proxy_refusal_distinguishes_from_target_403():
    from drag0n_engine.dast.http import _is_proxy_refusal
    assert _is_proxy_refusal(403, '{"error":"out of scope","reason":"not_in_scope"}')
    assert _is_proxy_refusal(403, '{"error":"egress refused","host":"x"}')
    assert not _is_proxy_refusal(403, '{"detail":"Forbidden"}')   # target's own 403
    assert not _is_proxy_refusal(401, "out of scope")              # only 403


def test_sender_marks_proxy_refusal_not_ok():
    import io, urllib.error

    class RefuseOpener:
        def open(self, req, timeout=None):
            raise urllib.error.HTTPError(req.full_url, 403, "refused", {},
                                         io.BytesIO(b'{"error":"out of scope"}'))

    send = make_sender(_AllowScope(), opener=RefuseOpener())
    r = send("GET", "https://example.invalid/x")
    assert r.ok is False and "proxy refused" in r.error   # loud, not a clean 403
