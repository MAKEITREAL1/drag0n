"""Blind SQLi (B2.3) — pure differential verdicts + runner with injected sender."""

import re as _re
from urllib.parse import parse_qs, urlparse

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import blind
from drag0n_engine.dast.http import Resp


# --- pure boolean verdict ---------------------------------------------------

def _r(status=200, body=""):
    return Resp(status=status, body=body)


def test_boolean_validated_differential():
    base, t, f = _r(body="A" * 1000), _r(body="A" * 1000), _r(body="B" * 200)
    v, _ = blind.boolean_verdict(base, t, f)
    assert v == "validated"


def test_boolean_none_when_true_equals_false():
    base, t, f = _r(body="A" * 1000), _r(body="A" * 1000), _r(body="A" * 1000)
    assert blind.boolean_verdict(base, t, f)[0] == "none"


def test_boolean_candidate_when_baseline_unclear():
    # true and false differ, but neither matches baseline cleanly
    base, t, f = _r(body="X" * 500), _r(body="A" * 1000), _r(body="B" * 200)
    assert blind.boolean_verdict(base, t, f)[0] == "candidate"


def test_boolean_status_flip_is_not_sql():
    """B2.15: a FALSE payload that flips the HTTP status (app rejected the string)
    is input validation, not a SQL boolean — must not read as a differential."""
    base = _r(status=200, body="A" * 1000)
    t = _r(status=200, body="A" * 1000)
    f = _r(status=422, body="B" * 200)
    v, note = blind.boolean_verdict(base, t, f)
    assert v == "none" and "status" in note.lower()


# --- pure timing verdict ----------------------------------------------------

def test_timing_validated_with_clean_control():
    v, _ = blind.timing_confirms([0.1, 0.12], [3.2, 3.1], [0.15], 3)
    assert v == "validated"


def test_timing_rejects_slow_server_noise():
    # baseline fast, delay probes slow — but SLEEP(0) control is ALSO slow, so the
    # latency isn't tracking our injected delay: a slow box, not injection.
    v, note = blind.timing_confirms([0.1, 0.12], [3.2, 3.1], [3.0], 3)
    assert v == "none" and "noise" in note


def test_timing_none_when_no_delay():
    assert blind.timing_confirms([0.1, 0.1], [0.2, 0.2], [0.1], 3)[0] == "none"


def test_timing_candidate_when_not_every_trial():
    # one probe slow, one fast -> median may pass but not all -> candidate
    v, _ = blind.timing_confirms([0.1, 0.1], [3.2, 0.2], [0.1], 3)
    assert v in ("candidate", "none")  # never 'validated' without every trial


# --- runner with fake sender ------------------------------------------------

def _q(url):
    return parse_qs(urlparse(url).query).get("q", [""])[0]


def _pt(url="https://example.invalid/item?q=1"):
    return [InjectionPoint("GET", url, "q", "query")]


# The runner now sends TWO payload pairs per context (1=1/1=2 AND 17=17/17=18),
# and both must reproduce. These match any tautology / contradiction generically.
def _is_true_bool(v):
    return any(t in v for t in ("1=1", "17=17", "'1'='1", "'7'='7"))


def _is_false_bool(v):
    return any(t in v for t in ("1=2", "17=18", "'1'='2", "'7'='8"))


def _sleep_secs(v):
    """Seconds requested by a SLEEP(n)/pg_sleep(n) payload, else None. Lets a fake
    model a REAL conditional sleep whose delay scales with n — required now that
    the validator corroborates with a dose-response (SLEEP(2d) must delay ~2×)."""
    m = _re.search(r"(?:SLEEP|pg_sleep)\((\d+)\)", v)
    return int(m.group(1)) if m else None


def test_runner_boolean_validated_only_when_time_corroborates():
    """Boolean differential AND a corroborating time-based delay -> validated."""
    def fake(method, url, **kw):
        v = _q(url)
        d = _sleep_secs(v)
        if d is not None:
            # a real conditional sleep: the delay scales with the requested seconds
            # (SLEEP(0)->~0.1, SLEEP(3)->~3.1, SLEEP(6)->~6.1) so dose-response holds
            return Resp(status=200, body="WELCOME USER " + "x" * 900, elapsed=0.1 + d, url=url)
        if _is_false_bool(v):
            return Resp(status=200, body="no results", elapsed=0.1, url=url)
        # true-bool payloads and the plain baseline look identical (big welcome body)
        return Resp(status=200, body="WELCOME USER " + "x" * 900, elapsed=0.1, url=url)
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]
    assert hits and hits[0].status == "validated" and hits[0].evidence["subtype"] == "boolean"
    assert "corroborated" in hits[0].evidence["note"]
    assert hits[0].evidence.get("poc") and hits[0].evidence.get("evidence_ids")


def test_runner_boolean_without_time_is_downgraded_to_candidate():
    """THE YCTP false-positive class: a boolean differential with NO time delay
    (dynamic content / non-SQL handling) must be a candidate, never validated."""
    def fake(method, url, **kw):
        v = _q(url)
        # the sleeps never actually delay -> not injectable
        if _is_false_bool(v):
            return Resp(status=200, body="no results", elapsed=0.1, url=url)
        return Resp(status=200, body="WELCOME " + "x" * 900, elapsed=0.1, url=url)
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]
    assert hits and hits[0].status == "candidate"
    assert "not corroborated" in hits[0].evidence["note"].lower()


def test_runner_non_reproduced_boolean_is_suppressed():
    """B2.15 FP class: a differential on ONE payload pair but not the second (the
    app reacting to the input string, not SQL) must NOT be reported at all."""
    def fake(method, url, **kw):
        v = _q(url)
        # only the 1=1/1=2 pair differs; the 17=17/17=18 pair looks identical
        if "1=1" in v and "17" not in v:
            return Resp(status=200, body="A" * 1000, elapsed=0.1, url=url)
        if "1=2" in v and "17" not in v:
            return Resp(status=200, body="B" * 200, elapsed=0.1, url=url)
        return Resp(status=200, body="A" * 1000, elapsed=0.1, url=url)  # baseline + 17-pair identical
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]


def test_runner_clean_param_does_not_spend_reproduction_budget():
    """B2.15a short-circuit: a param with no first-pair differential must NOT fire
    the second (reproduction) payload pair — that keeps full-surface coverage
    affordable instead of doubling the cost of every clean param."""
    seen = []

    def fake(method, url, **kw):
        seen.append(_q(url))
        return Resp(status=200, body="identical", elapsed=0.1, url=url)  # nothing ever differs
    blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    assert not any(t in v for v in seen
                   for t in ("17=17", "17=18", "'7'='7", "'7'='8"))


def test_runner_nondeterministic_endpoint_is_inconclusive():
    """Live/changing data makes the baseline unstable -> boolean diff untrusted."""
    import itertools
    counter = itertools.count()

    def fake(method, url, **kw):
        n = next(counter)
        return Resp(status=200, body="row" * (100 + n * 80), elapsed=0.1, url=url)  # grows each call
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    assert res.inconclusive >= 1
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]


def test_runner_time_based_validated_when_boolean_silent():
    def fake(method, url, **kw):
        v = _q(url)
        # boolean produces no differential (everything identical); a real sleep whose
        # delay scales with the requested seconds drives both the verdict and the
        # dose-response corroboration (SLEEP(0)->0.12, SLEEP(3)->3.12, SLEEP(6)->6.12)
        d = _sleep_secs(v)
        if d is not None:
            return Resp(status=200, body="ok", elapsed=0.12 + d, url=url)
        return Resp(status=200, body="ok", elapsed=0.12, url=url)      # baseline + boolean
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]
    assert hits and hits[0].evidence["subtype"] == "time" and hits[0].status == "validated"


def test_runner_slow_server_does_not_flag_time():
    """Everything slow (incl. SLEEP(0) control) -> no time finding, inconclusive-free abstain."""
    def fake(method, url, **kw):
        return Resp(status=200, body="ok", elapsed=3.1, url=url)  # uniformly slow box
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake, samples=2)
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]


def test_runner_blocked_is_inconclusive_not_clean():
    def fake(method, url, **kw):
        return Resp(url=url, ok=False, error="blocked")
    res = blind.run_blind_sqli(_pt(), scope=None, send=fake)
    assert res.inconclusive >= 1
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]


def test_runner_skips_state_changing():
    pts = [InjectionPoint("POST", "https://example.invalid/login", "user", "body")]
    calls = []

    def fake(method, url, **kw):
        calls.append(url)
        return Resp(status=200, body="x", url=url)
    res = blind.run_blind_sqli(pts, scope=None, send=fake)
    assert res.skipped_state_changing == 1 and calls == []


def test_blind_runner_auth_wall_not_counted_clean():
    def wall(method, url, **kw):
        return Resp(status=401, body='{"detail":"Not authenticated"}', url=url)
    res = blind.run_blind_sqli(_pt(), scope=None, send=wall)
    assert res.auth_required == 1 and res.tested == 0
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-sqli-blind"]
