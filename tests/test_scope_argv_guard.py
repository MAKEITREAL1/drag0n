"""drag0n Enhancement #3 (S2) — argument-injection hardening in scope.check.

A target that begins with '-' (or carries control chars) could be read as a flag
by an underlying CLI. scope.check is the single gate every adapter's target passes
through, so refusing it there closes the class centrally — it never reaches an argv.
"""
from drag0n_engine.scope import Scope

_VALID = """engagement: "test"
authorized: true
authorized_by: "owner"
authorized_date: "2026-12-30"
targets:
  domains: ["localhost"]
  ip_ranges: ["127.0.0.1/32"]
limits:
  rate_limit_per_host: 50
"""


def _scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(_VALID)
    return Scope.load(str(p))


def test_rejects_leading_dash_target(tmp_path):
    ok, why = _scope(tmp_path).check("-oN/tmp/evil")
    assert ok is False and "argument-injection" in why


def test_rejects_dash_dash_target(tmp_path):
    ok, why = _scope(tmp_path).check("--output=/tmp/x")
    assert ok is False and "argument-injection" in why


def test_rejects_control_chars(tmp_path):
    ok, why = _scope(tmp_path).check("http://127.0.0.1\t/x")
    assert ok is False and "control characters" in why


def test_normal_in_scope_target_still_passes(tmp_path):
    ok, _ = _scope(tmp_path).check("http://127.0.0.1:5000/search?q=1")
    assert ok is True


def test_normal_out_of_scope_still_refused_normally(tmp_path):
    # a legitimate-shaped but out-of-scope host is refused for the usual reason,
    # not the argv guard
    ok, why = _scope(tmp_path).check("http://evil.example/x")
    assert ok is False and "argument-injection" not in why
