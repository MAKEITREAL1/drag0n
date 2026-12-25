"""The scope rate limiter must THROTTLE the scanner (pace it), not REJECT its own
in-scope requests with 429 — rejection turned ~94% of probes into false
'inconclusive'. It should still give up (abstain) if a host is genuinely stuck."""

import importlib.util
import json
import pathlib
import time

_SP = pathlib.Path(__file__).resolve().parents[1] / "tools" / "scope_proxy.py"
_spec = importlib.util.spec_from_file_location("scope_proxy_throttle_uut", _SP)
sp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sp)


def _scope(tmp_path, rate="5/second"):
    j = tmp_path / "s.json"
    j.write_text(json.dumps({"in_scope": ["h"], "out_of_scope": [], "rate_limit": rate}))
    return sp.Scope(j, tmp_path, tmp_path / "audit.jsonl")


def test_throttles_instead_of_rejecting(tmp_path):
    scope = _scope(tmp_path, "5/second")
    # fire well past the burst; with release each time, every request must be
    # ALLOWED (paced), never rejected — the old code returned False for the overflow.
    results = []
    for _ in range(15):
        ok, _why = scope.rate_ok("h", "GET")
        results.append(ok)
        scope.governor.release("h")
    assert all(results), results


def test_rate_ok_returns_true_reason(tmp_path):
    # rate_ok reports the governor's actual decision so the proxy logs the real
    # reason instead of a hard-coded 'rate_limit'.
    scope = _scope(tmp_path, "5/second")
    ok, why = scope.rate_ok("h", "GET")
    assert ok is True and why == "allowed"


def test_gives_up_after_max_wait_when_stuck(tmp_path):
    scope = _scope(tmp_path, "1/second")
    # saturate throughput (burst=2 for rate 1/s) WITHOUT releasing; a further
    # request can't proceed within its deadline and must abstain, not hang.
    assert scope.rate_ok("h", "GET", max_wait=0.3)[0]
    assert scope.rate_ok("h", "GET", max_wait=0.3)[0]
    t0 = time.time()
    stuck, _why = scope.rate_ok("h", "GET", max_wait=0.3)  # no capacity frees here
    assert stuck is False                                   # abstains, doesn't hang
    assert time.time() - t0 < 3.0
