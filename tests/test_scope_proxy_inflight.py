"""The in_flight cap is a CONCURRENCY cap, not a load cap (the per-second rate
paces load). Two regressions made it strangle authorized scans into false
'inconclusive':
  1. A hard-coded cap of 2 — far too low for a scanner opening many short-lived
     HTTPS tunnels; probes queued behind 2 slots and abstained.
  2. A leak — a slot incremented on CONNECT was released only if the tunnel
     returned normally, so a tunnel that RAISED (e.g. 'Connection reset by
     peer') leaked the slot. Two leaks pinned in_flight at the cap forever.

These tests lock in: the cap scales with the rate (floor 8), and once a slot is
taken it is always returned."""

import importlib.util
import json
import pathlib

_SP = pathlib.Path(__file__).resolve().parents[1] / "tools" / "scope_proxy.py"
_spec = importlib.util.spec_from_file_location("scope_proxy_inflight_uut", _SP)
sp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sp)


def _scope(tmp_path, data):
    j = tmp_path / "s.json"
    j.write_text(json.dumps(data))
    return sp.Scope(j, tmp_path, tmp_path / "audit.jsonl")


def test_cap_scales_with_rate_not_hardcoded_two(tmp_path):
    scope = _scope(tmp_path, {"in_scope": ["h"], "rate_limit": "10/second"})
    # rate 10 -> cap max(10*2, 8) = 20, NOT the old pathological 2.
    assert scope.governor.max_in_flight == 20


def test_cap_has_floor_of_eight(tmp_path):
    scope = _scope(tmp_path, {"in_scope": ["h"], "rate_limit": "1/second"})
    # even a slow rate keeps enough concurrency to not self-strangle.
    assert scope.governor.max_in_flight == 8


def test_cap_is_overridable_via_scope(tmp_path):
    scope = _scope(tmp_path, {"in_scope": ["h"], "rate_limit": "5/second", "max_in_flight": 4})
    assert scope.governor.max_in_flight == 4


def test_slot_is_returned_even_when_tunnel_raises(tmp_path):
    # Simulate the real failure: a slot is taken (check), then the work raises.
    # The handler's finally must still release, or the slot leaks forever.
    # High rate so the per-second window never binds — this isolates in_flight.
    scope = _scope(tmp_path, {"in_scope": ["h"], "rate_limit": "1000/second",
                              "max_in_flight": 4})

    def take_and_fail():
        ok, _why = scope.rate_ok("h", "CONNECT")
        assert ok
        try:
            raise ConnectionResetError("[Errno 104] Connection reset by peer")
        except Exception:
            pass
        finally:
            scope.governor.release("h")   # mirrors do_CONNECT's finally

    # Run far more failing tunnels than the cap of 4; a leak would exhaust it.
    for _ in range(20):
        take_and_fail()

    # All slots were returned: a fresh request still proceeds.
    ok, why = scope.rate_ok("h", "CONNECT", max_wait=0.5)
    assert ok is True, f"slot leaked — in_flight stuck ({why})"
    scope.governor.release("h")


def test_leak_would_have_blocked_without_release(tmp_path):
    # Control: taking slots WITHOUT releasing must exhaust the in_flight cap
    # (proves the test above actually exercises the cap). High rate so the
    # window doesn't bind first; in_flight override 4 is the binding limit.
    scope = _scope(tmp_path, {"in_scope": ["h"], "rate_limit": "1000/second",
                              "max_in_flight": 4})
    for _ in range(4):
        ok, _why = scope.rate_ok("h", "CONNECT")
        assert ok
    blocked, why = scope.rate_ok("h", "CONNECT", max_wait=0.3)
    assert blocked is False and why == "in_flight"
