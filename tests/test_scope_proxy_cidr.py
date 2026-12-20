"""Auto-proxy (tools/scope_proxy.py) must match IP targets by CIDR, not just
exact host — the runner emits ip_ranges as CIDR (127.0.0.1/32)."""

import importlib.util
import json
from pathlib import Path


def _load():
    p = Path(__file__).resolve().parent.parent / "tools" / "scope_proxy.py"
    spec = importlib.util.spec_from_file_location("scope_proxy_mod", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_ip_in_cidr_static():
    m = _load()
    assert m.Scope._ip_in("127.0.0.1", "127.0.0.1/32") is True
    assert m.Scope._ip_in("10.0.0.5", "10.0.0.0/24") is True
    assert m.Scope._ip_in("10.0.1.5", "10.0.0.0/24") is False
    assert m.Scope._ip_in("localhost", "127.0.0.1/32") is False   # not an IP
    assert m.Scope._ip_in("127.0.0.1", "example.com") is False    # not a network


def test_check_allows_ip_via_cidr(tmp_path):
    m = _load()
    sj = tmp_path / "scope.json"
    sj.write_text(json.dumps({"in_scope": ["localhost", "127.0.0.1/32", "::1/128"],
                              "out_of_scope": []}))
    audit = tmp_path / "audit.jsonl"
    audit.touch()
    sc = m.Scope(str(sj), str(tmp_path), str(audit))
    assert sc.check("127.0.0.1")[0] is True    # the bug: CIDR membership
    assert sc.check("localhost")[0] is True     # exact host still works
    assert sc.check("8.8.8.8")[0] is False      # genuinely out of scope
