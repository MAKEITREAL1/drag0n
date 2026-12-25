"""Auto-proxy: scope serialization + a real local spawn (no external network)."""
from __future__ import annotations

import os
import textwrap
import urllib.request

import pytest

from drag0n_engine import autoproxy
from drag0n_engine.scope import Scope


def _scope(tmp_path, domains='["uni-a.example"]', allow_sub=True, rate=5):
    p = tmp_path / "scope.yaml"
    p.write_text(textwrap.dedent(f"""\
        version: 1
        authorized: true
        authorized_by: Jalal
        targets:
          domains: {domains}
          allow_subdomains: {str(allow_sub).lower()}
          ip_ranges: ["127.0.0.1/32"]
        limits:
          rate_limit_per_host: {rate}
    """))
    return Scope.load(str(p))


def test_runner_scope_emits_wildcard_when_subdomains_allowed(tmp_path):
    rs = autoproxy.runner_scope(_scope(tmp_path, allow_sub=True))
    assert "uni-a.example" in rs["in_scope"]
    assert "*.uni-a.example" in rs["in_scope"]        # proxy needs the explicit wildcard
    assert "127.0.0.1/32" in rs["in_scope"]
    assert rs["rate_limit"] == "5 second"
    assert rs["approved"] is True and rs["approved_by"] == "Jalal"


def test_runner_scope_no_wildcard_when_subdomains_disallowed(tmp_path):
    rs = autoproxy.runner_scope(_scope(tmp_path, allow_sub=False))
    assert "uni-a.example" in rs["in_scope"]
    assert "*.uni-a.example" not in rs["in_scope"]


def test_scope_proxy_process_raises_when_script_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(autoproxy, "scope_proxy_script",
                        lambda: tmp_path / "does-not-exist.py")
    with pytest.raises(RuntimeError):
        with autoproxy.scope_proxy_process(_scope(tmp_path), tmp_path / "run"):
            pass


def test_scope_proxy_process_spawns_and_enforces_scope(tmp_path):
    """Spawn the REAL proxy, confirm DRAG0N_HTTP_PROXY is set to a live listener
    that enforces scope (in-scope host tunnels/forwards; out-of-scope -> 403),
    then confirm it is torn down. Loopback only; no external network."""
    sc = _scope(tmp_path, domains='["127.0.0.1", "localhost"]', allow_sub=False)
    run_dir = tmp_path / "run"
    before = os.environ.get("DRAG0N_HTTP_PROXY")
    with autoproxy.scope_proxy_process(sc, run_dir, timeout=15) as proxy_url:
        assert os.environ["DRAG0N_HTTP_PROXY"] == proxy_url
        # An out-of-scope host must be refused by the proxy (403), proving the
        # spawned proxy is really enforcing our serialized scope.
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
        req = urllib.request.Request("http://example.com/", method="GET")
        try:
            opener.open(req, timeout=5)
            denied = False
        except urllib.error.HTTPError as e:
            denied = (e.code == 403)
        except Exception:
            denied = False
        assert denied, "proxy should 403 an out-of-scope host"
        assert (run_dir / "audit.jsonl").exists()
    # torn down: DRAG0N_HTTP_PROXY restored to whatever it was before the block
    assert os.environ.get("DRAG0N_HTTP_PROXY") == before
