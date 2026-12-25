"""Subdomain enumeration adapter — offline, no real DNS or network."""
from __future__ import annotations

import textwrap

from drag0n_engine.adapters import subdomains
from drag0n_engine.scope import Scope


def _scope(tmp_path, domains='["uni-a.example"]'):
    p = tmp_path / "scope.yaml"
    p.write_text(textwrap.dedent(f"""\
        version: 1
        authorized: true
        authorized_by: test
        targets:
          domains: {domains}
          ip_ranges: []
        limits:
          rate_limit_per_host: 5
    """))
    return Scope.load(str(p))


def _resolver(resolvable):
    """Fake resolver: only hosts in `resolvable` resolve, to a fixed IP."""
    def r(host, timeout):
        return ["203.0.113.10"] if host in resolvable else []
    return r


def test_host_of_variants():
    assert subdomains.host_of("https://portal.uni-a.example/x") == "portal.uni-a.example"
    assert subdomains.host_of("uni-a.example:8443") == "uni-a.example"
    assert subdomains.host_of("uni-a.example") == "uni-a.example"


def test_resolved_in_scope_subdomain_is_discovered(tmp_path):
    sc = _scope(tmp_path)
    res = subdomains.enumerate(
        "uni-a.example", sc, offline=True,
        resolver=_resolver({"uni-a.example", "portal.uni-a.example"}),
    )
    assert "portal.uni-a.example" in res.hosts         # resolvable + in scope
    assert "uni-a.example" in res.hosts                 # apex resolves too
    # a finding is emitted for the discovered host, but NOT for the apex itself
    titles = [f.title for f in res.findings]
    assert any("portal.uni-a.example" in t for t in titles)
    assert not any(t.endswith(": uni-a.example") for t in titles)
    f = res.findings[0]
    assert f.source_tool == "subdomains" and f.status == "candidate"
    assert f.severity == "informational"
    assert f.evidence["type"] == "subdomain"


def test_unresolvable_candidates_are_dropped(tmp_path):
    sc = _scope(tmp_path)
    res = subdomains.enumerate(
        "uni-a.example", sc, offline=True,
        resolver=_resolver({"uni-a.example"}),   # no subdomain resolves
    )
    assert res.hosts == ["uni-a.example"]
    assert res.findings == []                 # nothing speculative reported


def test_out_of_scope_resolved_host_is_dropped(tmp_path):
    sc = _scope(tmp_path)
    # portal.evil.com resolves but is not under the scoped domain -> excluded
    res = subdomains.enumerate(
        "uni-a.example", sc, offline=True,
        extra_candidates=["portal.evil.com"],
        resolver=_resolver({"uni-a.example", "portal.evil.com"}),
    )
    assert "portal.evil.com" not in res.hosts


def test_ct_cache_offline_source(tmp_path):
    sc = _scope(tmp_path)
    cache = tmp_path / "ct.txt"
    cache.write_text("lms.uni-a.example\n*.vpn.uni-a.example\nout.example.com\n")
    res = subdomains.enumerate(
        "uni-a.example", sc, offline=True, ct_cache=str(cache),
        resolver=_resolver({"uni-a.example", "lms.uni-a.example"}),
    )
    assert "lms.uni-a.example" in res.hosts
    assert "ct-cache" in res.sources_used


def test_online_ct_fetcher_used_only_when_not_offline(tmp_path):
    sc = _scope(tmp_path)
    calls = []

    def ct(apex, timeout):
        calls.append(apex)
        return ["git.uni-a.example"]

    # offline=True -> fetcher must NOT be called
    subdomains.enumerate("uni-a.example", sc, offline=True, ct_fetcher=ct,
                         resolver=_resolver({"uni-a.example"}))
    assert calls == []

    # offline=False -> fetcher IS called and its host is probed/kept
    res = subdomains.enumerate(
        "uni-a.example", sc, offline=False, ct_fetcher=ct,
        resolver=_resolver({"uni-a.example", "git.uni-a.example"}),
    )
    assert calls == ["uni-a.example"]
    assert "git.uni-a.example" in res.hosts
    assert "ct" in res.sources_used


def test_default_ct_fetcher_swallows_network_failure(monkeypatch):
    # The default online source must degrade to [] on any network error so a
    # scan never aborts over an unreachable crt.sh.
    def boom(*a, **k):
        raise OSError("blocked by proxy")

    monkeypatch.setattr(subdomains.urllib.request, "urlopen", boom)
    assert subdomains._default_ct_fetcher("uni-a.example", 0.1) == []
