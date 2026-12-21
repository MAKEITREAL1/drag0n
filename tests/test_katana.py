"""Crawler / attack-surface adapter (B2.1) — hermetic, no network, no payloads."""

import json

import pytest

from drag0n_engine.adapters import katana
from drag0n_engine.scope import ScopeError
from tests.conftest import make_fake_binary


# --- pure helpers ----------------------------------------------------------

def test_points_from_query_params():
    pts = katana.points_from("https://h.example.invalid/s?q=1&cat=books", "GET")
    assert [(p.param, p.location) for p in pts] == [("q", "query"), ("cat", "query")]


def test_points_from_body():
    pts = katana.points_from("https://h.example.invalid/login", "POST", "user=a&pw=b")
    assert [(p.param, p.location) for p in pts] == [("user", "body"), ("pw", "body")]
    assert all(p.method == "POST" for p in pts)


def test_points_from_bare_path_still_yields_one():
    pts = katana.points_from("https://h.example.invalid/about", "GET")
    assert len(pts) == 1 and pts[0].param == "" and pts[0].location == "path"


def test_points_dedupe():
    pts = katana.points_from("https://h.example.invalid/s?q=1&q=2", "GET")
    # same param name, same location -> one point (value is context only)
    assert len([p for p in pts if p.param == "q"]) == 1


def test_points_from_seeds_scope_gated_and_resolved():
    """Seed URLs: relative paths resolve against base, every seed is scope-checked,
    out-of-scope seeds are refused (counted, not tested), comments/blank lines ignored."""
    class _S:
        def check(self, url):
            return ("good.example.invalid" in url, "")
    seeds = [
        "https://good.example.invalid/rest/basket/1",   # in scope, bare path (for IDOR)
        "/rest/products/search?q=1",                    # relative -> resolved against base
        "https://evil.example.invalid/x?y=1",           # out of scope -> refused
        "# a comment",                                  # ignored
        "",                                             # ignored
    ]
    pts, in_scope, refused = katana.points_from_seeds(
        seeds, _S(), base="https://good.example.invalid")
    assert in_scope == 2 and refused == 1
    assert "q" in [p.param for p in pts]                               # query seed is injectable
    assert any(p.location == "path" and p.param == "" for p in pts)    # bare path -> IDOR surface
    assert all(p.source == "seed" for p in pts)                        # tagged as seeded


def test_parse_line_shapes():
    assert katana._parse_line({"request": {"endpoint": "https://h/x", "method": "GET"}})[0] == "https://h/x"
    assert katana._parse_line({"url": "https://h/y"})[0] == "https://h/y"
    assert katana._parse_line({"nothing": 1}) is None
    assert katana._parse_line("notadict") is None


# --- crawl() with a fake katana binary -------------------------------------

def _fake_katana(tmp_path, lines):
    body = "".join(f"echo '{json.dumps(o)}'\n" for o in lines)
    return make_fake_binary(tmp_path, "katana", body)


def test_crawl_scope_gates_discovered_urls(scope, monkeypatch, tmp_path):
    """A crawler wanders; only in-scope URLs enter the surface, the rest are
    counted as refused — never added, never tested."""
    lines = [
        {"request": {"endpoint": "https://example.invalid/search?q=1", "method": "GET"}},
        {"request": {"endpoint": "https://example.invalid/login", "method": "POST",
                     "body": "user=a&pw=b"}},
        {"request": {"endpoint": "https://evil-third-party.invalid/track?u=x", "method": "GET"}},
        {"request": {"endpoint": "https://example.invalid/search?q=1", "method": "GET"}},  # dup
    ]
    monkeypatch.setenv("DRAG0N_KATANA_BIN", _fake_katana(tmp_path, lines))
    res = katana.crawl("https://example.invalid", scope)

    assert res.ok
    assert res.reached == 2                       # dup collapsed, off-site refused
    assert res.out_of_scope_skipped == 1          # the third-party URL, counted not followed
    assert not any("evil-third-party" in u for u in res.endpoints)
    params = {(p.param, p.location) for p in res.points if p.param}
    assert ("q", "query") in params and ("user", "body") in params and ("pw", "body") in params
    # coverage finding discloses the surface + the refusal count
    surf = [f for f in res.findings if f.evidence.get("type") == "attack-surface"][0]
    assert surf.evidence["out_of_scope_skipped"] == 1


def test_crawl_refuses_out_of_scope_seed(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_KATANA_BIN", _fake_katana(tmp_path, []))
    with pytest.raises(ScopeError):
        katana.crawl("https://google.com", scope)


def test_crawl_unavailable_is_disclosed_not_clean(scope, monkeypatch):
    """No crawler -> an explicit coverage-gap finding, never a silent empty pass."""
    monkeypatch.delenv("DRAG0N_KATANA_BIN", raising=False)
    monkeypatch.setattr(katana, "is_available", lambda: False)
    res = katana.crawl("https://example.invalid", scope)
    assert res.ok is False and res.reached == 0
    f = res.findings[0]
    assert f.evidence["type"] == "coverage"
    assert "NOT mapped" in f.title


def test_crawl_endpoint_cap_marks_partial(scope, monkeypatch, tmp_path):
    lines = [{"request": {"endpoint": f"https://example.invalid/p{i}", "method": "GET"}}
             for i in range(5)]
    monkeypatch.setenv("DRAG0N_KATANA_BIN", _fake_katana(tmp_path, lines))
    res = katana.crawl("https://example.invalid", scope, max_endpoints=3)
    assert res.reached == 3
    surf = [f for f in res.findings if f.evidence.get("type") == "attack-surface"][0]
    assert surf.evidence["capped"] is True
    assert "partial" in surf.description.lower()


# --- B2.6: SPA-aware crawl flags + headless --------------------------------

def test_build_cmd_enables_js_crawl_and_known_files():
    c = katana._build_cmd("http://h", "http://127.0.0.1:8899", 3, 180, 5, None, headless=False)
    assert "-jc" in c                          # JS crawling (SPA/REST surface)
    assert c[c.index("-kf") + 1] == "all"      # known files
    assert "-headless" not in c                # off by default


def test_build_cmd_headless_adds_sandbox_flag():
    c = katana._build_cmd("http://h", "http://127.0.0.1:8899", 3, 180, 5, None, headless=True)
    assert "-headless" in c and "-no-sandbox" in c


def test_build_cmd_passes_auth_headers():
    c = katana._build_cmd("http://h", "http://127.0.0.1:8899", 3, 180, 5,
                          {"Cookie": "s=1"}, headless=False)
    assert "-H" in c and "Cookie: s=1" in c


# --- B2.7: crawl-direct + native scope (proxy was strangling the crawl) ------

def test_build_cmd_always_has_native_fqdn_scope():
    c = katana._build_cmd("http://h", None, 3, 180, 5, None, headless=False)
    assert c[c.index("-fs") + 1] == "fqdn"   # katana can't leave the target host


def test_build_cmd_direct_when_no_proxy():
    c = katana._build_cmd("http://h", None, 3, 180, 5, None, headless=False)
    assert "-proxy" not in c                  # read-only crawl runs direct


def test_build_cmd_uses_proxy_when_given():
    c = katana._build_cmd("http://h", "http://127.0.0.1:8899", 3, 180, 5, None, headless=False)
    assert c[c.index("-proxy") + 1] == "http://127.0.0.1:8899"


def test_crawl_defaults_to_direct(scope, monkeypatch, tmp_path):
    """crawl(use_proxy=False) must not route katana through the proxy."""
    captured = {}
    real_build = katana._build_cmd

    def spy(target, proxy_url, *a, **k):
        captured["proxy_url"] = proxy_url
        return real_build(target, proxy_url, *a, **k)
    monkeypatch.setattr(katana, "_build_cmd", spy)
    monkeypatch.setenv("DRAG0N_KATANA_BIN",
                       _fake_katana(tmp_path, [{"request": {"endpoint": "https://example.invalid/x"}}]))
    katana.crawl("https://example.invalid", scope)
    assert captured["proxy_url"] is None       # direct by default
