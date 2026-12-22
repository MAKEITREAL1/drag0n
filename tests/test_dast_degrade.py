"""DAST graceful degrade: a missing crawler must not abort an API scan when the
OpenAPI spec (or seed URLs) can still map the surface. Only abort when NOTHING
yields a testable point — and always as a disclosed coverage gap, never 'clean'."""

import pytest

import drag0n_engine.cli as cli
from drag0n_engine.scope import Scope


class _Pt:
    def __init__(self, method, url, param, location):
        self.method, self.url, self.param, self.location = method, url, param, location


class _Finding:
    def __init__(self, title):
        self.title, self.description = title, "crawler unavailable"
        self.evidence, self.status, self.severity, self.target = {}, "", "info", ""


class _Crawl:
    def __init__(self, ok, points=(), findings=()):
        self.ok = ok
        self.points = list(points)
        self.findings = list(findings)
        self.reached = len(self.points)
        self.out_of_scope_skipped = 0


class _Res:
    def __init__(self):
        self.findings = []
        self.inconclusive = self.skipped_state_changing = self.auth_required = 0
        self.capped = False


def _scope(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("engagement: t\nauthorized: true\nauthorized_by: t\n"
                 "targets:\n  domains:\n    - localhost\n")
    return Scope.load(p)


def _patch_checks(monkeypatch, recorder):
    """Stub every active-check runner + sender so _execute_dast is driven in isolation."""
    monkeypatch.setattr(cli, "console", cli.console)  # keep console
    import drag0n_engine.dast.http as http_mod
    import drag0n_engine.dast.active as active_mod
    import drag0n_engine.dast.blind as blind_mod
    import drag0n_engine.dast.nosqli as nosqli_mod
    import drag0n_engine.dast.union as union_mod
    import drag0n_engine.dast.redirect as redirect_mod

    monkeypatch.setattr(http_mod, "make_sender", lambda *a, **k: (lambda *_a, **_k: None))

    def active(points, *a, **k):
        recorder["active_points"] = list(points)
        return _Res()
    monkeypatch.setattr(active_mod, "run_active_checks", active)
    monkeypatch.setattr(blind_mod, "run_blind_sqli", lambda *a, **k: _Res())
    monkeypatch.setattr(nosqli_mod, "run_nosqli_checks", lambda *a, **k: _Res())
    monkeypatch.setattr(union_mod, "run_union_sqli", lambda *a, **k: _Res())
    monkeypatch.setattr(redirect_mod, "run_redirect_checks", lambda *a, **k: _Res())


def test_proceeds_on_spec_when_crawler_unavailable(tmp_path, monkeypatch):
    import drag0n_engine.adapters.katana as katana_mod
    import drag0n_engine.dast.openapi as openapi_mod
    rec = {}
    # crawler down, but the OpenAPI spec yields one injectable point
    monkeypatch.setattr(katana_mod, "crawl",
                        lambda *a, **k: _Crawl(ok=False, findings=[_Finding("Attack surface NOT mapped")]))
    spec_pt = _Pt("GET", "http://localhost:4444/api/x", "id", "query")
    monkeypatch.setattr(openapi_mod, "discover", lambda *a, **k: ([spec_pt], None))
    _patch_checks(monkeypatch, rec)

    # must NOT raise SystemExit — it should proceed on the spec surface
    cli._execute_dast("http://localhost:4444", _scope(tmp_path), auth={}, authed=True,
                      auth2=None, allow_sc=False, depth=1, max_endpoints=10,
                      max_requests=10, headless=False, seed_urls=(), oob_mode="none")
    assert rec["active_points"] == [spec_pt]   # the spec point was actually tested


def test_aborts_when_no_surface_at_all(tmp_path, monkeypatch):
    import drag0n_engine.adapters.katana as katana_mod
    import drag0n_engine.dast.openapi as openapi_mod
    rec = {}
    monkeypatch.setattr(katana_mod, "crawl",
                        lambda *a, **k: _Crawl(ok=False, findings=[_Finding("Attack surface NOT mapped")]))
    monkeypatch.setattr(openapi_mod, "discover", lambda *a, **k: ([], None))  # no spec
    _patch_checks(monkeypatch, rec)

    with pytest.raises(SystemExit):   # nothing to test -> honest abort
        cli._execute_dast("http://localhost:4444", _scope(tmp_path), auth={}, authed=True,
                          auth2=None, allow_sc=False, depth=1, max_endpoints=10,
                          max_requests=10, headless=False, seed_urls=(), oob_mode="none")
    assert "active_points" not in rec   # checks never ran


def test_mass_auth_block_with_token_warns_not_clean(tmp_path, monkeypatch):
    """A supplied token that gets ~every point auth-blocked must warn, never read clean."""
    import io
    from rich.console import Console
    import drag0n_engine.adapters.katana as katana_mod
    import drag0n_engine.dast.openapi as openapi_mod
    rec = {}
    pts = [_Pt("GET", f"http://localhost:4444/api/{i}", "id", "query") for i in range(20)]
    monkeypatch.setattr(katana_mod, "crawl", lambda *a, **k: _Crawl(ok=True, points=pts))
    monkeypatch.setattr(openapi_mod, "discover", lambda *a, **k: ([], None))
    _patch_checks(monkeypatch, rec)

    import drag0n_engine.dast.active as active_mod

    def active_blocked(points, *a, **k):
        r = _Res(); r.auth_required = 60; return r   # token supplied, all walls
    monkeypatch.setattr(active_mod, "run_active_checks", active_blocked)

    buf = io.StringIO()
    monkeypatch.setattr(cli, "console", Console(file=buf, width=240))
    cli._execute_dast("http://localhost:4444", _scope(tmp_path),
                      auth={"Authorization": "Bearer x"}, authed=True, auth2=None,
                      allow_sc=False, depth=1, max_endpoints=10, max_requests=10,
                      headless=False, seed_urls=(), oob_mode="none")
    out = " ".join(buf.getvalue().split())   # normalize rich's word-wrap newlines
    assert "expired or invalid" in out and "not a clean result" in out
