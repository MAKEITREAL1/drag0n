"""Error-page/banner version probe — injected fetch, no network, no proxy."""
from __future__ import annotations

import textwrap

from drag0n_engine.adapters import banner, cve_match, fingerprint
from drag0n_engine.scope import Scope, ScopeError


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


_TOMCAT_404 = (
    "<!doctype html><html><head><title>HTTP Status 404</title></head>"
    "<body><h1>HTTP Status 404 - Not Found</h1>"
    "<hr><h3>Apache Tomcat/9.0.91</h3></body></html>"
)


def test_banner_reads_version_from_error_page_body(tmp_path):
    sc = _scope(tmp_path)
    # Server header suppressed; version only in the 404 footer.
    fetched = {}

    def fake_fetch(base_url, path, scope, timeout):
        fetched["url"] = base_url + path
        return 404, None, _TOMCAT_404

    out = banner.run("https://portal.uni-a.example", sc, fetch=fake_fetch)
    assert len(out) == 1
    f = out[0]
    assert f.source_tool == "banner" and f.status == "candidate"
    assert f.severity == "informational"
    assert f.evidence["type"] == "version-banner"
    assert f.evidence["product"] == "tomcat" and f.evidence["version"] == "9.0.91"
    # it probed a path under the target host
    assert fetched["url"].startswith("https://portal.uni-a.example/")


def test_banner_reads_version_from_server_header(tmp_path):
    sc = _scope(tmp_path)
    out = banner.run("https://x.uni-a.example", sc,
                     fetch=lambda *a, **k: (404, "Apache Tomcat/9.0.91", "nope"))
    assert any(f.evidence["version"] == "9.0.91" for f in out)


def test_banner_no_version_yields_nothing(tmp_path):
    sc = _scope(tmp_path)
    out = banner.run("https://x.uni-a.example", sc,
                     fetch=lambda *a, **k: (404, "nginx", "<h1>Not Found</h1>"))
    assert out == []


def test_banner_unreachable_host_is_safe(tmp_path):
    sc = _scope(tmp_path)
    out = banner.run("https://x.uni-a.example", sc,
                     fetch=lambda *a, **k: (None, None, None))
    assert out == []


def test_banner_refuses_out_of_scope(tmp_path):
    sc = _scope(tmp_path)
    try:
        banner.run("https://evil.example.com", sc, fetch=lambda *a, **k: (404, None, ""))
        assert False, "expected ScopeError"
    except ScopeError:
        pass


def test_banner_finding_feeds_correlation(tmp_path, monkeypatch):
    # The explicit product/version a banner finding carries must be read back by
    # the scan's auto-correlation (via fingerprint.extract_from_evidence) so the
    # error-page version turns into candidate CVEs end to end.
    sc = _scope(tmp_path)
    out = banner.run("https://portal.uni-a.example", sc,
                     fetch=lambda *a, **k: (404, None, _TOMCAT_404))
    fps = fingerprint.extract_from_evidence(out[0].evidence)
    assert any(f.product == "tomcat" and f.version == "9.0.91" for f in fps)
