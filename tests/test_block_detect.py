"""Access-interference detection — classify WAF/rate-limit responses, disclose them."""
from __future__ import annotations

from drag0n_engine import block_detect
from drag0n_engine.findings import Finding


def _httpx(host, status, title):
    return Finding(
        title=title or f"Live host: {host}", target=host, source_tool="httpx",
        evidence={"host": host, "status_code": status, "title": title},
        severity="informational", confidence=0.8, status="candidate",
        description="httpx probe",
    )


def test_classifies_wordfence_and_429_and_cloudflare():
    assert "Wordfence" in block_detect.classify(
        {"status_code": 503, "title": "Your access to this site has been limited by the site owner"})
    assert "429" in block_detect.classify({"status_code": 429, "title": "Too Many Requests"})
    assert "Cloudflare" in block_detect.classify(
        {"status_code": 403, "title": "Attention Required! | Cloudflare"})


def test_does_not_flag_normal_responses():
    # a plain app 403 / 503 / 200 is NOT interference
    assert block_detect.classify({"status_code": 403, "title": "403 Forbidden"}) is None
    assert block_detect.classify({"status_code": 200, "title": "Welcome"}) is None
    assert block_detect.classify({"status_code": 503, "title": "Service Unavailable"}) is None
    assert block_detect.classify({}) is None


def test_detect_blocks_maps_hosts_and_ignores_non_httpx():
    findings = [
        _httpx("uni-a.example", 503, "Your access to this site has been limited by the site owner"),
        _httpx("ftp.uni-a.example", 200, "Live host"),      # fine, not blocked
        Finding(title="Open port 443/tcp on uni-a.example", target="uni-a.example",
                source_tool="portscan", evidence={"host": "uni-a.example", "port": 443},
                severity="informational", confidence=0.9, status="candidate",
                description="port"),                      # non-httpx: ignored
    ]
    blocked = block_detect.detect_blocks(findings)
    assert list(blocked) == ["uni-a.example"]
    assert "Wordfence" in blocked["uni-a.example"]


def test_detect_blocks_falls_back_to_finding_title():
    # Regression: the real httpx adapter historically put the page <title> ONLY
    # on the finding's display title, not in evidence, and the Wordfence lock
    # page is 503 (not 429) — so a block slipped past detection and read as
    # clean. detect_blocks must catch it from the finding title too.
    f = Finding(
        title="Your access to this site has been limited by the site owner",
        target="https://uni-a.example", source_tool="httpx",
        evidence={"host": "uni-a.example", "status_code": 503},  # no 'title' key
        severity="informational", confidence=0.8, status="candidate",
        description="httpx probe",
    )
    blocked = block_detect.detect_blocks([f])
    assert list(blocked) == ["uni-a.example"]
    assert "Wordfence" in blocked["uni-a.example"]


def test_normal_live_host_title_is_not_flagged():
    # The generic "Live host: ..." display title must never be read as a block.
    f = Finding(title="Live host: https://ftp.uni-a.example", target="https://ftp.uni-a.example",
                source_tool="httpx", evidence={"host": "ftp.uni-a.example", "status_code": 200},
                severity="informational", confidence=0.8, status="candidate",
                description="httpx probe")
    assert block_detect.detect_blocks([f]) == {}


def test_httpx_adapter_puts_title_in_evidence():
    # The adapter must surface the page title in evidence so block_detect sees it
    # directly (not only via the finding-title fallback).
    from drag0n_engine.adapters import httpx as httpx_adapter
    obj = {
        "url": "https://uni-a.example", "status_code": 503, "host": "uni-a.example",
        "title": "Your access to this site has been limited by the site owner",
        "webserver": "nginx",
    }
    f = httpx_adapter._to_finding(obj, "https://uni-a.example")
    assert f.evidence.get("title") == "Your access to this site has been limited by the site owner"
    assert "Wordfence" in (block_detect.classify(f.evidence) or "")


def test_coverage_says_reduced_not_complete_when_blocked():
    # With a blocked host and no scanner errors, coverage must not read a flat
    # "All planned scanners completed" — it softens to note reduced coverage.
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    f = Finding(title="Your access to this site has been limited by the site owner",
                target="https://uni-a.example", source_tool="httpx",
                evidence={"host": "uni-a.example", "status_code": 503,
                          "title": "Your access to this site has been limited by the site owner"},
                severity="informational", confidence=0.8, status="candidate",
                description="httpx probe")
    model = _model_from_findings("run-cov", [f], engagement="t", domains=["uni-a.example"],
                                 repo_paths=[], images=[], artifacts_dir="",
                                 scan_status={"ran": ["httpx"], "errors": [],
                                              "blocked_hosts": {"uni-a.example": "Wordfence (HTTP 503)"}})
    en = report_mod._render(model, "en")
    assert "coverage was reduced on some hosts" in en
    assert "All planned scanners for this run completed." not in en


def test_report_discloses_interference_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    model = _model_from_findings(
        "run-x",
        [_httpx("uni-a.example", 503,
                "Your access to this site has been limited by the site owner")],
        engagement="test", domains=["uni-a.example"], repo_paths=[], images=[],
        artifacts_dir="",
        scan_status={"kind": "web", "ran": ["httpx"], "errors": [],
                     "blocked_hosts": {
                         "uni-a.example": "Wordfence rate-limit/block page (HTTP 503)"}},
    )
    en = report_mod._render(model, "en")
    assert "Access interference" in en and "uni-a.example" in en and "allowlist" in en
    ar = report_mod._render(model, "ar")
    assert "تداخل في الوصول" in ar


def test_correlation_timeout_disclosed_not_read_as_complete():
    # A version->CVE correlation timeout drops the version's CVEs from the report.
    # The report must DISCLOSE the gap (and not read "complete"), so a reader knows
    # the finding is missing due to a tooling timeout, not because it's fixed.
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    from drag0n_engine.report import html as html_mod
    model = _model_from_findings(
        "run-corr", [_httpx("portal.uni-a.example", 200, "OK")],
        engagement="t", domains=["uni-a.example"], repo_paths=[], images=[],
        artifacts_dir="",
        scan_status={"ran": ["httpx", "banner", "nuclei"], "errors": [],
                     "correlation_errors": [
                         {"product": "tomcat", "version": "9.0.91",
                          "reason": "grype timed out"}]})
    en = report_mod._render(model, "en")
    assert "correlation gap" in en.lower()
    assert "tomcat" in en and "9.0.91" in en
    # a correlation gap means coverage is NOT complete
    assert "All planned scanners for this run completed." not in en
    assert "coverage was reduced on some hosts" in en
    # VPN/network cannot cause it — the note must say so (ties to the offline step)
    assert "VPN" in en
    html = html_mod.render_html(model, "en")
    assert "correlation gap" in html.lower() and "tomcat" in html
    ar = report_mod._render(model, "ar")
    assert "فجوة في ربط الإصدار" in ar
