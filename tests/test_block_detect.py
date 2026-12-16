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
        _httpx("ust.edu.ye", 503, "Your access to this site has been limited by the site owner"),
        _httpx("ftp.ust.edu.ye", 200, "Live host"),      # fine, not blocked
        Finding(title="Open port 443/tcp on ust.edu.ye", target="ust.edu.ye",
                source_tool="portscan", evidence={"host": "ust.edu.ye", "port": 443},
                severity="informational", confidence=0.9, status="candidate",
                description="port"),                      # non-httpx: ignored
    ]
    blocked = block_detect.detect_blocks(findings)
    assert list(blocked) == ["ust.edu.ye"]
    assert "Wordfence" in blocked["ust.edu.ye"]


def test_report_discloses_interference_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    model = _model_from_findings(
        "run-x",
        [_httpx("ust.edu.ye", 503,
                "Your access to this site has been limited by the site owner")],
        engagement="test", domains=["ust.edu.ye"], repo_paths=[], images=[],
        artifacts_dir="",
        scan_status={"kind": "web", "ran": ["httpx"], "errors": [],
                     "blocked_hosts": {
                         "ust.edu.ye": "Wordfence rate-limit/block page (HTTP 503)"}},
    )
    en = report_mod._render(model, "en")
    assert "Access interference" in en and "ust.edu.ye" in en and "allowlist" in en
    ar = report_mod._render(model, "ar")
    assert "تداخل في الوصول" in ar
