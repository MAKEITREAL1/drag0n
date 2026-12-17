"""Verbose-error / debug-page disclosure detector."""
from __future__ import annotations

from drag0n_engine import error_disclosure as ed
from drag0n_engine.findings import Finding

# A trimmed slice of the real test.alraziuni.edu.ye Twig/Yii trace.
TWIG_BODY = (
    "Twig Runtime Error – Twig\\Error\\RuntimeError\n"
    'Key "icon" ... does not exist in "_partials/entry/cbCards.twig" at line 31.\n'
    "1. in /home/alraziuniedu/nextjscms/templates/_partials/entry/cbCards.twig at line 31\n"
    "48. in /home/alraziuniedu/test.alraziuni.edu.ye/index.php at line 12\n"
    "Yii Framework/2.0.55\n"
)


def _httpx(host, status, title):
    return Finding(title=title, target=host, source_tool="httpx",
                   evidence={"host": host, "url": f"https://{host}", "status_code": status,
                             "title": title},
                   severity="informational", confidence=0.8, status="candidate",
                   description="httpx probe")


def _nuclei_body(host, body):
    return Finding(title="HTTP Response", target=host, source_tool="nuclei",
                   evidence={"host": host, "response": body},
                   severity="informational", confidence=0.7, status="candidate",
                   description="nuclei")


def test_classify_extracts_framework_version_and_paths():
    info = ed.classify(TWIG_BODY)
    assert info and info["product"] == "yii" and info["version"] == "2.0.55"
    assert any("/home/alraziuniedu/" in p for p in info["paths"])


def test_normal_error_pages_are_not_flagged():
    assert ed.classify("<title>403 Forbidden</title> nginx") is None
    assert ed.classify("<title>500 Internal Server Error</title>") is None
    assert ed.classify("Attention Required! | Cloudflare") is None
    assert ed.classify("") is None


def test_detect_from_title_only_fires_without_body():
    # httpx only captures the title; with no body fetch, detection still triggers
    # (lower confidence) rather than missing the disclosure.
    f = _httpx("test.alraziuni.edu.ye", 500, "Twig Runtime Error – Twig\\Error\\RuntimeError")
    out = ed.detect([f], enrich=False)
    assert len(out) == 1
    d = out[0]
    assert d.source_tool == "error-disclosure" and d.severity == "medium"
    assert d.evidence["host"] == "test.alraziuni.edu.ye"
    assert d.confidence == 0.6                 # title-only
    assert "product" not in d.evidence         # no version from a bare title


def test_title_only_enriched_by_proxied_body_fetch():
    # httpx gave only the title, but the bounded body fetch pulls the full trace,
    # so the version is extracted and fed to correlation.
    f = _httpx("test.alraziuni.edu.ye", 500, "Twig Runtime Error – Twig\\Error\\RuntimeError")
    out = ed.detect([f], fetch=lambda url: TWIG_BODY)
    assert len(out) == 1
    d = out[0]
    assert d.confidence == 0.8
    assert d.evidence["product"] == "yii" and d.evidence["version"] == "2.0.55"
    assert d.evidence["disclosed_paths"]


def test_detect_body_confirmed_feeds_correlation():
    # a body hit wins over a title-only hit for the same host, and carries
    # product/version so version->CVE correlation picks it up.
    host = "test.alraziuni.edu.ye"
    out = ed.detect([
        _httpx(host, 500, "Twig Runtime Error – Twig\\Error\\RuntimeError"),
        _nuclei_body(host, TWIG_BODY),
    ])
    assert len(out) == 1                        # deduped to one per host
    d = out[0]
    assert d.confidence == 0.8                  # body-confirmed
    assert d.evidence["product"] == "yii" and d.evidence["version"] == "2.0.55"
    assert d.evidence["disclosed_paths"]


def test_report_renders_error_disclosure_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    findings = ed.detect([_nuclei_body("test.alraziuni.edu.ye", TWIG_BODY)])
    model = _model_from_findings(
        "run-ed", findings, engagement="test",
        domains=["alraziuni.edu.ye"], repo_paths=[], images=[], artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "Verbose error / debug page disclosure" in en and "debug" in en.lower()
    ar = report_mod._render(model, "ar")
    assert "وضع التصحيح" in ar
