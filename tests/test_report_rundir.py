"""U5a: render a bilingual report directly from a runner run directory.

The console/CLI must be able to report on a run produced by the runner (findings
live in ``findings/*.json``, not a drag0n SQLite store). This proves the run-dir
loader + extractor + the ``drag0n report --run-dir`` CLI, in English and Arabic.
"""
from __future__ import annotations

import json

from drag0n_engine.findings import Finding
from drag0n_engine.report import i18n
from drag0n_engine.report.model import (
    extract_model_from_run_dir,
    findings_from_run_dir,
)
from drag0n_engine.report.report import render_markdown
from drag0n_engine.report.html import render_html


def _seed_run_dir(tmp_path, engagement="متجر الاختبار"):
    rd = tmp_path / "runs" / "r1"
    (rd / "findings").mkdir(parents=True)
    findings = [
        Finding(title="SQL injection", target="http://shop.invalid/login",
                source_tool="nuclei", evidence={"type": "http", "class": "injection"},
                cwe="CWE-89", severity="critical", confidence=0.95, status="candidate",
                remediation="Use parameterized queries.", run_id="r1",
                description="Login form concatenates user input into SQL."),
        Finding(title="Vulnerable dep", target="image:alpine:3.10", source_tool="trivy",
                evidence={"type": "container"}, cwe="CWE-310",
                severity="medium", confidence=0.8, status="candidate", run_id="r1"),
    ]
    for f in findings:
        (rd / "findings" / f"{f.id.upper()}.json").write_text(
            json.dumps(f.to_runner_dict(), indent=2), encoding="utf-8")
    (rd / "scope.json").write_text(
        json.dumps({"engagement": engagement, "target": "shop.invalid",
                    "in_scope": ["shop.invalid"]}), encoding="utf-8")
    return rd


def test_findings_loaded_from_run_dir_roundtrip(tmp_path):
    rd = _seed_run_dir(tmp_path)
    loaded = findings_from_run_dir(rd)
    assert len(loaded) == 2
    by_tool = {f.source_tool: f for f in loaded}
    sqli = by_tool["nuclei"]
    assert sqli.title == "SQL injection"
    assert sqli.severity == "critical"
    assert sqli.cwe == "CWE-89"
    assert sqli.remediation == "Use parameterized queries."
    assert sqli.status == "candidate"


def test_extract_model_from_run_dir_both_languages(tmp_path):
    rd = _seed_run_dir(tmp_path)
    model = extract_model_from_run_dir(rd)
    assert model.engagement == "متجر الاختبار"      # from scope.json
    assert model.total == 2
    assert model.sev_counts["critical"] == 1
    en, ar = render_markdown(model, "en"), render_markdown(model, "ar")
    # Same facts both languages.
    for ident in ("CWE-89", "SQL injection", "nuclei", "Use parameterized queries."):
        assert ident in en and ident in ar
    # Arabic localizes structure; English stays English.
    assert f"## {i18n.L['ar']['findings']}" in ar
    assert "## Findings" in en and "## Findings" not in ar
    # HTML both languages, Arabic RTL.
    assert '<html lang="ar" dir="rtl">' in render_html(model, "ar")
    assert '<html lang="en" dir="ltr">' in render_html(model, "en")


def test_empty_run_dir_is_safe(tmp_path):
    rd = tmp_path / "runs" / "empty"
    rd.mkdir(parents=True)
    assert findings_from_run_dir(rd) == []
    model = extract_model_from_run_dir(rd, run_id="empty")
    assert model.total == 0
    assert "_No findings._" in render_markdown(model, "en") or "No findings" in render_markdown(model, "en")


def test_run_dir_roundtrip_preserves_report_evidence(tmp_path):
    """B8: file/line/rule/type survive the findings/*.json round-trip via
    report_evidence, so a report built from a run dir keeps B1 (location),
    B2 (hardening class) and B3 (rule id) — not just the scan root + title."""
    rd = tmp_path / "runs" / "r3"
    (rd / "findings").mkdir(parents=True)
    f = Finding(
        title="DS-0002: USER", target="/repo", source_tool="trivy",
        evidence={"type": "config", "rule": "DS-0002",
                  "file": "/repo/backend/Dockerfile", "line": 1},
        severity="high", confidence=0.85, status="candidate", run_id="r3",
        remediation="Add USER", description="Specify USER")
    (rd / "findings" / "F.json").write_text(
        json.dumps(f.to_runner_dict()), encoding="utf-8")

    model = extract_model_from_run_dir(rd, run_id="r3")
    assert model.total == 1
    row = model.findings[0]
    assert row.location == "/repo/backend/Dockerfile:1"   # B1 survives
    assert row.rule_id == "DS-0002"                        # B3 grouping key survives
    assert row.kind == "hardening"                         # B2 class survives


def test_malformed_finding_is_skipped_not_crash(tmp_path):
    """One invalid finding file (e.g. status=validated with empty poc, which the
    Finding invariant rejects) must be SKIPPED, never crash the whole run's
    report."""
    rd = tmp_path / "runs" / "r2"
    (rd / "findings").mkdir(parents=True)
    good = Finding(title="XSS", target="http://x/", source_tool="nuclei",
                   evidence={"type": "http"}, severity="high", confidence=0.8,
                   status="candidate", run_id="r2")
    (rd / "findings" / "GOOD.json").write_text(
        json.dumps(good.to_runner_dict()), encoding="utf-8")
    # validated + empty poc + empty evidence -> from_runner_dict invariant raises.
    (rd / "findings" / "BAD.json").write_text(json.dumps({
        "id": "f0010002abcd", "title": "Tampered", "status": "validated",
        "severity": "high", "class": "IDOR", "evidence": [], "description": "d",
        "poc": "", "source_tool": "x", "target": "http://x/", "run_id": "r2",
    }), encoding="utf-8")

    # Non-string id -> .lower() raises AttributeError inside from_runner_dict;
    # must also be skipped, not crash.
    (rd / "findings" / "NONSTR.json").write_text(json.dumps({
        "id": 12345, "title": "Numeric id", "status": "candidate",
        "severity": "low", "source_tool": "x", "target": "http://x/",
    }), encoding="utf-8")

    loaded = findings_from_run_dir(rd)
    assert len(loaded) == 1 and loaded[0].title == "XSS"   # both bad ones skipped
    model = extract_model_from_run_dir(rd, run_id="r2")     # must not raise
    assert model.total == 1


def test_cli_report_from_run_dir_arabic(tmp_path):
    from click.testing import CliRunner
    from drag0n_engine.cli import main
    rd = _seed_run_dir(tmp_path)
    runner = CliRunner()
    result = runner.invoke(main, ["report", "--run-dir", str(rd), "--lang", "ar"])
    assert result.exit_code == 0, result.output
    md = (rd / "report.ar.md").read_text(encoding="utf-8")
    html = (rd / "report.ar.html").read_text(encoding="utf-8")
    assert f"## {i18n.L['ar']['findings']}" in md
    assert "CWE-89" in md                         # identifier verbatim
    assert '<html lang="ar" dir="rtl">' in html
    assert i18n.SEVERITY_AR["critical"] in html


# ---- scan-coverage disclosure (honest-verification: a tool that errored must
# ---- never let an incomplete scan read as complete) --------------------------
from drag0n_engine.report.model import write_scan_status, read_scan_status


def test_scan_status_write_read_roundtrip(tmp_path):
    rd = tmp_path / "runs" / "r"
    rd.mkdir(parents=True)
    write_scan_status(rd, target="/src/app", scan_status={
        "kind": "code", "planned": ["semgrep", "trivy"], "ran": ["trivy"],
        "skipped": [], "errors": ["semgrep: not found"]})
    d = read_scan_status(rd)
    assert d["target"] == "/src/app"
    assert d["ran"] == ["trivy"]
    assert d["status"] == "partial_failure"          # errors present
    # no errors -> status ok
    write_scan_status(rd, target="/src/app",
                      scan_status={"planned": ["trivy"], "ran": ["trivy"], "errors": []})
    assert read_scan_status(rd)["status"] == "ok"


def test_read_scan_status_absent_or_malformed(tmp_path):
    rd = tmp_path / "runs" / "r"
    (rd / "findings").mkdir(parents=True)
    assert read_scan_status(rd) is None              # file absent
    (rd / "scan_status.json").write_text("{not json", encoding="utf-8")
    assert read_scan_status(rd) is None              # malformed -> None, no crash


def test_report_discloses_failed_scanner(tmp_path):
    """A scanner that errored (e.g. semgrep missing) must be named in the report,
    in both EN and AR, markdown and HTML — an incomplete scan never reads clean."""
    rd = _seed_run_dir(tmp_path)
    write_scan_status(rd, target="/home/op/Desktop/YCTP", scan_status={
        "kind": "code", "planned": ["semgrep", "trivy"], "ran": ["trivy"],
        "skipped": [], "errors": ["semgrep: [Errno 2] No such file or directory: 'semgrep'"]})
    model = extract_model_from_run_dir(rd)
    assert model.scan_status and model.scan_status["status"] == "partial_failure"
    for lang in ("en", "ar"):
        lx = i18n.L[lang]
        md = render_markdown(model, lang=lang)
        html = render_html(model, lang=lang)
        assert lx["scan_coverage"] in md and lx["coverage_incomplete"] in md
        assert "semgrep" in md                        # the failed tool is named
        assert lx["scan_coverage"] in html and "semgrep" in html


def test_report_marks_complete_when_no_tool_errors(tmp_path):
    rd = _seed_run_dir(tmp_path)
    write_scan_status(rd, target="shop.invalid", scan_status={
        "kind": "web", "planned": ["nuclei"], "ran": ["nuclei"], "skipped": [], "errors": []})
    model = extract_model_from_run_dir(rd)
    for lang in ("en", "ar"):
        lx = i18n.L[lang]
        md = render_markdown(model, lang=lang)
        assert lx["coverage_complete"] in md
        assert lx["coverage_incomplete"] not in md    # no false warning


def test_target_falls_back_to_scan_status_without_scope_json(tmp_path):
    rd = tmp_path / "runs" / "r2"
    (rd / "findings").mkdir(parents=True)
    f = Finding(title="Dockerfile hardening", target="/src", source_tool="trivy",
                evidence={"type": "config"}, severity="low", confidence=0.5,
                status="candidate", run_id="r2")
    (rd / "findings" / f"{f.id.upper()}.json").write_text(
        json.dumps(f.to_runner_dict()), encoding="utf-8")
    write_scan_status(rd, target="/home/op/Desktop/YCTP",
                      scan_status={"planned": ["trivy"], "ran": ["trivy"], "errors": []})
    model = extract_model_from_run_dir(rd, run_id="r2")       # no scope.json present
    md = render_markdown(model, lang="en")
    assert "/home/op/Desktop/YCTP" in md                      # target from scan_status


def test_report_discloses_failure_even_with_zero_findings(tmp_path):
    """Worst case: every scanner errored, so there are 0 findings. The report must
    NOT read as clean — the markdown no-findings path and the HTML must both still
    name the failed scanners (EN + AR). (regression: the 0-findings early return
    used to skip the coverage block entirely.)"""
    rd = tmp_path / "runs" / "empty"
    (rd / "findings").mkdir(parents=True)          # no finding files at all
    write_scan_status(rd, target="yctp.net", scan_status={
        "kind": "web", "planned": ["naabu", "httpx", "nuclei"], "ran": [],
        "skipped": [], "errors": ["naabu: needs proxy", "httpx: proxy down",
                                   "nuclei: proxy down"]})
    model = extract_model_from_run_dir(rd, run_id="empty")
    assert model.total == 0
    for lang in ("en", "ar"):
        lx = i18n.L[lang]
        md = render_markdown(model, lang=lang)
        html = render_html(model, lang=lang)
        assert lx["coverage_incomplete"] in md, f"{lang} md hid the failure"
        assert "naabu" in md and "nuclei" in md
        assert lx["scan_coverage"] in html and "naabu" in html


def _seed_methodology_run(tmp_path, with_notes=True):
    rd = tmp_path / "runs" / "rм"
    (rd / "findings").mkdir(parents=True)
    findings = [
        Finding(title="SQL injection", target="http://shop.invalid/login",
                source_tool="nuclei", evidence={"type": "http"}, cwe="CWE-89",
                severity="critical", confidence=0.9, status="candidate", run_id="rм"),
    ]
    if with_notes:
        findings += [
            Finding(title="CVE-2025-24813 in tomcat 9.0.91",
                    target="portal.shop.invalid", source_tool="grype",
                    evidence={"type": "version-cve", "cpe": "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*"},
                    cwe="CWE-502", severity="high", confidence=0.5, status="candidate",
                    run_id="rм"),
            Finding(title="Subdomain in scope: portal.shop.invalid",
                    target="portal.shop.invalid", source_tool="subdomains",
                    evidence={"type": "subdomain", "host": "portal.shop.invalid"},
                    severity="informational", confidence=0.6, status="candidate",
                    run_id="rм"),
        ]
    for f in findings:
        (rd / "findings" / f"{f.id.upper()}.json").write_text(
            json.dumps(f.to_runner_dict(), indent=2), encoding="utf-8")
    (rd / "scope.json").write_text(
        json.dumps({"engagement": "e", "target": "shop.invalid",
                    "in_scope": ["shop.invalid"]}), encoding="utf-8")
    return rd


def test_methodology_notes_present_for_version_cve_and_subdomain(tmp_path):
    rd = _seed_methodology_run(tmp_path, with_notes=True)
    model = extract_model_from_run_dir(rd)
    for lang in ("en", "ar"):
        md = render_markdown(model, lang)
        html = render_html(model, lang)
        vc = i18n.HOW_FOUND["version-cve"][lang].split("**")[1]   # the bold label
        sd = i18n.HOW_FOUND["subdomain"][lang].split("**")[1]
        assert vc in md and vc in html, (lang, "version-cve note missing")
        assert sd in md and sd in html, (lang, "subdomain note missing")


def test_methodology_notes_absent_when_no_such_findings(tmp_path):
    rd = _seed_methodology_run(tmp_path, with_notes=False)
    model = extract_model_from_run_dir(rd)
    md = render_markdown(model, "en")
    assert i18n.HOW_FOUND["version-cve"]["en"].split("**")[1] not in md
    assert i18n.HOW_FOUND["subdomain"]["en"].split("**")[1] not in md


def _seed_kev_run(tmp_path):
    rd = tmp_path / "runs" / "rkev"
    (rd / "findings").mkdir(parents=True)
    findings = [
        Finding(title="CVE-2025-24813 — tomcat 9.0.91", target="portal.x",
                source_tool="grype",
                evidence={"type": "version-cve", "cve": "CVE-2025-24813",
                          "kev": True, "epss": 0.94},
                cwe="CWE-44", severity="critical", confidence=0.5, status="candidate",
                run_id="rkev"),
        Finding(title="CVE-2024-99999 — tomcat 9.0.91", target="portal.x",
                source_tool="grype",
                evidence={"type": "version-cve", "cve": "CVE-2024-99999",
                          "epss": 0.02},
                cwe="CWE-20", severity="critical", confidence=0.5, status="candidate",
                run_id="rkev"),
    ]
    for f in findings:
        (rd / "findings" / f"{f.id.upper()}.json").write_text(
            json.dumps(f.to_runner_dict(), indent=2), encoding="utf-8")
    (rd / "scope.json").write_text(
        json.dumps({"engagement": "e", "target": "x", "in_scope": ["x"]}),
        encoding="utf-8")
    return rd


def test_kev_epss_ranking_and_render(tmp_path):
    rd = _seed_kev_run(tmp_path)
    model = extract_model_from_run_dir(rd)
    # aggregates
    assert model.kev_count == 1
    assert model.kev_cves == ["CVE-2025-24813"]
    assert model.high_epss_count == 1          # 0.94 >= 0.5; 0.02 is not
    # within the same (critical) severity, the KEV finding sorts first
    assert model.findings[0].kev is True
    assert model.findings[0].epss == 0.94
    assert model.findings[1].kev is False
    # rendered: priority callout + per-finding flags, EN and AR
    for lang in ("en", "ar"):
        md = render_markdown(model, lang)
        html = render_html(model, lang)
        assert i18n.L[lang]["priority"] in md and i18n.L[lang]["priority"] in html
        assert "CVE-2025-24813" in md
        assert i18n.L[lang]["kev_flag"] in md and i18n.L[lang]["epss_label"] in md


def test_no_priority_callout_without_kev_or_epss(tmp_path):
    # the methodology run has only plain findings -> no KEV/EPSS -> no callout
    rd = _seed_methodology_run(tmp_path, with_notes=False)
    model = extract_model_from_run_dir(rd)
    assert model.kev_count == 0 and model.high_epss_count == 0
    md = render_markdown(model, "en")
    assert i18n.L["en"]["priority"] + ":**" not in md   # no priority line emitted
