"""Tests for the Phase 6 human-readable run report (drag0n/report/report.py)."""

import json
import os

import pytest

from click.testing import CliRunner

from drag0n_engine.cli import main
from drag0n_engine.findings import Finding, FindingStore
from drag0n_engine.report.report import build_report, write_report
from drag0n_engine.scope import Scope
from tests.conftest import make_fake_binary


def _scope(tmp_path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.com\"]\n  ip_ranges: [\"127.0.0.1/32\"]\n"
        "limits:\n  spend_cap_usd: 10.0\n"
    )
    return scope


def _store_with_findings(tmp_path, run_id="run123"):
    store = FindingStore(str(tmp_path / "run.db"))
    findings = [
        Finding(
            title="Reflected XSS", target="http://example.com/",
            source_tool="drag0n_engine.operator",
            evidence={
                "type": "http",
                "request": {"method": "GET", "url": "http://example.com/?q=x"},
                "response_excerpt": "<b>reflected: x</b>",
                # poc is sensitive — must NOT appear inline in the report
                "poc": "GET /?q=<script>SECRET</script>",
            },
            cwe="CWE-79", severity="high", confidence=0.9, status="candidate",
            remediation="Encode output", run_id=run_id,
            description="xss",
        ),
        Finding(
            title="SQL injection", target="http://example.com/login",
            source_tool="nuclei",
            evidence={
                "type": "http",
                "request": {"method": "POST", "url": "http://example.com/login"},
                "response_excerpt": "error: sql syntax",
            },
            severity="critical", confidence=0.95, status="exploited",
            run_id=run_id,
        ),
        Finding(
            title="Vulnerable dep", target="image:alpine:3.10",
            source_tool="trivy",
            evidence={
                "type": "container", "cve": "CVE-2021-1234",
                "package": "openssl", "installed_version": "1.1.1",
                "fixed_version": "1.1.2",
                "rule": "DOCKERFILE001",
            },
            severity="medium", confidence=0.8, status="candidate",
            run_id=run_id,
        ),
        Finding(
            title="eval() usage", target=str(tmp_path / "app.py"),
            source_tool="semgrep",
            evidence={"type": "code", "file": "app.py", "line": 1,
                      "snippet": "x = eval(input())"},
            cwe="CWE-94", severity="low", confidence=0.6, status="candidate",
            run_id=run_id,
        ),
    ]
    # Mark one finding as verified + needs human review.
    findings[0].evidence["verification"] = {
        "verdict": "true_positive", "confidence": 0.9, "model": "m",
        "needs_human_review": True,
    }
    for f in findings:
        store.add(f)
    return store, findings


def test_report_contains_sections_and_orders_by_severity(tmp_path):
    """Report contains all sections, orders critical->info, flags
    needs_human_review, and excludes any poc_script_code/raw poc body."""
    store, findings = _store_with_findings(tmp_path)
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    md = build_report("run123", store, scope, artifacts_dir="")

    # Sections present.
    for section in ("# drag0n Scan Report", "## Executive Summary",
                    "## Findings", "## Artifacts & Sensitivity Notice"):
        assert section in md, section
    # Header fields.
    assert "Engagement:** test" in md
    assert "Run ID:** run123" in md
    assert "Target(s):**" in md
    assert "Scan modes/tools:**" in md

    # Order: critical -> high -> medium -> low.
    order = ["critical", "high", "medium", "low"]
    positions = []
    for sev in order:
        marker = f"### [{sev}]"
        idx = md.find(marker)
        if idx != -1:
            positions.append(idx)
    assert positions == sorted(positions), positions
    # critical finding present first among findings.
    crit_idx = md.find("### [critical] SQL injection")
    high_idx = md.find("### [high] Reflected XSS")
    assert crit_idx < high_idx

    # needs_human_review callout.
    assert "Needs human review:**" in md
    assert "Reflected XSS" in md

    # Location, evidence excerpt, remediation present.
    assert "GET http://example.com/?q=x" in md
    assert "<b>reflected: x</b>" in md
    assert "Encode output" in md
    assert "openssl 1.1.1" in md
    assert "app.py:1" in md

    # PoC / sensitive request bodies must NOT be embedded.
    assert "poc_script_code" not in md
    assert "SECRET</script>" not in md
    assert "GET /?q=" not in md  # the poc request line

    # PTES structure: a Scope & Methodology section and a per-finding Impact.
    assert "## Scope & Methodology" in md
    assert "- **Impact:**" in md

    # CWE/CVE/rule are no longer standalone fields — they are References with
    # canonical links (CWE -> MITRE, CVE -> NVD), rule as a bare label.
    assert "[CWE-79](https://cwe.mitre.org/data/definitions/79.html)" in md
    assert "[CVE-2021-1234](https://nvd.nist.gov/vuln/detail/CVE-2021-1234)" in md
    assert "DOCKERFILE001" in md

    store.close()


def test_report_footer_path_matches_artifacts_dir(tmp_path):
    """Footer prints the single real per-run artifacts directory, never
    doubled (run_id/run_id). Adapters and the audit log write into
    ``<base>/<run_id>/``, so the footer must point at that exact path."""
    store, _ = _store_with_findings(tmp_path, run_id="run123")
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )
    real_dir = tmp_path / "artifacts" / "run123"
    real_dir.mkdir(parents=True)
    md = build_report("run123", store, scope, artifacts_dir=str(real_dir))
    assert f"Artifacts directory: ``{real_dir}``" in md
    assert "run123/run123" not in md
    store.close()


def test_report_exploitation_summary_matches_audit(tmp_path):
    """Exploitation summary section matches the audit log."""
    store, _ = _store_with_findings(tmp_path, run_id="runX")
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    run_art = tmp_path / "artifacts" / "runX"
    run_art.mkdir(parents=True)
    audit = run_art / "exploit_audit.jsonl"
    records = [
        {"action_id": "a1", "method": "GET", "url": "http://example.com/",
         "payload_summary": "", "broker_decision": "ALLOW",
         "executed": True, "response_status": 200},
        {"action_id": "a2", "method": "GET", "url": "http://evil.com/",
         "payload_summary": "", "broker_decision": "BLOCK",
         "broker_reason": "out of scope"},
        {"action_id": "a3", "method": "GET", "url": "http://example.com/",
         "payload_summary": "", "broker_decision": "ALLOW",
         "executed": True, "response_status": 200},  # duplicate of a1
        {"action_id": "a4", "method": "GET", "url": "http://example.com/",
         "payload_summary": "", "broker_decision": "BLOCK",
         "broker_reason": "out of scope", "stopped_reason": "out of scope"},
    ]
    with open(audit, "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    md = build_report("runX", store, scope, artifacts_dir=str(run_art))

    assert "## Exploitation Summary" in md
    assert "Total actions:** 4" in md
    assert "Allowed:** 2" in md
    assert "Blocked:** 2" in md
    assert "Executed:** 2" in md
    # a3 repeats a1 (same GET http://example.com/), so there is exactly 1 duplicate.
    assert "Duplicates:** 1" in md
    assert "Stopped:** out of scope" in md

    # No audit log -> no exploitation section.
    md2 = build_report("runY", store, scope, artifacts_dir=str(tmp_path / "artifacts"))
    assert "## Exploitation Summary" not in md2

    store.close()


def test_report_renders_exploitation_verdict(tmp_path):
    """Markdown report surfaces per-finding exploitation verdict next to
    verification, fully escaped; no PoC body embedded."""
    store, findings = _store_with_findings(tmp_path)
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    # Attach exploitation verdicts to findings.
    findings[0].evidence["exploitation"] = {
        "verdict": "confirmed",
        "mode": "active",
        "proof_summary": "GET http://example.com/ -> 200",
        "checked_at": "2026-12-07T12:00:00+00:00",
    }
    findings[1].evidence["exploitation"] = {
        "verdict": "not_confirmed",
        "mode": "active",
        "proof_summary": "GET http://example.com/login -> 404",
        "checked_at": "2026-12-07T12:00:00+00:00",
    }
    findings[2].evidence["exploitation"] = {
        "verdict": "inconclusive",
        "mode": "report_only",
        "proof_summary": "report-only: active exploitation not enabled",
        "checked_at": "2026-12-07T12:00:00+00:00",
    }
    for f in findings:
        store.add(f)

    md = build_report("run123", store, scope, artifacts_dir="")

    # Exploitation verdicts rendered next to verification.
    assert "**Exploitation:** confirmed" in md
    assert "**Exploitation:** not_confirmed" in md
    assert "**Exploitation:** inconclusive" in md
    assert "(mode: active)" in md
    assert "(mode: report_only)" in md
    assert "GET http://example.com/ -> 200" in md
    assert "GET http://example.com/login -> 404" in md

    # No PoC body embedded.
    assert "SECRET</script>" not in md
    assert "GET /?q=" not in md

    store.close()


def test_cli_report_writes_md_file(monkeypatch, tmp_path):
    """CLI scan with --report writes the markdown report file."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = eval(input())\n")

    scope = _write_scope_for_cli(tmp_path, repo)

    payload = json.dumps({
        "results": [{
            "check_id": "python.lang.security.audit.dangerous-eval-use",
            "path": str(repo / "app.py"),
            "start": {"line": 1},
            "extra": {"message": "Use of eval() detected", "severity": "ERROR"},
        }],
        "errors": [],
    })
    semgrep_bin = make_fake_binary(tmp_path, "semgrep", f"echo '{payload}'")
    trivy_bin = make_fake_binary(tmp_path, "trivy", '''if [ "$1" = "config" ]; then echo '{"SchemaVersion":2,"Results":[]}'; elif [ "$1" = "image" ]; then echo '{"SchemaVersion":2,"Results":[]}'; else echo '{"SchemaVersion":2,"Results":[]}'; fi''')
    monkeypatch.setenv("DRAG0N_SEMGREP_BIN", semgrep_bin)
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", trivy_bin)

    report_path = tmp_path / "report.md"
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", str(repo), "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts"),
         "--report", str(report_path)],
    )
    assert result.exit_code == 0, result.output
    assert report_path.exists(), report_path
    content = report_path.read_text()
    assert "# drag0n Scan Report" in content
    assert "## Executive Summary" in content
    assert "## Findings" in content
    assert "poc_script_code" not in content


def test_cli_report_pdf_fallback_writes_md_next_to_it(monkeypatch, tmp_path):
    """CLI scan with --report to a .pdf path with no renderer writes a .md next
    to it and prints a clear note."""
    # Force the no-renderer condition so the test is hermetic — it must not
    # depend on whether the host happens to have pandoc/weasyprint/typst.
    monkeypatch.setattr("drag0n_engine.report.report._find_renderer", lambda: None)

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = eval(input())\n")

    scope = _write_scope_for_cli(tmp_path, repo)

    payload = json.dumps({
        "results": [{
            "check_id": "python.lang.security.audit.dangerous-eval-use",
            "path": str(repo / "app.py"),
            "start": {"line": 1},
            "extra": {"message": "Use of eval() detected", "severity": "ERROR"},
        }],
        "errors": [],
    })
    semgrep_bin = make_fake_binary(tmp_path, "semgrep", f"echo '{payload}'")
    trivy_bin = make_fake_binary(tmp_path, "trivy", '''if [ "$1" = "config" ]; then echo '{"SchemaVersion":2,"Results":[]}'; elif [ "$1" = "image" ]; then echo '{"SchemaVersion":2,"Results":[]}'; else echo '{"SchemaVersion":2,"Results":[]}'; fi''')
    monkeypatch.setenv("DRAG0N_SEMGREP_BIN", semgrep_bin)
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", trivy_bin)

    report_path = tmp_path / "out" / "report.pdf"
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", str(repo), "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts"),
         "--report", str(report_path)],
    )
    assert result.exit_code == 0, result.output
    md_path = tmp_path / "out" / "report.md"
    assert md_path.exists(), md_path
    assert "No PDF renderer" in result.output


def _write_scope_for_cli(tmp_path, repo):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\n  ip_ranges: [\"127.0.0.1/32\"]\n"
        f"  repo_paths: [\"{repo}\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    return scope
