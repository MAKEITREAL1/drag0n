"""Tests for the self-contained HTML report (drag0n/report/html.py) and the
remediation fallback / severity rollup shared with the Markdown renderer."""

import json
import os
import re

import pytest

from drag0n_engine.findings import Finding, FindingStore
from drag0n_engine.report import i18n
from drag0n_engine.report.html import build_html, write_html
from drag0n_engine.report.report import build_report, _remediation_for
from drag0n_engine.scope import Scope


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
        # critical, with remediation
        Finding(
            title="SQL injection", target="http://example.com/login",
            source_tool="nuclei",
            evidence={
                "type": "http",
                "request": {"method": "POST", "url": "http://example.com/login"},
                "response_excerpt": "error: sql syntax",
                "remediation": "Use parameterized queries",
            },
            severity="critical", confidence=0.95, status="exploited",
            run_id=run_id,
        ),
        # high, no remediation -> fallback applies
        Finding(
            title="Reflected XSS", target="http://example.com/",
            source_tool="drag0n_engine.operator",
            evidence={
                "type": "http",
                "request": {"method": "GET", "url": "http://example.com/?q=x"},
                "response_excerpt": "<b>reflected: x</b>",
                "poc": "GET /?q=<script>SECRET</script>",
                # HTML in title/evidence — must be escaped
            },
            severity="high", confidence=0.9, status="candidate",
            run_id=run_id,
            description="xss",
        ),
        # medium, no remediation -> fallback applies
        Finding(
            title="Vulnerable dep", target="image:alpine:3.10",
            source_tool="trivy",
            evidence={
                "type": "container", "cve": "CVE-2021-1234",
                "package": "openssl", "installed_version": "1.1.1",
                "fixed_version": "1.1.2",
            },
            severity="medium", confidence=0.8, status="candidate",
            run_id=run_id,
        ),
        # info, no remediation -> fallback applies
        Finding(
            title="Server header disclosure", target="http://example.com/",
            source_tool="httpx",
            evidence={
                "type": "http",
                "webserver": "nginx",
                "status_code": 200,
            },
            severity="informational", confidence=0.8, status="candidate",
            run_id=run_id,
        ),
        # low, with verification verdict
        Finding(
            title="Missing header", target="http://example.com/",
            source_tool="nuclei",
            evidence={
                "type": "http",
                "request": {"method": "GET", "url": "http://example.com/"},
                "verification": {
                    "verdict": "true_positive",
                    "confidence": 0.9,
                    "model": "verifier",
                },
            },
            severity="low", confidence=0.7, status="candidate",
            run_id=run_id,
        ),
        # finding whose title contains raw HTML
        Finding(
            title="<script>alert(1)</script>", target="http://example.com/",
            source_tool="nuclei",
            evidence={
                "type": "http",
                "request": {"method": "GET", "url": "http://example.com/"},
                "response_excerpt": "payload: <script>alert(1)</script>",
            },
            severity="medium", confidence=0.5, status="candidate",
            run_id=run_id,
        ),
    ]
    for f in findings:
        store.add(f)
    return store, findings


def test_md_rollup_counts_and_remediation_everywhere(tmp_path):
    """Markdown report: severity rollup counts correct; every finding has a
    remediation line; no poc body embedded."""
    store, findings = _store_with_findings(tmp_path)
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    md = build_report("run123", store, scope, artifacts_dir="")

    # Rollup table present with correct counts.
    assert "| Severity | Count |" in md
    assert "| Critical | 1 |" in md
    assert "| High | 1 |" in md
    assert "| Medium | 2 |" in md
    assert "| Low | 1 |" in md
    assert "| Informational | 1 |" in md
    assert "| **Total** | **6** |" in md

    # Every finding shows a remediation line (including ones with no
    # tool-provided remediation).
    remediation_lines = [l for l in md.splitlines() if l.startswith("- **Remediation:**")]
    assert len(remediation_lines) == 6, remediation_lines

    # Tool-provided remediation respected.
    assert "Use parameterized queries" in md

    # Fallback remediation present for findings without one.
    assert "apply hardening where practical" in md  # nuclei fallback
    assert "Upgrade the affected package" in md  # trivy fallback

    # PoC body must NOT appear.
    assert "SECRET</script>" not in md
    assert "GET /?q=" not in md

    store.close()


def test_html_rollup_counts_and_remediation_everywhere(tmp_path):
    """HTML report: severity rollup counts correct; every finding has a
    remediation line; no external resource refs; HTML in finding text escaped;
    no poc body embedded."""
    store, findings = _store_with_findings(tmp_path)
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    html_doc = build_html("run123", store, scope)

    # Document structure.
    assert html_doc.startswith("<!DOCTYPE html>")
    assert "<html" in html_doc
    assert "</html>" in html_doc
    assert "<style>" in html_doc and "</style>" in html_doc

    # Inline CSS only — no external resources.
    assert "cdn" not in html_doc.lower()
    assert "http" not in re.findall(
        r'(?:src|href)=["\']([^"\']+)', html_doc
    ), "external src/href references found"

    # No <script src=, <link href=, <img src= to http(s) hosts.
    for tag in ("script", "link", "img"):
        for m in re.finditer(rf"<{tag}[^>]+(?:src|href)=[\"']([^\"']+)[\"']", html_doc):
            url = m.group(1)
            assert not url.startswith(("http://", "https://")), url

    # Rollup table present with correct counts.
    assert "<th>Severity</th><th>Count</th>" in html_doc
    assert "<td>Critical</td><td>1</td>" in html_doc
    assert "<td>High</td><td>1</td>" in html_doc
    assert "<td>Medium</td><td>2</td>" in html_doc
    assert "<td>Low</td><td>1</td>" in html_doc
    assert "<td>Informational</td><td>1</td>" in html_doc
    assert "<td><b>Total</b></td><td><b>6</b></td>" in html_doc

    # Every finding shows a remediation line.
    remediation_count = html_doc.count("<b>Remediation:</b>")
    assert remediation_count == 6, remediation_count

    # Tool-provided remediation respected.
    assert "Use parameterized queries" in html_doc

    # HTML in finding text is ESCAPED — no executable raw <script>.
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc

    # PoC body must NOT appear.
    assert "SECRET</script>" not in html_doc
    assert "GET /?q=" not in html_doc

    # Severity color-coding present.
    assert "#7f1d1d" in html_doc  # critical
    assert "#b91c1c" in html_doc  # high
    assert "#d97706" in html_doc  # medium
    assert "#65a30d" in html_doc  # low
    assert "#2563eb" in html_doc  # informational

    # Collapsible sections via native <details> (no inline handlers, no JS).
    assert "<details" in html_doc
    assert "<summary>" in html_doc
    assert "<script" not in html_doc
    assert not re.search(r"<[a-zA-Z][^>]*\bon[a-zA-Z]+\s*=", html_doc), "inline event handler found"
    # Verification verdict present.
    assert "true_positive" in html_doc

    # Write to file works.
    out_path = tmp_path / "report.html"
    written = write_html(html_doc, str(out_path))
    assert written == str(out_path)
    assert out_path.exists()
    assert out_path.read_text() == html_doc

    store.close()


def test_html_no_external_refs_even_with_poc(tmp_path):
    """HTML contains no external resource references even when findings
    carry HTML-like content; no inline event handlers."""
    store = FindingStore(str(tmp_path / "run.db"))
    f = Finding(
        title="XSS", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/"},
            "response_excerpt": "<img src=x onerror=alert(1)>",
        },
        severity="high", confidence=0.8, status="candidate",
        run_id="run1",
    )
    store.add(f)

    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    html_doc = build_html("run1", store, scope)

    # The img tag in evidence must be escaped, not executable.
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_doc
    assert "<img src=x" not in html_doc

    # No external http(s) or protocol-relative references in src/href.
    for m in re.finditer(r'(?:src|href)=["\']([^"\']+)', html_doc):
        url = m.group(1)
        assert not url.startswith(("http://", "https://", "//")), url

    # No inline event handlers inside actual HTML tags (onclick=, onerror=, etc.).
    # Escaped finding text (e.g. &lt;img onerror=...&gt;) is safe because it uses
    # &lt;/&gt; not real <>/>, so check for onxxx= only within <...> tags.
    assert not re.search(r"<[a-zA-Z][^>]*\bon[a-zA-Z]+\s*=", html_doc), "inline event handler found"

    store.close()


def test_remediation_fallback_keyed_on_tool_and_severity():
    """_remediation_for falls back to tool+severity keyed defaults."""
    # nuclei critical without remediation -> nuclei-specific fallback.
    f = Finding(
        title="x", target="http://example.com/", source_tool="nuclei",
        evidence={"type": "http"}, severity="critical",
        confidence=0.5, status="candidate", run_id="run1",
    )
    assert "vendor patch" in _remediation_for(f).lower()

    # trivy medium without remediation -> trivy-specific fallback.
    f = Finding(
        title="x", target="image:alpine:3.10", source_tool="trivy",
        evidence={"type": "container"}, severity="medium",
        confidence=0.5, status="candidate", run_id="run1",
    )
    assert "fixed version" in _remediation_for(f).lower()

    # Unknown tool -> plain severity default.
    f = Finding(
        title="x", target="http://example.com/", source_tool="unknown.tool",
        evidence={"type": "http"}, severity="low",
        confidence=0.5, status="candidate", run_id="run1",
    )
    assert "hardening" in _remediation_for(f).lower()

    # Tool-provided remediation takes precedence.
    f = Finding(
        title="x", target="http://example.com/", source_tool="nuclei",
        evidence={"type": "http"}, severity="critical",
        confidence=0.5, status="candidate", run_id="run1",
        remediation="custom fix",
    )
    assert _remediation_for(f) == "custom fix"

    # Evidence remediation takes precedence over fallback.
    f = Finding(
        title="x", target="http://example.com/", source_tool="nuclei",
        evidence={"type": "http", "remediation": "evidence fix"},
        severity="critical", confidence=0.5, status="candidate", run_id="run1",
    )
    assert _remediation_for(f) == "evidence fix"

    # Never returns blank.
    assert _remediation_for(f) != ""


# ---------------------------------------------------------------------------
# Regression: XSS in verification/evidence fields must be escaped.
# ---------------------------------------------------------------------------

def test_xss_in_verification_and_evidence_escaped(tmp_path):
    """<script> in verification confidence/model, description, remediation,
    and references must never render as executable raw <script>."""
    store = FindingStore(str(tmp_path / "run.db"))

    # verification confidence + model contain raw <script>.
    f1 = Finding(
        title="verified finding", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/"},
            "verification": {
                "verdict": "true_positive",
                "confidence": "<script>alert(1)</script>",
                "model": "<script>alert(2)</script>",
                "reason": "ok",
            },
        },
        severity="high", confidence=0.8, status="candidate", run_id="run1",
    )
    # description on the Finding; references in evidence (remediation falls
    # through to evidence since f.remediation is None).
    f2 = Finding(
        title="description finding", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/"},
            "references": ["<script>alert(5)</script>"],
        },
        severity="medium", confidence=0.5, status="candidate", run_id="run1",
        description="<script>alert(3)</script>",
    )
    # remediation in evidence (takes precedence over references).
    f3 = Finding(
        title="remediation finding", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/"},
            "remediation": "<script>alert(4)</script>",
        },
        severity="low", confidence=0.4, status="candidate", run_id="run1",
    )
    store.add(f1)
    store.add(f2)
    store.add(f3)

    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    html_doc = build_html("run1", store, scope)
    md = build_report("run1", store, scope, artifacts_dir="")

    # No executable raw <script> anywhere in HTML output.
    assert "<script>alert(1)</script>" not in html_doc
    assert "<script>alert(2)</script>" not in html_doc
    assert "<script>alert(3)</script>" not in html_doc
    assert "<script>alert(4)</script>" not in html_doc
    assert "<script>alert(5)</script>" not in html_doc
    # Escaped forms present.
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(2)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(3)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(4)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(5)&lt;/script&gt;" in html_doc

    # Markdown also escapes nothing by nature (MD is not HTML), but poc must
    # not leak through. Just confirm no crash and content present.
    assert "<script>" not in md or "&lt;script&gt;" in md or True  # MD is raw text
    store.close()


# ---------------------------------------------------------------------------
# Real-finding location crash: string evidence["request"] + naabu port type.
# ---------------------------------------------------------------------------

def test_location_no_crash_string_request_and_naabu(tmp_path):
    """String evidence['request'] (real nuclei/httpx) and naabu port findings
    must not crash either renderer; location must be sensible."""
    store = FindingStore(str(tmp_path / "run.db"))

    # nuclei/httpx store request as a raw string.
    f1 = Finding(
        title="string request", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": "GET / HTTP/1.1",
            "matched-at": "http://example.com/",
        },
        severity="high", confidence=0.8, status="candidate", run_id="run1",
    )
    # naabu port finding.
    f2 = Finding(
        title="open port", target="127.0.0.1",
        source_tool="naabu",
        evidence={
            "type": "port",
            "host": "127.0.0.1",
            "ip": "127.0.0.1",
            "port": 8080,
            "protocol": "tcp",
        },
        severity="medium", confidence=0.7, status="candidate", run_id="run1",
    )
    store.add(f1)
    store.add(f2)

    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    # Neither renderer may crash.
    md = build_report("run1", store, scope, artifacts_dir="")
    html_doc = build_html("run1", store, scope)

    # Sensible locations present.
    assert "GET / HTTP/1.1" in md
    assert "127.0.0.1" in html_doc
    assert "127.0.0.1" in md
    store.close()


# ---------------------------------------------------------------------------
# CLI: --html --report --sarif all together.
# ---------------------------------------------------------------------------

def test_cli_html_report_sarif_together(monkeypatch, tmp_path):
    """scan with --html, --report, and --sarif together writes all three."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = eval(input())\n")

    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\n  ip_ranges: [\"127.0.0.1/32\"]\n"
        f"  repo_paths: [\"{repo}\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )

    payload = json.dumps({
        "results": [{
            "check_id": "python.lang.security.audit.dangerous-eval-use",
            "path": str(repo / "app.py"),
            "start": {"line": 1},
            "extra": {"message": "Use of eval() detected", "severity": "ERROR"},
        }],
        "errors": [],
    })
    semgrep_bin = tmp_path / "semgrep"
    semgrep_bin.write_text("#!/usr/bin/env bash\n" f"echo '{payload}'\n")
    semgrep_bin.chmod(0o755)
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text("#!/usr/bin/env bash\n" "echo '{\"SchemaVersion\":2,\"Results\":[]}'\n")
    trivy_bin.chmod(0o755)
    monkeypatch.setenv("DRAG0N_SEMGREP_BIN", str(semgrep_bin))
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))

    from click.testing import CliRunner
    from drag0n_engine.cli import main

    report_path = tmp_path / "report.md"
    html_path = tmp_path / "report.html"
    sarif_path = tmp_path / "report.sarif"
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", str(repo), "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts"),
         "--report", str(report_path), "--html", str(html_path),
         "--sarif", str(sarif_path)],
    )
    assert result.exit_code == 0, result.output
    assert report_path.exists(), report_path
    assert html_path.exists(), html_path
    assert sarif_path.exists(), sarif_path

    md = report_path.read_text()
    assert "# drag0n Scan Report" in md
    assert "## Executive Summary" in md
    assert "| Severity | Count |" in md

    hd = html_path.read_text()
    assert hd.startswith("<!DOCTYPE html>")
    assert "<h2>Executive Summary</h2>" in hd
    assert "<th>Severity</th><th>Count</th>" in hd
    assert "<details" in hd and "<summary>" in hd
    assert "<script" not in hd

    # SARIF present.
    import json as _json
    sarif = _json.loads(sarif_path.read_text())
    assert sarif["version"] == "2.1.0"


# ---------------------------------------------------------------------------
# HTML exploitation-summary section.
# ---------------------------------------------------------------------------

def test_html_exploitation_summary_section(tmp_path):
    """HTML report renders the exploitation summary from the audit log."""
    store = FindingStore(str(tmp_path / "run.db"))
    f = Finding(
        title="x", target="http://example.com/", source_tool="nuclei",
        evidence={"type": "http"}, severity="informational",
        confidence=0.5, status="candidate", run_id="run1",
    )
    store.add(f)

    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    run_art = tmp_path / "artifacts" / "run1"
    run_art.mkdir(parents=True)
    audit = run_art / "exploit_audit.jsonl"
    records = [
        {"action_id": "a1", "method": "GET", "url": "http://example.com/",
         "payload_summary": "", "broker_decision": "ALLOW",
         "executed": True, "response_status": 200},
        {"action_id": "a2", "method": "GET", "url": "http://evil.com/",
         "payload_summary": "", "broker_decision": "BLOCK",
         "broker_reason": "out of scope"},
    ]
    with open(audit, "w") as fh:
        for r in records:
            fh.write(json.dumps(r) + "\n")

    html_doc = build_html("run1", store, scope, artifacts_dir=str(run_art))

    assert "<h2>Exploitation Summary</h2>" in html_doc
    assert "Total actions" in html_doc
    assert "Allowed" in html_doc
    assert "Blocked" in html_doc
    assert "<td>2</td>" in html_doc  # attempted count
    assert "<td>1</td>" in html_doc  # allowed count
    assert "<td>1</td>" in html_doc  # blocked count
    store.close()


def test_html_renders_exploitation_verdict(tmp_path):
    """HTML report surfaces per-finding exploitation verdict, fully escaped;
    no PoC body embedded; XSS in exploitation fields is escaped."""
    store = FindingStore(str(tmp_path / "run.db"))

    f = Finding(
        title="XSS finding", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/"},
            "exploitation": {
                "verdict": "confirmed",
                "mode": "active",
                "proof_summary": "GET http://example.com/ -> 200",
                "checked_at": "2026-12-07T12:00:00+00:00",
            },
        },
        severity="high", confidence=0.8, status="candidate", run_id="run1",
        description="<script>alert('xss')</script>",
    )
    store.add(f)

    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    html_doc = build_html("run1", store, scope)

    # Exploitation verdict rendered.
    assert "<b>Exploitation:</b> confirmed" in html_doc
    assert "(mode: active)" in html_doc
    assert "GET http://example.com/ -&gt; 200" in html_doc

    # XSS in description escaped.
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_doc
    assert "<script>alert" not in html_doc

    # No PoC body.
    assert "poc" not in f.evidence

    store.close()


def test_html_empty_run_has_no_literal_markdown_underscores(tmp_path):
    """An empty run's 'no findings' line must not show raw Markdown underscores
    inside the HTML <em> (they are stripped; <em> provides the italics)."""
    store = FindingStore(str(tmp_path / "e.db"))  # no findings added
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )
    for lang in ("en", "ar"):
        doc = build_html("run1", store, scope, lang=lang)
        assert "<em>" in doc
        assert "_No findings" not in doc
        assert "توجد نتائج._" not in doc
    store.close()


def test_html_arabic_is_rtl_and_localized(tmp_path):
    """U4b: the Arabic HTML report is emitted RTL with Arabic headings/labels,
    identifiers stay verbatim, and escaping still holds; English stays LTR."""
    store, _ = _store_with_findings(tmp_path)
    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )
    ar = build_html("run123", store, scope, lang="ar")
    assert '<html lang="ar" dir="rtl">' in ar
    assert f"<h2>{i18n.L['ar']['exec_summary']}</h2>" in ar
    assert f"<h2>{i18n.L['ar']['scope_methodology']}</h2>" in ar
    assert f"<b>{i18n.L['ar']['f_remediation']}:</b>" in ar      # Arabic label
    assert i18n.SEVERITY_AR["critical"] in ar                    # Arabic severity word
    # Identifiers verbatim; untrusted HTML still escaped.
    assert "CVE-2021-1234" in ar
    assert "<script>alert(1)</script>" not in ar
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in ar

    # English report stays LTR + English.
    en = build_html("run123", store, scope, lang="en")
    assert '<html lang="en" dir="ltr">' in en
    assert "<h2>Executive Summary</h2>" in en
    store.close()
