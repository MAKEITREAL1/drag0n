"""Remediation plan — ordered 'fix first' list, grouped by fix, ranked by what
matters (validated > KEV > severity > EPSS > coverage), inventing nothing."""
from __future__ import annotations

from drag0n_engine import remediation
from drag0n_engine.findings import Finding


def _rollup(product, version, count, host, *, severity="critical", kev=False):
    return Finding(
        title=f"{product} {version} — {count} known CVEs for this version",
        target=host, source_tool="cve-rollup",
        evidence={"type": "version-cve-rollup", "product": product, "version": version,
                  "hosts": [host], "count": count, "kev": kev,
                  "kev_cves": (["CVE-x"] if kev else [])},
        severity=severity, confidence=0.6, status="candidate",
        remediation=f"Upgrade {product} beyond {version} to a fixed release.")


def _nuclei(title, host, severity, remediation_text):
    return Finding(title=title, target=f"https://{host}", source_tool="nuclei",
                   evidence={"type": "http", "host": host},
                   severity=severity, confidence=0.7, status="candidate",
                   remediation=remediation_text)


def _validated(cve, host, remediation_text):
    return Finding(
        title=f"{cve} confirmed on {host}", target=f"https://{host}",
        source_tool="targeted-validation",
        evidence={"type": "targeted-validation", "cve": cve, "poc": "p",
                  "evidence_ids": ["e1"], "hosts": [host]},
        severity="high", confidence=0.95, status="validated",
        remediation=remediation_text)


def _info(title, host):
    return Finding(title=title, target=f"https://{host}", source_tool="nuclei",
                   evidence={"type": "http", "host": host},
                   severity="informational", confidence=0.7, status="candidate",
                   remediation="Review the disclosed information.")


def test_groups_by_fix_and_counts_rollup_cves():
    plan = remediation.build_plan([_rollup("tomcat", "9.0.91", 79, "portal")])
    assert len(plan) == 1
    assert plan[0].count == 79          # one action clears all 79 CVEs
    assert "Upgrade tomcat" in plan[0].action
    assert plan[0].hosts == ["portal"]


def test_informational_without_substance_excluded():
    plan = remediation.build_plan([_info("TLS Version - Detect", "h1"),
                                   _info("Subdomain in scope", "h1")])
    assert plan == []


def test_ranking_validated_then_kev_then_severity():
    findings = [
        _nuclei("Weak Cipher Suites", "h1", "low", "Disable weak ciphers."),
        _rollup("tomcat", "9.0.91", 50, "portal", severity="critical", kev=True),
        _validated("CVE-2025-24813", "portal", "Apply the Tomcat patch for CVE-2025-24813."),
    ]
    plan = remediation.build_plan(findings)
    # validated first, KEV rollup second, low-severity cipher last
    assert plan[0].validated is True
    assert plan[1].kev is True and "Upgrade tomcat" in plan[1].action
    assert plan[-1].severity == "low"
    # priorities are 1..N in order
    assert [p.priority for p in plan] == [1, 2, 3]


def test_same_fix_on_many_hosts_collapses_with_host_list():
    findings = [
        _nuclei("Self Signed SSL Certificate", "ftp.x", "low", "Install a CA-signed certificate."),
        _nuclei("Self Signed SSL Certificate", "student.x", "low", "Install a CA-signed certificate."),
    ]
    plan = remediation.build_plan(findings)
    assert len(plan) == 1 and plan[0].count == 2
    assert set(plan[0].hosts) == {"ftp.x", "student.x"}


def test_limit_caps_plan_length():
    findings = [_nuclei(f"Issue {i}", f"h{i}", "medium", f"Fix number {i}.") for i in range(20)]
    assert len(remediation.build_plan(findings, limit=5)) == 5


def test_report_renders_plan_at_top_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    from drag0n_engine.report import html as html_mod
    findings = [
        _rollup("tomcat", "9.0.91", 79, "portal.uni-a.example", kev=True),
        _nuclei("Weak Cipher Suites", "uni-b.example", "low", "Disable weak ciphers."),
    ]
    model = _model_from_findings("run-rem", findings, engagement="t",
                                 domains=["uni-a.example"], repo_paths=[], images=[],
                                 artifacts_dir="")
    assert model.remediation_plan and model.remediation_plan[0].count == 79
    en = report_mod._render(model, "en")
    assert "Fix first" in en and "Upgrade tomcat" in en
    # the plan section precedes the detailed Findings section
    assert en.index("Fix first") < en.index("## Findings") if "## Findings" in en else True
    ar = report_mod._render(model, "ar")
    assert "خطة المعالجة" in ar
    html = html_mod.render_html(model, "en")
    assert "Fix first" in html and "<ol>" in html


def _detector(title, host, source_tool, severity):
    # Passive detectors set no per-finding remediation; the plan must pull the
    # i18n fallback by source_tool (the same text the report shows) rather than
    # dropping the finding and leading with a lesser issue.
    return Finding(title=title, target=f"https://{host}", source_tool=source_tool,
                   evidence={"type": source_tool, "host": host},
                   severity=severity, confidence=0.6, status="candidate")


def test_detector_findings_included_via_i18n_fallback():
    # error-disclosure (medium) and origin-exposure (medium) carry no remediation
    # string; they must still appear in the plan AND rank above a low that has one.
    plan = remediation.build_plan([
        _nuclei("Self-signed certificate", "h1", "low", "Install a valid certificate."),
        _detector("Debug/stack trace exposed", "h1", "error-disclosure", "medium"),
        _detector("Origin IP reachable behind CDN", "h2", "origin-exposure", "medium"),
    ])
    sevs = [p.severity for p in plan]
    assert "medium" in sevs and sevs.index("medium") < sevs.index("low")
    actions = " ".join(p.action.lower() for p in plan)
    assert "generic error" in actions          # error-disclosure fix text present
    assert "cdn" in actions                     # origin-exposure fix text present
    assert "certificate" in actions             # the low still included, ranked last
