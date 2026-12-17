"""CVE candidate rollup — collapse the version->CVE flood into one finding,
losing no CVE, inventing no status, and cross-referencing validated proof."""
from __future__ import annotations

from drag0n_engine import cve_rollup
from drag0n_engine.findings import Finding


def _cve(cve, product, version, *, severity="high", kev=False, epss=None):
    return Finding(
        title=f"{cve} — {product} {version} (known CVE for this version)",
        target=f"{product} {version}", source_tool="grype",
        evidence={"type": "version-cve", "cve": cve, "product": product,
                  "version": version, "kev": kev or None, "epss": epss},
        severity=severity, confidence=0.5, status="candidate",
        description="version-based match", remediation=f"upgrade {product}")


def _httpx(host, server):
    url = f"https://{host}"
    return Finding(title="probe", target=url, source_tool="httpx",
                   evidence={"host": host, "url": url, "webserver": server,
                             "tech": [server]},
                   severity="informational", confidence=0.8, status="candidate",
                   description="httpx probe")


def _tomcat_group(n=5):
    out = [_cve("CVE-2025-24813", "tomcat", "9.0.91", severity="critical", kev=True, epss=0.9)]
    for i in range(n - 1):
        out.append(_cve(f"CVE-2026-{1000+i}", "tomcat", "9.0.91",
                        severity="high", epss=0.1))
    return out


def _rollups(findings):
    return [f for f in findings if (f.evidence or {}).get("type") == "version-cve-rollup"]


def test_groups_and_replaces_originals():
    findings = _tomcat_group(5) + [_httpx("portal.ust.edu.ye", "Apache Tomcat/9.0.91")]
    out = cve_rollup.rollup(findings)
    # the 5 version-cve candidates are gone, one rollup took their place
    assert not [f for f in out if (f.evidence or {}).get("type") == "version-cve"]
    rl = _rollups(out)
    assert len(rl) == 1
    ev = rl[0].evidence
    assert ev["product"] == "tomcat" and ev["version"] == "9.0.91"
    assert ev["count"] == 5 and len(ev["cves"]) == 5
    assert len(ev["rolled_ids"]) == 5
    # the httpx finding is untouched
    assert any(f.source_tool == "httpx" for f in out)


def test_rollup_severity_kev_epss_reflect_worst():
    out = cve_rollup.rollup(_tomcat_group(5))
    rl = _rollups(out)[0]
    assert rl.severity == "critical"          # worst in group
    assert rl.evidence["kev"] is True
    assert rl.evidence["epss"] == 0.9          # max EPSS
    assert rl.evidence["kev_cves"] == ["CVE-2025-24813"]
    # nested list is sorted worst-first
    assert rl.evidence["cves"][0]["id"] == "CVE-2025-24813"


def test_below_threshold_not_collapsed():
    two = _tomcat_group(2)
    out = cve_rollup.rollup(two, group_min=3)
    assert _rollups(out) == []
    assert len([f for f in out if (f.evidence or {}).get("type") == "version-cve"]) == 2


def test_separate_products_grouped_separately():
    findings = _tomcat_group(3) + [
        _cve("CVE-2000-1", "nginx", "1.20.0"),
        _cve("CVE-2000-2", "nginx", "1.20.0"),
        _cve("CVE-2000-3", "nginx", "1.20.0"),
    ]
    rl = _rollups(cve_rollup.rollup(findings))
    keys = {(r.evidence["product"], r.evidence["version"]) for r in rl}
    assert keys == {("tomcat", "9.0.91"), ("nginx", "1.20.0")}


def test_validated_cve_is_cross_referenced():
    validated = Finding(
        title="CVE-2025-24813 confirmed on portal.ust.edu.ye — validated by targeted template",
        target="https://portal.ust.edu.ye", source_tool="targeted-validation",
        evidence={"type": "targeted-validation", "cve": "CVE-2025-24813",
                  "product": "tomcat", "version": "9.0.91",
                  "poc": "template matched", "evidence_ids": ["ev-1"]},
        severity="critical", confidence=0.95, status="validated")
    out = cve_rollup.rollup(_tomcat_group(5) + [validated])
    rl = _rollups(out)[0]
    assert rl.evidence["validated_cves"] == ["CVE-2025-24813"]
    # the validated finding itself survives as its own top-level finding
    assert any(f.status == "validated" for f in out)


def test_non_version_cve_and_validated_untouched():
    findings = [
        _httpx("h.example.com", "nginx"),
        Finding(title="Open port 443", target="h.example.com", source_tool="portscan",
                evidence={"type": "open-port", "host": "h.example.com", "port": 443},
                severity="informational", confidence=0.9, status="candidate",
                description="port"),
    ]
    out = cve_rollup.rollup(findings)
    assert len(out) == 2 and _rollups(out) == []


def test_status_stays_candidate_nothing_invented():
    out = cve_rollup.rollup(_tomcat_group(4))
    rl = _rollups(out)[0]
    assert rl.status == "candidate"            # never fabricates a validated verdict
    assert "upgrade" in rl.remediation.lower() or "Upgrade" in rl.remediation


def test_report_renders_rollup_with_nested_list_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    from drag0n_engine.report import html as html_mod
    findings = cve_rollup.rollup(
        _tomcat_group(5) + [_httpx("portal.ust.edu.ye", "Apache Tomcat/9.0.91")])
    model = _model_from_findings("run-rollup", findings, engagement="t",
                                 domains=["ust.edu.ye"], repo_paths=[], images=[],
                                 artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "Known CVEs for this version" in en
    assert "CVE-2025-24813" in en and "5 known CVEs" in en   # all CVEs listed under one finding
    ar = report_mod._render(model, "ar")
    assert "ثغرات CVE المعروفة لهذا الإصدار" in ar
    html = html_mod.render_html(model, "en")
    assert "Known CVEs for this version" in html and "CVE-2025-24813" in html
