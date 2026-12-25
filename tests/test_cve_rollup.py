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
    findings = _tomcat_group(5) + [_httpx("portal.uni-a.example", "Apache Tomcat/9.0.91")]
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
        title="CVE-2025-24813 confirmed on portal.uni-a.example — validated by targeted template",
        target="https://portal.uni-a.example", source_tool="targeted-validation",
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
        _tomcat_group(5) + [_httpx("portal.uni-a.example", "Apache Tomcat/9.0.91")])
    model = _model_from_findings("run-rollup", findings, engagement="t",
                                 domains=["uni-a.example"], repo_paths=[], images=[],
                                 artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "Known CVEs for this version" in en
    assert "CVE-2025-24813" in en and "5 known CVEs" in en   # all CVEs listed under one finding
    ar = report_mod._render(model, "ar")
    assert "ثغرات CVE المعروفة لهذا الإصدار" in ar
    html = html_mod.render_html(model, "en")
    assert "Known CVEs for this version" in html and "CVE-2025-24813" in html


# --- dependency-CVE rollup (trivy/grype, type "container") ------------------

def _dep(cve, package, installed, *, source="trivy", severity="high",
         kev=False, epss=None, fixed=None, target="/repo"):
    return Finding(
        title=f"{cve} in {package}", target=target, source_tool=source,
        evidence={"type": "container", "cve": cve, "package": package,
                  "installed_version": installed, "fixed_version": fixed,
                  "kev": kev or None, "epss": epss},
        severity=severity, confidence=0.6, status="candidate",
        description="dependency CVE", remediation=f"upgrade {package}")


def _dep_rollups(findings):
    return [f for f in findings if (f.evidence or {}).get("type") == "dep-cve-rollup"]


def test_dep_cves_collapse_per_package():
    findings = [
        _dep("CVE-2021-23337", "lodash", "4.17.20", severity="critical", kev=True,
             epss=0.8, fixed="4.17.21"),
        _dep("CVE-2020-8203", "lodash", "4.17.20", severity="high", fixed="4.17.21"),
        _dep("CVE-2019-10744", "lodash", "4.17.20", severity="high", fixed="4.17.21"),
    ]
    out = cve_rollup.rollup(findings)
    assert not [f for f in out if (f.evidence or {}).get("type") == "container"]
    rl = _dep_rollups(out)
    assert len(rl) == 1
    ev = rl[0].evidence
    assert ev["package"] == "lodash" and ev["installed_version"] == "4.17.20"
    assert ev["count"] == 3 and ev["kev"] is True
    assert ev["cves"][0]["id"] == "CVE-2021-23337"   # worst-first (critical+KEV)
    assert "lodash" in rl[0].remediation and "4.17.21" in rl[0].remediation
    assert rl[0].severity == "critical"


def test_dep_rollup_dedupes_same_cve_across_tools():
    # 3 unique CVEs (so it rolls up), one of them reported by BOTH trivy and grype
    # -> that CVE appears once in the rollup, and both tools are recorded as sources.
    findings = [
        _dep("CVE-2021-23337", "lodash", "4.17.20", source="trivy", fixed="4.17.21"),
        _dep("CVE-2021-23337", "lodash", "4.17.20", source="grype", fixed="4.17.21"),
        _dep("CVE-2020-8203", "lodash", "4.17.20", source="trivy", fixed="4.17.21"),
        _dep("CVE-2019-10744", "lodash", "4.17.20", source="trivy", fixed="4.17.21"),
    ]
    out = cve_rollup.rollup(findings)
    rl = _dep_rollups(out)
    assert len(rl) == 1
    ids = [c["id"] for c in rl[0].evidence["cves"]]
    assert ids.count("CVE-2021-23337") == 1          # de-duped across tools
    assert rl[0].evidence["count"] == 3              # 3 unique CVEs
    assert sorted(rl[0].evidence["sources"]) == ["grype", "trivy"]


def test_small_dep_group_left_untouched():
    findings = [_dep("CVE-1", "leftpad", "1.0.0"), _dep("CVE-2", "leftpad", "1.0.0")]
    out = cve_rollup.rollup(findings)                # 2 < GROUP_MIN(3)
    assert not _dep_rollups(out)
    assert len([f for f in out if (f.evidence or {}).get("type") == "container"]) == 2


def test_version_and_dep_rollups_coexist():
    findings = _tomcat_group(5) + [
        _dep("CVE-2021-23337", "lodash", "4.17.20", fixed="4.17.21"),
        _dep("CVE-2020-8203", "lodash", "4.17.20", fixed="4.17.21"),
        _dep("CVE-2019-10744", "lodash", "4.17.20", fixed="4.17.21"),
    ]
    out = cve_rollup.rollup(findings)
    assert len(_rollups(out)) == 1          # version rollup
    assert len(_dep_rollups(out)) == 1      # dependency rollup


def test_dep_rollup_not_eager_on_cross_tool_dupes():
    # 2 UNIQUE CVEs, each reported by BOTH trivy and grype (4 raw findings).
    # Must NOT roll up (2 unique < GROUP_MIN) — the dupes are merged later in
    # verify.dedupe(), not inflated into a rollup here.
    findings = [
        _dep("CVE-1", "pkg", "1.0", source="trivy"),
        _dep("CVE-1", "pkg", "1.0", source="grype"),
        _dep("CVE-2", "pkg", "1.0", source="trivy"),
        _dep("CVE-2", "pkg", "1.0", source="grype"),
    ]
    out = cve_rollup.rollup(findings)
    assert not _dep_rollups(out)
    assert len([f for f in out if (f.evidence or {}).get("type") == "container"]) == 4


# --- misconfig grouping (trivy, type "config") -----------------------------

def _cfg(rule, file, line, *, severity="high", message="root user", target="/repo"):
    return Finding(
        title=f"{rule}: {message}", target=target, source_tool="trivy",
        evidence={"type": "config", "rule": rule, "file": file, "line": line,
                  "message": message},
        severity=severity, confidence=0.7, status="candidate",
        description="misconfig", remediation=f"fix {rule}")


def _cfg_rollups(findings):
    return [f for f in findings if (f.evidence or {}).get("type") == "misconfig-rollup"]


def test_misconfig_rule_collapses_across_files():
    findings = [_cfg("AWS-0124", "a.tf", 3), _cfg("AWS-0124", "b.tf", 5),
                _cfg("AWS-0124", "c.tf", 7)]
    out = cve_rollup.rollup(findings)
    assert not [f for f in out if (f.evidence or {}).get("type") == "config"]
    rl = _cfg_rollups(out)
    assert len(rl) == 1
    ev = rl[0].evidence
    assert ev["rule"] == "AWS-0124" and ev["count"] == 3
    assert sorted(ev["files"]) == ["a.tf", "b.tf", "c.tf"]
    assert "AWS-0124" in rl[0].title


def test_misconfig_dedupes_identical_location():
    findings = [_cfg("KSV-0009", "k.yaml", 1), _cfg("KSV-0009", "k.yaml", 1),  # dup
                _cfg("KSV-0009", "k.yaml", 2), _cfg("KSV-0009", "k.yaml", 3)]
    out = cve_rollup.rollup(findings)
    rl = _cfg_rollups(out)
    assert len(rl) == 1
    assert rl[0].evidence["count"] == 3        # dup (file,line) collapsed


def test_small_misconfig_group_untouched():
    findings = [_cfg("DS-0002", "Dockerfile", 1), _cfg("DS-0002", "Dockerfile2", 1)]
    out = cve_rollup.rollup(findings)          # 2 < GROUP_MIN
    assert not _cfg_rollups(out)
    assert len([f for f in out if (f.evidence or {}).get("type") == "config"]) == 2


def test_dep_grouping_is_case_insensitive():
    # flask / Flask / FLASK at the same version -> one rollup (3 unique CVEs)
    findings = [_dep("CVE-1", "flask", "3.0.0"), _dep("CVE-2", "Flask", "3.0.0"),
                _dep("CVE-3", "FLASK", "3.0.0")]
    out = cve_rollup.rollup(findings)
    rl = _dep_rollups(out)
    assert len(rl) == 1 and rl[0].evidence["count"] == 3


# --- secret grouping + test-path handling ----------------------------------

def _secret(rule, file, line, *, severity="critical", target="/repo",
            example=False, title=None):
    return Finding(
        title=title or f"Exposed secret: {rule}", target=target, source_tool="trivy",
        evidence={"type": "secret", "rule": rule, "file": file, "line": line,
                  "redacted": True, "example_path": example},
        severity=severity, confidence=0.35 if example else 0.9, status="candidate",
        description="secret", remediation="rotate it")


def _secret_rollups(findings):
    return [f for f in findings if (f.evidence or {}).get("type") == "secret-rollup"]


def test_same_file_secrets_group():
    # Stripe key on 3 adjacent lines of ONE file -> one finding, lines preserved.
    findings = [_secret("stripe-secret-token", "app.py", 33),
                _secret("stripe-secret-token", "app.py", 34),
                _secret("stripe-secret-token", "app.py", 35)]
    out = cve_rollup.rollup(findings)
    assert not [f for f in out if (f.evidence or {}).get("type") == "secret"]
    rl = _secret_rollups(out)
    assert len(rl) == 1
    ev = rl[0].evidence
    assert ev["count"] == 3 and ev["lines"] == [33, 34, 35]
    assert ev["file"] == "app.py" and ev["redacted"] is True
    assert rl[0].severity == "critical"          # severity preserved


def test_secrets_in_different_files_not_grouped():
    findings = [_secret("jwt-token", "a.json", 1), _secret("jwt-token", "a.json", 2),
                _secret("jwt-token", "b.json", 9)]   # b.json is separate
    out = cve_rollup.rollup(findings)
    # a.json has only 2 (< GROUP_MIN) so nothing groups; all 3 stay individual
    assert not _secret_rollups(out)
    assert len([f for f in out if (f.evidence or {}).get("type") == "secret"]) == 3


def test_secret_rollup_carries_example_flag():
    findings = [_secret("jwt-token", "x.spec.ts", i, severity="medium", example=True)
                for i in (1, 2, 3)]
    out = cve_rollup.rollup(findings)
    rl = _secret_rollups(out)
    assert len(rl) == 1 and rl[0].evidence["example_path"] is True
    assert "test/example" in rl[0].description
