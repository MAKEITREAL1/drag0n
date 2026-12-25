"""Scan diff — match two runs on a stable key (ids are random), classify
new/resolved/changed, and surface remediation-proof highlights."""
from __future__ import annotations

from drag0n_engine import scan_diff
from drag0n_engine.findings import Finding


def _nuclei(title, host, severity="low"):
    return Finding(title=title, target=f"https://{host}", source_tool="nuclei",
                   evidence={"type": "http", "host": host},
                   severity=severity, confidence=0.7, status="candidate",
                   description=title)


def _rollup(product, version, count, host, *, severity="critical", kev_cves=None):
    return Finding(
        title=f"{product} {version} — {count} known CVEs for this version",
        target=f"{product} {version}", source_tool="cve-rollup",
        evidence={"type": "version-cve-rollup", "product": product, "version": version,
                  "hosts": [host], "count": count, "kev": bool(kev_cves),
                  "kev_cves": kev_cves or [],
                  "cves": [{"id": f"CVE-x-{i}", "severity": "high"} for i in range(count)]},
        severity=severity, confidence=0.6, status="candidate",
        description="rollup")


def _cve_candidate(cve, host, product="tomcat", version="9.0.91"):
    return Finding(title=f"{cve} — {product} {version}", target=f"{product} {version}",
                   source_tool="grype",
                   evidence={"type": "version-cve", "cve": cve, "product": product,
                             "version": version},
                   severity="high", confidence=0.5, status="candidate")


def _validated(cve, host, product="tomcat", version="9.0.91"):
    return Finding(
        title=f"{cve} confirmed on {host} — validated by targeted template",
        target=f"https://{host}", source_tool="targeted-validation",
        evidence={"type": "targeted-validation", "cve": cve, "product": product,
                  "version": version, "poc": "matched", "evidence_ids": ["ev-1"]},
        severity="high", confidence=0.95, status="validated")


# --- stable key ------------------------------------------------------------

def test_key_is_stable_across_random_ids():
    a = _nuclei("Weak Cipher Suites Detection", "h.example.com")
    b = _nuclei("Weak Cipher Suites Detection", "h.example.com")
    assert a.id != b.id                      # ids are random per finding
    assert scan_diff.key_of(a) == scan_diff.key_of(b)   # but identity matches


def test_rollup_key_is_version_agnostic():
    a = _rollup("tomcat", "9.0.91", 79, "portal.uni-a.example")
    b = _rollup("tomcat", "9.0.95", 12, "portal.uni-a.example")
    assert scan_diff.key_of(a) == scan_diff.key_of(b)   # same product+host


# --- classification --------------------------------------------------------

def test_new_resolved_unchanged():
    a = [_nuclei("TLS Version - Detect", "h1"), _nuclei("Old Finding", "h1")]
    b = [_nuclei("TLS Version - Detect", "h1"), _nuclei("Brand New", "h1", severity="high")]
    res = scan_diff.diff(a, b)
    assert [f.title for f in res.new] == ["Brand New"]
    assert [f.title for f in res.resolved] == ["Old Finding"]
    assert res.unchanged == 1


def test_candidate_to_validated_is_change_and_highlight():
    a = [_cve_candidate("CVE-2025-24813", "portal.uni-a.example")]
    b = [_validated("CVE-2025-24813", "portal.uni-a.example")]
    res = scan_diff.diff(a, b)
    # The version-CVE set collapses to a product unit; with no version-CVE in B it
    # resolves, and the validated finding (a separate type) appears as new.
    assert any(f.evidence.get("product") == "tomcat"
               and f.evidence.get("type") == "version-cve-rollup" for f in res.resolved)
    assert any(f.evidence.get("type") == "targeted-validation" for f in res.new)


def test_representation_change_rows_to_rollup_is_not_a_real_change():
    # Pre-rollup run: 79 individual CVE rows. Post-rollup run: one rollup, same
    # version, same CVE set. This must read as UNCHANGED, not 79 resolved + 1 new,
    # and must NOT raise a false "NEW KEV" highlight.
    cves = [f"CVE-x-{i}" for i in range(79)]
    a = [_cve_candidate(c, "portal") for c in cves]
    a[0].evidence["kev"] = True
    b = [_rollup("tomcat", "9.0.91", 79, "portal", kev_cves=["CVE-x-0"])]
    # make the rollup's cve ids match the individuals so the SETS are equal
    b[0].evidence["cves"] = [{"id": c, "severity": "high"} for c in cves]
    res = scan_diff.diff(a, b)
    assert not res.new and not res.resolved and res.changed_count == 0
    assert res.unchanged == 1
    assert not any("KEV" in h for h in res.highlights)


def test_status_change_on_matched_key_is_confirmed_highlight():
    # Same key both sides (nuclei finding), status candidate -> validated.
    a = _nuclei("SQLi on login", "app.example.com", severity="high")
    b = _nuclei("SQLi on login", "app.example.com", severity="high")
    b.status = "validated"
    b.evidence = {**b.evidence, "poc": "p", "evidence_ids": ["e1"]}
    res = scan_diff.diff([a], [b])
    assert res.changed_count == 1
    assert any("CONFIRMED" in r for r in res.changed[0].reasons)
    assert any("CONFIRMED" in h for h in res.highlights)


def test_version_upgrade_is_change_with_count_drop_highlight():
    a = [_rollup("tomcat", "9.0.91", 79, "portal.uni-a.example", kev_cves=["CVE-2025-24813"])]
    b = [_rollup("tomcat", "9.0.95", 5, "portal.uni-a.example")]
    res = scan_diff.diff(a, b)
    assert res.changed_count == 1
    reasons = res.changed[0].reasons
    assert any("version 9.0.91 -> 9.0.95" in r for r in reasons)
    assert any("CVE count 79 -> 5" in r for r in reasons)
    assert any("9.0.91 -> 9.0.95" in h for h in res.highlights)


def test_new_kev_highlight():
    b = [_rollup("struts", "2.5.0", 3, "app.example.com", kev_cves=["CVE-2017-5638"])]
    res = scan_diff.diff([], b)
    assert any("NEW KEV" in h for h in res.highlights)


def test_blocked_host_delta_from_scan_status():
    res = scan_diff.diff(
        [], [],
        a_status={"blocked_hosts": {}},
        b_status={"blocked_hosts": {"student.uni-b.example": "Cloudflare challenge (HTTP 403)"}})
    assert "student.uni-b.example" in res.blocked_new
    assert any("Now WAF-blocked" in h for h in res.highlights)


def test_blocked_host_cleared_highlight():
    res = scan_diff.diff(
        [], [],
        a_status={"blocked_hosts": {"student.uni-b.example": "Cloudflare (403)"}},
        b_status={"blocked_hosts": {}})
    assert res.blocked_gone == ["student.uni-b.example"]
    assert any("No longer blocked" in h for h in res.highlights)


def test_identical_runs_show_no_change():
    a = [_nuclei("TLS Version - Detect", "h1"), _rollup("tomcat", "9.0.91", 79, "p")]
    b = [_nuclei("TLS Version - Detect", "h1"), _rollup("tomcat", "9.0.91", 79, "p")]
    res = scan_diff.diff(a, b)
    assert not res.new and not res.resolved and res.changed_count == 0
    assert res.unchanged == 2


# --- rendering -------------------------------------------------------------

def test_render_markdown_and_html_en_ar():
    a = [_rollup("tomcat", "9.0.91", 79, "portal", kev_cves=["CVE-2025-24813"])]
    b = [_rollup("tomcat", "9.0.95", 5, "portal"), _nuclei("New TLS issue", "h1", "medium")]
    res = scan_diff.diff(a, b, a_name="ust-blockfix", b_name="ust-rollup")
    md = scan_diff.render_markdown(res, "en")
    assert "drag0n Scan Diff" in md and "ust-blockfix" in md and "9.0.91 -> 9.0.95" in md
    html = scan_diff.render_html(res, "en")
    assert "<html" in html and "New TLS issue" in html
    ar = scan_diff.render_markdown(res, "ar")
    assert "مقارنة فحوصات drag0n" in ar
    ar_html = scan_diff.render_html(res, "ar")
    assert 'dir="rtl"' in ar_html


# --- B1.2b: resolved vs. no-longer-observed (coverage-honest) ---------------

def test_disappeared_under_blocked_host_is_unconfirmed():
    """A finding gone in B whose host got WAF-blocked in B is NOT 'resolved' —
    we didn't cover that host, so we can't claim a fix."""
    res = scan_diff.diff(
        [_nuclei("Directory listing", "h.example.com", "high")], [],
        a_status={"blocked_hosts": {}, "ran": ["nuclei"]},
        b_status={"blocked_hosts": {"h.example.com": "WAF 403"}, "ran": ["nuclei"]})
    assert res.resolved == []
    assert res.unconfirmed_count == 1
    f, reason = res.unconfirmed[0]
    assert f.title == "Directory listing"
    assert "WAF-blocked" in reason


def test_disappeared_under_tool_error_is_unconfirmed():
    res = scan_diff.diff(
        [_nuclei("Directory listing", "h.example.com", "high")], [],
        a_status={"ran": ["nuclei"], "blocked_hosts": {}},
        b_status={"ran": [], "errors": ["nuclei[h.example.com]: boom"], "blocked_hosts": {}})
    assert res.resolved == []
    assert res.unconfirmed_count == 1
    assert "errored" in res.unconfirmed[0][1]


def test_disappeared_under_tool_not_run_is_unconfirmed():
    res = scan_diff.diff(
        [_nuclei("Directory listing", "h.example.com", "high")], [],
        a_status={"ran": ["nuclei"], "blocked_hosts": {}},
        b_status={"ran": [], "skipped": ["nuclei"], "blocked_hosts": {}})
    assert res.resolved == []
    assert res.unconfirmed_count == 1
    assert "did not run" in res.unconfirmed[0][1]


def test_disappeared_under_full_coverage_is_resolved():
    """Same coverage, no blocks, tool ran in both -> a genuine, CONFIRMED fix."""
    res = scan_diff.diff(
        [_nuclei("Directory listing", "h.example.com", "high")], [],
        a_status={"ran": ["nuclei"], "blocked_hosts": {}},
        b_status={"ran": ["nuclei"], "blocked_hosts": {}})
    assert res.unconfirmed == []
    assert [f.title for f in res.resolved] == ["Directory listing"]


def test_version_rollup_unconfirmed_when_probe_coverage_drops():
    """A version rollup gone in B is unconfirmed when the web probe (httpx)
    didn't run in B — the version may simply not have been disclosed this run."""
    res = scan_diff.diff(
        [_rollup("tomcat", "9.0.91", 5, "portal.uni-a.example")], [],
        a_status={"ran": ["httpx", "banner"], "blocked_hosts": {}},
        b_status={"ran": ["banner"], "blocked_hosts": {}})
    assert res.resolved == []
    assert res.unconfirmed_count == 1
    assert "httpx" in res.unconfirmed[0][1]


def test_unconfirmed_crit_is_flagged_not_counted_as_resolved():
    res = scan_diff.diff(
        [_nuclei("RCE", "h.example.com", "critical")], [],
        a_status={"ran": ["nuclei"], "blocked_hosts": {}},
        b_status={"ran": ["nuclei"], "blocked_hosts": {"h.example.com": "403"}})
    # not claimed as a resolved critical
    assert not any("Resolved" in h and "critical" in h for h in res.highlights)
    # instead flagged as unconfirmed
    assert any("NOT confirmed fixed" in h for h in res.highlights)


def test_renderers_include_unobserved_section():
    res = scan_diff.diff(
        [_nuclei("Directory listing", "h.example.com", "high")], [],
        a_status={"ran": ["nuclei"], "blocked_hosts": {}},
        b_status={"ran": ["nuclei"], "blocked_hosts": {"h.example.com": "403"}})
    md = scan_diff.render_markdown(res, "en")
    assert "No longer observed" in md and "Directory listing" in md
    html = scan_diff.render_html(res, "en")
    assert "No longer observed" in html
    # Arabic variant renders its own label and stays RTL
    md_ar = scan_diff.render_markdown(res, "ar")
    assert "لم تَعُد تُرصَد" in md_ar
