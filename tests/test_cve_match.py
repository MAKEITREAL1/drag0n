"""Tests for version->CVE correlation (drag0n_engine.adapters.cve_match).

A fake grype binary emits real grype JSON so these run with no network and no
real grype/DB. Mirrors the test_grype fake-binary pattern.
"""
import json
import stat

import pytest
from click.testing import CliRunner

from drag0n_engine.adapters import cve_match
from drag0n_engine.cli import main


_GRYPE_MATCHES = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2025-24813", "severity": "Critical",
                "cwes": [{"cwe": "CWE-502", "type": "Primary"}],
                "description": "deserialization RCE",
                "fix": {"versions": ["9.0.99"], "state": "fixed"},
                "cvss": [{"type": "Primary", "version": "3.1",
                          "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                          "metrics": {"baseScore": 9.8}}],
                "knownExploited": [{"cisa": "x"}],
                "epss": [{"epss": 0.999}],
            },
            "artifact": {"name": "tomcat", "version": "9.0.91"},
        },
        {
            "vulnerability": {
                "id": "CVE-2024-56337", "severity": "Critical",
                "cwes": None, "description": "TOCTOU",
                "fix": {"versions": ["9.0.98"], "state": "fixed"},
            },
            "artifact": {"name": "tomcat", "version": "9.0.91"},
        },
    ]
}

# A fake grype that answers both `db status --output json` and `sbom:<f> -o json`.
# The matches JSON is emitted verbatim via a raw triple-quoted string (no
# Python re-parsing), so it can't be mangled by escaping.
_FAKE_GRYPE = (
    "import sys, json\n"
    "a = sys.argv[1:]\n"
    "if 'db' in a and 'status' in a:\n"
    "    print(json.dumps({'valid': True, 'built': '2026-12-10T00:00:00Z'})); sys.exit(0)\n"
    "print(r'''" + json.dumps(_GRYPE_MATCHES) + "''')\n"
)


def _fake_grype(tmp_path, monkeypatch):
    b = tmp_path / "grype"
    b.write_text("#!/usr/bin/env python3\n" + _FAKE_GRYPE)
    b.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(b))
    return str(b)


# ---- CPE synthesis ----------------------------------------------------------
def test_build_cpe_known_product():
    assert cve_match.build_cpe("tomcat", "9.0.91") == \
        "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*"


def test_build_cpe_unknown_product_falls_back_to_vendor_eq_product():
    assert cve_match.build_cpe("acme", "1.2.3") == \
        "cpe:2.3:a:acme:acme:1.2.3:*:*:*:*:*:*:*"


def test_build_cpe_explicit_vendor_wins():
    assert cve_match.build_cpe("widget", "2.0", vendor="WidgetCorp") == \
        "cpe:2.3:a:widgetcorp:widget:2.0:*:*:*:*:*:*:*"


# ---- correlation ------------------------------------------------------------
def test_match_emits_candidate_findings(tmp_path, monkeypatch):
    _fake_grype(tmp_path, monkeypatch)
    out = cve_match.match("tomcat", "9.0.91", artifacts_dir=str(tmp_path / "art"))
    assert len(out) == 2
    assert all(f.status == "candidate" for f in out)        # never validated
    f = next(x for x in out if "CVE-2025-24813" in x.title)
    assert "tomcat 9.0.91" in f.title
    assert f.severity == "critical"
    assert f.evidence["type"] == "version-cve"
    assert f.evidence["cpe"] == "cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*"
    assert f.evidence["cvss"]["score"] == 9.8               # from tool, not computed
    assert f.evidence["kev"] is True
    assert f.evidence["epss"] == pytest.approx(0.999)
    assert "VERSION-BASED" in f.description                 # honest wording
    assert "9.0.99" in (f.remediation or "")


def test_match_requires_grype(monkeypatch):
    monkeypatch.setattr(cve_match._grype, "is_available", lambda: False)
    with pytest.raises(RuntimeError, match="grype is not installed"):
        cve_match.match("tomcat", "9.0.91")


def test_match_offline_requires_valid_db(tmp_path, monkeypatch):
    # grype present but DB invalid + offline -> loud failure, never a silent []
    b = tmp_path / "grype"
    b.write_text("#!/usr/bin/env python3\nimport json;print(json.dumps({'valid': False, 'error': 'expired'}))\n")
    b.chmod(0o755)
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(b))
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    with pytest.raises(RuntimeError, match="vulnerability DB is unavailable"):
        cve_match.match("tomcat", "9.0.91", artifacts_dir=str(tmp_path / "art"))


# ---- CLI --------------------------------------------------------------------
def test_cve_cli_writes_findings(tmp_path, monkeypatch):
    _fake_grype(tmp_path, monkeypatch)
    monkeypatch.setenv("DRAG0N_RUNS_ROOT", str(tmp_path / "runs"))
    runner = CliRunner()
    result = runner.invoke(main, ["cve", "tomcat", "9.0.91"])
    assert result.exit_code == 0, result.output
    assert "2 known CVE(s)" in result.output
    assert "candidate" in result.output
    run_dirs = list((tmp_path / "runs").iterdir())
    assert len(run_dirs) == 1
    finding_files = list((run_dirs[0] / "findings").glob("*.json"))
    assert len(finding_files) == 2
    data = json.loads(finding_files[0].read_text())
    assert data["status"] == "candidate"


# ---- auto-correlation from scan findings (v0.2) -----------------------------
def _httpx_finding(webserver):
    from drag0n_engine.findings import Finding
    return Finding(title="Live host", target="https://x.invalid", source_tool="httpx",
                   evidence={"type": "http", "webserver": webserver},
                   severity="informational", confidence=0.4, status="candidate")


def test_correlate_findings_from_disclosed_version(tmp_path, monkeypatch):
    _fake_grype(tmp_path, monkeypatch)
    from drag0n_engine.findings import Finding
    scan_findings = [
        _httpx_finding("Apache Tomcat/9.0.91"),                # versioned -> correlate
        Finding(title="TLS", target="x.invalid:443", source_tool="nuclei",
                evidence={"type": "http"}, severity="informational",
                confidence=0.4, status="candidate"),           # no version -> nothing
    ]
    out = cve_match.correlate_findings(scan_findings, artifacts_dir=str(tmp_path / "art"))
    assert len(out) == 2                                        # 2 CVEs from fake grype
    assert all(f.status == "candidate" and f.source_tool == "grype" for f in out)
    assert any("CVE-2025-24813" in f.title for f in out)
    assert all(f.evidence["type"] == "version-cve" for f in out)


def test_correlate_findings_grype_unavailable_is_best_effort(monkeypatch):
    # grype missing -> returns [] (never raises; a scan must not abort over this)
    monkeypatch.setattr(cve_match._grype, "is_available", lambda: False)
    out = cve_match.correlate_findings([_httpx_finding("nginx/1.18.0")])
    assert out == []


def test_correlate_findings_swallows_timeout_and_os_errors(monkeypatch):
    # A grype hang (TimeoutExpired) or a disk error inside match() must never
    # abort the scan — correlate_findings returns [] instead of raising.
    import subprocess as _sp
    from drag0n_engine.adapters import cve_match as _cm

    def boom_timeout(*a, **k):
        raise _sp.TimeoutExpired(cmd="grype", timeout=1)

    monkeypatch.setattr(_cm, "match", boom_timeout)
    assert _cm.correlate_findings([_httpx_finding("Apache Tomcat/9.0.91")]) == []

    def boom_oserror(*a, **k):
        raise OSError("read-only file system")

    monkeypatch.setattr(_cm, "match", boom_oserror)
    assert _cm.correlate_findings([_httpx_finding("Apache Tomcat/9.0.91")]) == []


# --- correlation coverage-honesty: a timeout/failure must be recorded in status
# so the report can disclose the gap instead of letting it read as clean. ---

class _FPR:
    def __init__(self, product, version):
        self.product = product
        self.version = version


def _seed_finding():
    from drag0n_engine.findings import Finding
    return Finding(title="banner", target="h", source_tool="banner",
                   evidence={"seed": True}, severity="informational",
                   confidence=0.5, status="candidate")


def test_correlation_timeout_recorded_in_status(monkeypatch):
    import subprocess
    from drag0n_engine.adapters import fingerprint as _fp
    from drag0n_engine.findings import Finding
    fprs = [_FPR("tomcat", "9.0.91"), _FPR("nginx", "1.18.0")]
    monkeypatch.setattr(_fp, "extract_from_evidence",
                        lambda ev: fprs if (ev or {}).get("seed") else [])
    calls = []

    def fake_match(product, version, **kw):
        calls.append((product, version))
        if product == "tomcat":
            raise subprocess.TimeoutExpired(cmd="grype", timeout=300)
        return [Finding(title="cve", target="h", source_tool="cve-match",
                        evidence={"type": "version-cve"}, severity="high",
                        confidence=0.5, status="candidate")]

    monkeypatch.setattr(cve_match, "match", fake_match)
    status = {}
    out = cve_match.correlate_findings([_seed_finding()], status=status)
    # timeout on tomcat did NOT abort — nginx still correlated
    assert ("nginx", "1.18.0") in calls and len(out) == 1
    # and the gap is recorded for disclosure
    assert status["correlation_errors"] == [
        {"product": "tomcat", "version": "9.0.91", "reason": "grype timed out"}]


def test_correlation_db_unavailable_records_all_pending(monkeypatch):
    from drag0n_engine.adapters import fingerprint as _fp
    fprs = [_FPR("tomcat", "9.0.91"), _FPR("nginx", "1.18.0")]
    monkeypatch.setattr(_fp, "extract_from_evidence",
                        lambda ev: fprs if (ev or {}).get("seed") else [])

    def boom(*a, **k):
        raise RuntimeError("grype DB not cached")

    monkeypatch.setattr(cve_match, "match", boom)
    status = {}
    cve_match.correlate_findings([_seed_finding()], status=status)
    # DB unavailable aborts further tries, but EVERY pending version is recorded
    got = {(e["product"], e["version"]) for e in status["correlation_errors"]}
    assert got == {("tomcat", "9.0.91"), ("nginx", "1.18.0")}


def test_correlation_status_optional(monkeypatch):
    # status is optional — correlation must still work when not tracking coverage
    import subprocess
    from drag0n_engine.adapters import fingerprint as _fp
    monkeypatch.setattr(_fp, "extract_from_evidence",
                        lambda ev: [_FPR("tomcat", "9.0.91")] if (ev or {}).get("seed") else [])
    monkeypatch.setattr(cve_match, "match",
                        lambda *a, **k: (_ for _ in ()).throw(
                            subprocess.TimeoutExpired(cmd="grype", timeout=300)))
    # no status kwarg → no crash, returns []
    assert cve_match.correlate_findings([_seed_finding()]) == []
