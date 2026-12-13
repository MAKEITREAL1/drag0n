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
