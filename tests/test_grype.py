"""grype adapter tests — fake binary emits real grype JSON format via --output."""

import json
import os
import stat
import pytest

from drag0n_engine.adapters import grype
from drag0n_engine.scope import ScopeError


def _write_py_bin(tmp_path, name, body):
    b = tmp_path / name
    b.write_text("#!/usr/bin/env python3\n" + body)
    b.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    return str(b)


_GRYPE_JSON = {
    "matches": [
        {
            "vulnerability": {
                "id": "CVE-2021-9999",
                "severity": "Critical",
                "cwes": [{"cwe": "CWE-78", "source": "nvd@nist.gov", "type": "Primary"}],
                "description": "os command injection",
                "fix": {"versions": ["2.0.0"], "state": "fixed"},
                "cvss": [{"source": "nvd", "type": "Primary", "version": "3.1",
                          "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                          "metrics": {"baseScore": 9.8}}],
            },
            "artifact": {"name": "libcurl", "version": "7.68.0", "type": "deb"},
        },
        {
            "vulnerability": {
                "id": "CVE-2022-1111",
                "severity": "Low",
                "cwes": None,
                "description": None,
                "fix": None,
            },
            "artifact": {"name": "zlib", "version": "1.2.11", "type": "deb"},
        },
    ]
}


def _fake_grype(tmp_path, payload):
    argv_file = str(tmp_path / "grype.argv")
    body = (
        "import sys, json, os\n"
        "payload = " + repr(payload) + "\n"
        "json.dump(payload, sys.stdout)\n"
        "argv_file = " + repr(argv_file) + "\n"
        "with open(argv_file, 'w') as f:\n"
        "    f.write(' '.join(sys.argv[1:]))\n"
        "env_file = os.environ.get('GRYPE_ENV_FILE', '/dev/null')\n"
        "with open(env_file, 'w') as f:\n"
        "    json.dump(dict(os.environ), f)\n"
    )
    return _write_py_bin(tmp_path, "grype", body)


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", _fake_grype(tmp_path, _GRYPE_JSON))
    with pytest.raises(ScopeError):
        grype.run("image:evil/img:latest", scope,
                  artifacts_dir=str(tmp_path / "artifacts"))


def test_grype_parses_matches(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", _fake_grype(tmp_path, _GRYPE_JSON))
    findings = grype.run("image:alpine:3.10", scope,
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2

    # grype must be invoked with -o json (not --format), no "image" subcommand,
    # no --skip-db-update flag.
    argv_file = tmp_path / "grype.argv"
    argv = argv_file.read_text().split()
    assert "-o" in argv and "json" in argv, argv
    assert "--format" not in argv, argv
    assert "image" not in argv, argv
    assert "--skip-db-update" not in argv, argv

    crit = [f for f in findings if f.severity == "critical"][0]
    assert crit.title == "CVE-2021-9999 in libcurl"
    assert crit.source_tool == "grype"
    assert crit.cwe == "CWE-78"
    assert crit.evidence["type"] == "container"
    assert crit.evidence["cve"] == "CVE-2021-9999"
    assert crit.evidence["package"] == "libcurl"
    assert crit.evidence["installed_version"] == "7.68.0"
    assert crit.evidence["fixed_version"] == "2.0.0"
    assert crit.evidence["cwes"] == ["CWE-78"]
    assert crit.evidence["sources"] == [{"tool": "grype", "severity": "critical"}]
    assert crit.evidence["raw_report_path"]
    # U4c-2: CVSS captured from the grype match (never computed).
    assert crit.evidence["cvss"]["score"] == 9.8
    assert crit.evidence["cvss"]["vector"].startswith("CVSS:3.1/")
    assert crit.evidence["cvss"]["version"] == "3.1"
    # The finding without a cvss block carries cvss=None.
    low = [f for f in findings if f.severity == "low"][0]
    assert low.evidence["cvss"] is None


def test_grype_cvss_of_prefers_primary_then_newest():
    from drag0n_engine.adapters.grype import _cvss_of
    assert _cvss_of({}) is None
    assert _cvss_of({"cvss": []}) is None
    picked = _cvss_of({"cvss": [
        {"type": "Secondary", "version": "2.0", "vector": "AV:N", "metrics": {"baseScore": 5.0}},
        {"type": "Primary", "version": "3.1", "vector": "CVSS:3.1/AV:N", "metrics": {"baseScore": 9.1}},
    ]})
    assert picked["score"] == 9.1 and picked["version"] == "3.1"
    # Malformed metrics (non-dict) must not raise -> None.
    assert _cvss_of({"cvss": [{"type": "Primary", "metrics": "bad"}]}) is None


def test_grype_offline_disables_db_auto_update(scope, monkeypatch, tmp_path):
    """Offline mode sets GRYPE_DB_AUTO_UPDATE=false via env, not a CLI flag."""
    argv_file = str(tmp_path / "grype.argv")
    env_file = str(tmp_path / "grype_env.json")
    body = (
        "import sys, json, os\n"
        "payload = " + repr(_GRYPE_JSON) + "\n"
        "if 'db' in sys.argv and 'status' in sys.argv:\n"
        "    json.dump({'valid': True}, sys.stdout)\n"
        "else:\n"
        "    json.dump(payload, sys.stdout)\n"
        "with open(" + repr(argv_file) + ", 'w') as f:\n"
        "    f.write(' '.join(sys.argv[1:]))\n"
        "with open(" + repr(env_file) + ", 'w') as f:\n"
        "    json.dump(dict(os.environ), f)\n"
    )
    fake_bin = _write_py_bin(tmp_path, "grype", body)
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", fake_bin)
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")

    findings = grype.run("image:alpine:3.10", scope,
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2

    argv = (tmp_path / "grype.argv").read_text().split()
    assert "image" not in argv, argv
    assert "--skip-db-update" not in argv, argv

    env_vars = json.loads((tmp_path / "grype_env.json").read_text())
    assert env_vars.get("GRYPE_DB_AUTO_UPDATE") == "false", env_vars


def test_grype_invalid_json_raises(scope, monkeypatch, tmp_path):
    # fake writes invalid JSON to stdout -> adapter must raise, not return []
    body = "print('not json {{{')\n"
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", _write_py_bin(tmp_path, "grype", body))
    with pytest.raises(RuntimeError):
        grype.run("image:alpine:3.10", scope,
                         artifacts_dir=str(tmp_path / "artifacts"))


def test_grype_max_db_age_days_env(scope, monkeypatch, tmp_path):
    """grype_max_db_age_days is converted to GRYPE_DB_MAX_ALLOWED_BUILT_AGE
    as a Go duration (e.g. 10 days -> "240h0m0s")."""
    captured_env = {}

    def fake_grype_with_env(tmp_path, payload):
        body = (
            "import sys, json, os\n"
            "sys.stdout.write('" + json.dumps(payload) + "')\n"
            "# Also write env to a file for testing\n"
            "import os\n"
            "with open(os.environ.get('GRYPE_ENV_FILE', '/dev/null'), 'w') as f:\n"
            "    json.dump(dict(os.environ), f)\n"
        )
        return _write_py_bin(tmp_path, "grype", body)

    monkeypatch.setenv("DRAG0N_GRYPE_BIN", _fake_grype(tmp_path, _GRYPE_JSON))
    env_file = tmp_path / "grype_env.json"
    monkeypatch.setenv("GRYPE_ENV_FILE", str(env_file))

    # Set grype_max_db_age_days to 10 days
    scope.limits.grype_max_db_age_days = 10

    findings = grype.run("image:alpine:3.10", scope,
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2

    # Check the env var was set correctly
    env_vars = json.loads(env_file.read_text())
    assert env_vars.get("GRYPE_DB_MAX_ALLOWED_BUILT_AGE") == "240h0m0s"


def test_grype_max_age_duration(scope, monkeypatch, tmp_path):
    """grype_max_db_age_days is converted to GRYPE_DB_MAX_ALLOWED_BUILT_AGE
    as a Go duration (e.g. 10 days -> "240h0m0s")."""
    captured_env = {}

    def fake_grype_with_env(tmp_path, payload):
        body = (
            "import sys, json, os\n"
            "sys.stdout.write('" + json.dumps(payload) + "')\n"
            "# Also write env to a file for testing\n"
            "import os\n"
            "with open(os.environ.get('GRYPE_ENV_FILE', '/dev/null'), 'w') as f:\n"
            "    json.dump(dict(os.environ), f)\n"
        )
        return _write_py_bin(tmp_path, "grype", body)

    monkeypatch.setenv("DRAG0N_GRYPE_BIN", fake_grype_with_env(tmp_path, _GRYPE_JSON))
    env_file = tmp_path / "grype_env.json"
    monkeypatch.setenv("GRYPE_ENV_FILE", str(env_file))

    # Set grype_max_db_age_days to 10 days
    scope.limits.grype_max_db_age_days = 10

    findings = grype.run("image:alpine:3.10", scope,
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2

    # Check the env var was set correctly
    env_vars = json.loads(env_file.read_text())
    assert env_vars.get("GRYPE_DB_MAX_ALLOWED_BUILT_AGE") == "240h0m0s"
