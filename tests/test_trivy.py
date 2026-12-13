"""trivy adapter tests — fake binary emits documented trivy JSON."""

import json
import pytest

from drag0n_engine.adapters import trivy
from drag0n_engine.scope import ScopeError
from tests.conftest import make_fake_binary

_TRIVY_IMAGE_JSON = {
    "SchemaVersion": 2,
    "ArtifactName": "alpine:3.10",
    "ArtifactType": "container image",
    "Results": [
        {
            "Target": "alpine:3.10 (alpine 3.10.2)",
            "Class": "os-pkgs",
            "Type": "linux",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2019-1234",
                    "PkgName": "openssl",
                    "InstalledVersion": "1.1.1c-r0",
                    "FixedVersion": "1.1.1d-r0",
                    "Severity": "HIGH",
                    "Title": "openssl vulnerability",
                    "CweIDs": ["CWE-310"],
                    "CVSS": {"nvd": {"V3Score": 7.5,
                                     "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}},
                },
                {
                    "VulnerabilityID": "CVE-2020-5678",
                    "PkgName": "busybox",
                    "InstalledVersion": "1.31.1-r9",
                    "FixedVersion": None,
                    "Severity": "MEDIUM",
                    "Title": "busybox issue",
                    "CweIDs": None,
                },
            ],
        }
    ],
}

_TRIVY_CONFIG_JSON = {
    "SchemaVersion": 2,
    "ArtifactName": "/tmp/repo",
    "Results": [
        {
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DOCKERFILE001",
                    "Type": "dockerfile",
                    "Message": "RUN with user root",
                    "Severity": "HIGH",
                    "PrimaryLineNumber": 3,
                }
            ],
        }
    ],
}


def _fake_trivy(tmp_path, payload):
    body = f"echo '{json.dumps(payload)}'"
    return make_fake_binary(tmp_path, "trivy", body)


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", _fake_trivy(tmp_path, _TRIVY_IMAGE_JSON))
    with pytest.raises(ScopeError):
        trivy.run("image:evil/img:latest", scope, mode="image",
                  artifacts_dir=str(tmp_path / "artifacts"))


def test_trivy_image_parses_vulnerabilities(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", _fake_trivy(tmp_path, _TRIVY_IMAGE_JSON))
    findings = trivy.run("image:alpine:3.10", scope, mode="image",
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2

    high = [f for f in findings if f.severity == "high"][0]
    assert high.title == "CVE-2019-1234 in openssl"
    assert high.source_tool == "trivy"
    assert high.cwe == "CWE-310"
    assert high.evidence["type"] == "container"
    assert high.evidence["cve"] == "CVE-2019-1234"
    assert high.evidence["package"] == "openssl"
    assert high.evidence["installed_version"] == "1.1.1c-r0"
    assert high.evidence["fixed_version"] == "1.1.1d-r0"
    assert high.evidence["cwes"] == ["CWE-310"]
    assert high.evidence["sources"] == [{"tool": "trivy", "severity": "high"}]
    # U4c-2: CVSS captured from the trivy vuln (nvd, V3), never computed.
    assert high.evidence["cvss"]["score"] == 7.5
    assert high.evidence["cvss"]["version"] == "3.1"

    med = [f for f in findings if f.severity == "medium"][0]
    assert med.evidence["package"] == "busybox"
    assert med.evidence["cwes"] is None
    assert med.evidence["cvss"] is None   # no CVSS block -> None (not invented)


def test_trivy_cvss_of_prefers_nvd_and_newest():
    from drag0n_engine.adapters.trivy import _cvss_of
    assert _cvss_of({}) is None
    assert _cvss_of({"CVSS": {}}) is None
    picked = _cvss_of({"CVSS": {
        "redhat": {"V3Score": 5.0, "V3Vector": "CVSS:3.0/AV:L"},
        "nvd": {"V40Score": 9.3, "V40Vector": "CVSS:4.0/AV:N",
                "V3Score": 8.1, "V3Vector": "CVSS:3.1/AV:N"},
    }})
    assert picked["score"] == 9.3 and picked["version"] == "4.0"   # nvd, newest


def test_trivy_config_parses_misconfigurations(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", _fake_trivy(tmp_path, _TRIVY_CONFIG_JSON))
    findings = trivy.run(str(tmp_path), scope, mode="config",
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 1
    f = findings[0]
    assert f.title.startswith("DOCKERFILE001:")
    assert f.evidence["type"] == "config"
    assert f.evidence["rule"] == "DOCKERFILE001"
    assert f.evidence["line"] == 3


def test_trivy_config_parses_misconfigurations(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", _fake_trivy(tmp_path, _TRIVY_CONFIG_JSON))
    findings = trivy.run(str(tmp_path), scope, mode="config",
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 1
    f = findings[0]
    assert f.title.startswith("DOCKERFILE001:")
    assert f.evidence["type"] == "config"
    assert f.evidence["rule"] == "DOCKERFILE001"
    assert f.evidence["line"] == 3


def test_trivy_config_uses_causemetadata_snippet(scope, monkeypatch, tmp_path):
    """trivy config findings should extract snippet/file/line from CauseMetadata."""
    config_json = {
        "SchemaVersion": 2,
        "ArtifactName": "/tmp/repo",
        "Results": [
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Type": "dockerfile",
                "Misconfigurations": [
                    {
                        "ID": "DOCKERFILE001",
                        "Type": "dockerfile",
                        "Message": "RUN with user root",
                        "Severity": "HIGH",
                        "PrimaryLineNumber": 3,
                        "CauseMetadata": {
                            "StartLine": 3,
                            "EndLine": 3,
                            "Code": {
                                "Lines": [
                                    {"Number": 1, "Content": "FROM alpine:3.10"},
                                    {"Number": 2, "Content": "RUN apk add --no-cache openssl"},
                                    {"Number": 3, "Content": "USER root"},
                                ]
                            },
                        },
                    }
                ],
            }
        ],
    }
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", _fake_trivy(tmp_path, config_json))
    findings = trivy.run(str(tmp_path), scope, mode="config",
                         artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 1
    f = findings[0]
    assert f.title.startswith("DOCKERFILE001:")
    assert f.evidence["type"] == "config"
    assert f.evidence["rule"] == "DOCKERFILE001"
    assert f.evidence["file"] == str(tmp_path / "Dockerfile")
    snippet = f.evidence["snippet"]
    assert isinstance(snippet, str)
    assert "USER root" in snippet
    assert f.evidence["line"] == 3


def test_trivy_invalid_json_raises(scope, monkeypatch, tmp_path):
    bad = make_fake_binary(tmp_path, "trivy", "echo 'not json'")
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", bad)
    with pytest.raises(RuntimeError):
        trivy.run("image:alpine:3.10", scope, mode="image",
                  artifacts_dir=str(tmp_path / "artifacts"))
