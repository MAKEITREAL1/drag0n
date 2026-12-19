"""L4 verification pipeline tests."""

from drag0n_engine.findings import Finding
from drag0n_engine.verify import (
    dedupe,
    normalize_confidence,
    redact_secrets,
    verify_findings,
)


def _finding(title, target="img", source_tool="test", severity="high",
             evidence=None, cwe=None, confidence=0.5):
    return Finding(
        title=title, target=target, source_tool=source_tool,
        evidence=evidence or {}, cwe=cwe, severity=severity,
        confidence=confidence,
    )


# ---------------------------------------------------------------------------
# normalize_confidence — grype match types
# ---------------------------------------------------------------------------

def test_normalize_confidence_grype_exact_direct():
    f = _finding("CVE-1 in pkg", evidence={
        "type": "container", "match_type": "exact-direct-match",
    })
    normalize_confidence([f])
    assert f.confidence == 0.95


def test_normalize_confidence_grype_exact_indirect():
    f = _finding("CVE-1 in pkg", evidence={
        "type": "container", "match_type": "exact-indirect-match",
    })
    normalize_confidence([f])
    assert f.confidence == 0.80


def test_normalize_confidence_grype_cpe_match():
    f = _finding("CVE-1 in pkg", evidence={
        "type": "container", "match_type": "cpe-match",
    })
    normalize_confidence([f])
    assert f.confidence == 0.60


def test_normalize_confidence_grype_strongest_match_type():
    """When multiple matchDetails types exist, use the strongest (highest confidence)."""
    f = _finding("CVE-1 in pkg", evidence={
        "type": "container",
        "match_type": "cpe-match",
        "match_types": ["cpe-match", "exact-direct-match"],
    })
    normalize_confidence([f])
    assert f.confidence == 0.95  # strongest wins


def test_normalize_confidence_unknown_type_unchanged():
    f = _finding("CVE-1 in pkg", evidence={
        "type": "container", "match_type": "weird-match",
    }, confidence=0.7)
    normalize_confidence([f])
    assert f.confidence == 0.7


def test_normalize_confidence_non_container_unchanged():
    f = _finding("SQL injection", target="app/db.py", source_tool="semgrep",
                 evidence={"type": "code"}, confidence=0.5)
    normalize_confidence([f])
    assert f.confidence == 0.5


# ---------------------------------------------------------------------------
# dedupe — generalized across all tools
# ---------------------------------------------------------------------------

def test_dedupe_container_same_cve_package_version():
    f1 = _finding("CVE-1 in openssl", source_tool="trivy", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
        "sources": [{"tool": "trivy", "severity": "high", "confidence": 0.9}],
    }, severity="high", confidence=0.9)
    f2 = _finding("CVE-1 in openssl (again)", source_tool="grype", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
        "sources": [{"tool": "grype", "severity": "critical", "confidence": 0.6}],
    }, severity="critical", confidence=0.6)
    result = dedupe([f1, f2])
    assert len(result) == 1
    assert result[0].severity == "critical"  # max severity
    assert result[0].confidence == 0.9  # max confidence
    srcs = {s["tool"]: (s["severity"], s["confidence"])
            for s in result[0].evidence["sources"]}
    assert srcs == {
        "trivy": ("high", 0.9),
        "grype": ("critical", 0.6),
    }


def test_dedupe_code_same_cwe_file_line():
    f1 = _finding("SQL injection", target="app/db.py", source_tool="semgrep",
                  evidence={"type": "code", "file": "app/db.py", "line": 42,
                            "sources": [{"tool": "semgrep", "severity": "high", "confidence": 0.9}]},
                  cwe="CWE-89", severity="high", confidence=0.9)
    f2 = _finding("SQL injection v2", target="app/db.py", source_tool="nuclei",
                  evidence={"type": "code", "file": "app/db.py", "line": 42,
                            "sources": [{"tool": "nuclei", "severity": "medium", "confidence": 0.7}]},
                  cwe="CWE-89", severity="medium", confidence=0.7)
    result = dedupe([f1, f2])
    assert len(result) == 1
    assert result[0].severity == "high"  # max severity
    assert result[0].confidence == 0.9  # max confidence
    srcs = {s["tool"]: (s["severity"], s["confidence"])
            for s in result[0].evidence["sources"]}
    assert srcs == {
        "semgrep": ("high", 0.9),
        "nuclei": ("medium", 0.7),
    }


def test_dedupe_different_keys_kept():
    f1 = _finding("CVE-1 in openssl", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
    })
    f2 = _finding("CVE-2 in openssl", evidence={
        "type": "container", "cve": "CVE-2", "package": "openssl",
        "installed_version": "1.0.0",
    })
    result = dedupe([f1, f2])
    assert len(result) == 2


def test_dedupe_non_deduplicable_kept():
    f = _finding("weird finding", evidence={"type": "unknown"})
    result = dedupe([f])
    assert len(result) == 1
    assert result[0] is f


def test_dedupe_never_changes_severity():
    """verify_findings() via dedupe() never changes a finding's severity."""
    f1 = _finding("CVE-1 in openssl", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
        "sources": [{"tool": "trivy", "severity": "high", "confidence": 0.9}],
    }, severity="low", confidence=0.9)
    f2 = _finding("CVE-1 in openssl (again)", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
        "sources": [{"tool": "grype", "severity": "critical", "confidence": 0.6}],
    }, severity="critical", confidence=0.6)
    result = dedupe([f1, f2])
    assert len(result) == 1
    assert result[0].severity == "critical"  # max severity


# ---------------------------------------------------------------------------
# redact_secrets
# ---------------------------------------------------------------------------

def test_redact_private_key_block():
    f = _finding("key leak", evidence={
        "snippet": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN...\n-----END PRIVATE KEY-----",
    })
    redact_secrets([f])
    assert "-----BEGIN PRIVATE KEY-----" not in f.evidence["snippet"]
    assert "$SECRET_1" in f.evidence["snippet"]


def test_redact_aws_access_key():
    f = _finding("key leak", evidence={
        "snippet": "AKIAIOSFODNN7EXAMPLE is my key",
    })
    redact_secrets([f])
    assert "AKIAIOSFODNN7EXAMPLE" not in f.evidence["snippet"]
    assert "$SECRET_1" in f.evidence["snippet"]


def test_redact_jwt():
    f = _finding("jwt leak", evidence={
        "snippet": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNtP...",
    })
    redact_secrets([f])
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in f.evidence["snippet"]
    assert "$SECRET_1" in f.evidence["snippet"]


def test_redact_github_token():
    f = _finding("github leak", evidence={
        "snippet": "ghp_1234567890abcdef1234567890abcdef12345678",
    })
    redact_secrets([f])
    assert "ghp_1234567890abcdef1234567890abcdef12345678" not in f.evidence["snippet"]


def test_redact_slack_token():
    f = _finding("slack leak", evidence={
        "snippet": "xoxb-1234567890-1234567890-1234567890",
    })
    redact_secrets([f])
    assert "xoxb-1234567890-1234567890-1234567890" not in f.evidence["snippet"]


def test_redact_password_keeps_key_name():
    """Key names stay visible: password=$SECRET_n instead of replacing whole thing."""
    f = _finding("config", evidence={
        "snippet": "database password=hunter2",
    })
    redact_secrets([f])
    assert "password=" in f.evidence["snippet"]
    assert "hunter2" not in f.evidence["snippet"]
    assert f.evidence["snippet"] == "database password=$SECRET_1"


def test_redact_placeholder_not_redacted_again():
    """Already-redacted placeholders are never redacted again."""
    f = _finding("double", evidence={
        "snippet": "AKIAIOSFODNN7EXAMPLE and $SECRET_1",
    })
    redact_secrets([f])
    # The placeholder $SECRET_1 should not be matched again
    assert f.evidence["snippet"] == "$SECRET_1 and $SECRET_1"


def test_redact_one_secret_one_placeholder():
    """One secret always gets one placeholder even when several patterns match it."""
    f = _finding("multi", evidence={
        "snippet": "AKIAIOSFODNN7EXAMPLE and AKIAIOSFODNN7EXAMPLE again",
    })
    redact_secrets([f])
    # Same secret -> same placeholder
    parts = f.evidence["snippet"].split()
    assert parts[0] == parts[2]  # both occurrences use same placeholder
    assert parts[0].startswith("$SECRET_")


def test_redact_title_and_description():
    f = _finding("AKIAIOSFODNN7EXAMPLE leaked")
    f.description = "The key AKIAIOSFODNN7EXAMPLE is bad"
    redact_secrets([f])
    assert "AKIAIOSFODNN7EXAMPLE" not in f.title
    assert "AKIAIOSFODNN7EXAMPLE" not in f.description


# ---------------------------------------------------------------------------
# verify_findings pipeline — never changes severity
# ---------------------------------------------------------------------------

def test_verify_findings_never_changes_severity():
    """verify_findings() via dedupe() never changes a finding's severity."""
    f1 = _finding("CVE-1 in openssl", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
        "sources": [{"tool": "trivy", "severity": "high", "confidence": 0.9}],
    }, severity="low", confidence=0.9)
    f2 = _finding("CVE-1 in openssl (again)", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0",
        "sources": [{"tool": "grype", "severity": "critical", "confidence": 0.6}],
    }, severity="critical", confidence=0.6)
    result, _ = verify_findings([f1, f2], min_confidence=0.0)
    assert len(result) == 1
    assert result[0].severity == "critical"  # max severity from f2


def test_verify_findings_filters_below_min_confidence():
    f1 = _finding("high conf", confidence=0.9)
    f2 = _finding("low conf", confidence=0.3)
    result, info = verify_findings([f1, f2], min_confidence=0.5)
    assert len(result) == 1
    assert result[0].title == "high conf"
    assert info["hidden_count"] == 1


def test_verify_findings_pipeline_runs_all_steps():
    # Two findings that should dedupe, one with grype cpe-match (lower confidence)
    f1 = _finding("CVE-1 in openssl", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0", "match_type": "cpe-match",
    }, severity="high")
    f2 = _finding("CVE-1 in openssl again", evidence={
        "type": "container", "cve": "CVE-1", "package": "openssl",
        "installed_version": "1.0.0", "match_type": "exact-direct-match",
    }, severity="critical")
    result, info = verify_findings([f1, f2], min_confidence=0.0)
    assert len(result) == 1
    assert result[0].severity == "critical"  # max severity from f2
    assert result[0].confidence == 0.95  # normalized from f2's exact-direct-match (rep is f2)
    srcs = {s["tool"]: (s["severity"], s["confidence"])
            for s in result[0].evidence["sources"]}
    assert srcs == {
        "test": ("high", 0.60),
        "test": ("critical", 0.95),
    }


def test_verify_findings_returns_info():
    """verify_findings returns (findings, info) with hidden_count etc."""
    f1 = _finding("high conf", confidence=0.9)
    f2 = _finding("low conf", confidence=0.3)
    result, info = verify_findings([f1, f2], min_confidence=0.5)
    assert len(result) == 1
    assert info["hidden_count"] == 1
    assert info["verified_count"] == 0
    assert info["total_eligible"] == 0
    assert info["spent_usd"] == 0.0

def test_dedupe_container_package_case_insensitive():
    # "flask" and "Flask" are the same package: the same CVE must merge to one row,
    # not split because of case.
    f1 = _finding("CVE-X in flask", source_tool="trivy", evidence={
        "type": "container", "cve": "CVE-X", "package": "flask",
        "installed_version": "3.0.0",
        "sources": [{"tool": "trivy", "severity": "low", "confidence": 0.7}]})
    f2 = _finding("CVE-X in Flask", source_tool="grype", evidence={
        "type": "container", "cve": "CVE-X", "package": "Flask",
        "installed_version": "3.0.0",
        "sources": [{"tool": "grype", "severity": "low", "confidence": 0.6}]})
    result = dedupe([f1, f2])
    assert len(result) == 1                                  # merged despite case
    assert {s["tool"] for s in result[0].evidence["sources"]} == {"trivy", "grype"}
