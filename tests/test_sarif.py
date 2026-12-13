from drag0n_engine.findings import Finding
from drag0n_engine.report.sarif import build_sarif


def test_sarif_shape_and_levels():
    findings = [
        Finding(
            title="SQL injection", target="app/db.py", source_tool="semgrep",
            evidence={"type": "code", "file": "app/db.py", "line": 10},
            cwe="CWE-89", severity="high",
        ),
        Finding(
            title="Missing security headers", target="https://example.invalid",
            source_tool="nuclei",
            evidence={"type": "http", "matched_at": "https://example.invalid"},
            severity="info",
        ),
    ]
    doc = build_sarif(findings)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "drag0n_engine"
    assert sorted(run["tool"]["driver"]["properties"]["orchestrated_tools"]) == [
        "nuclei", "semgrep",
    ]

    results = run["results"]
    assert len(results) == 2
    by_rule = {r["ruleId"]: r for r in results}
    assert by_rule["CWE-89"]["level"] == "error"
    assert by_rule["CWE-89"]["locations"][0]["physicalLocation"]["region"]["startLine"] == 10
    # info -> note; web finding has no region
    note = [r for r in results if r["level"] == "note"][0]
    assert "region" not in note["locations"][0]["physicalLocation"]


def test_sarif_hidden_count_property():
    findings = [
        Finding(
            title="high conf", target="app/db.py", source_tool="semgrep",
            evidence={"type": "code", "file": "app/db.py", "line": 10},
            cwe="CWE-89", severity="high", confidence=0.9,
        ),
        Finding(
            title="low conf", target="app/db.py", source_tool="semgrep",
            evidence={"type": "code", "file": "app/db.py", "line": 20},
            cwe="CWE-89", severity="low", confidence=0.1,
        ),
    ]
    doc = build_sarif(findings, hidden_count=1)
    run = doc["runs"][0]
    props = run["tool"]["driver"]["properties"]
    assert props["findings_hidden_by_min_confidence"] == 1

    # Without hidden_count, property defaults to 0
    doc2 = build_sarif(findings)
    props2 = doc2["runs"][0]["tool"]["driver"]["properties"]
    assert props2["findings_hidden_by_min_confidence"] == 0


def test_sarif_false_positive_high_critical_no_suppression():
    """High/critical false-positive findings must NOT have suppressions entry."""
    findings = [
        Finding(
            title="Critical false positive", target="app.py",
            source_tool="semgrep",
            evidence={"type": "code", "file": "app.py", "line": 10,
                      "verification": {"verdict": "false_positive",
                                       "needs_human_review": True}},
            cwe="CWE-95", severity="critical",
            status="candidate",
        ),
        Finding(
            title="High false positive", target="app.py",
            source_tool="semgrep",
            evidence={"type": "code", "file": "app.py", "line": 20,
                      "verification": {"verdict": "false_positive",
                                       "needs_human_review": True}},
            cwe="CWE-79", severity="high",
            status="candidate",
        ),
    ]
    doc = build_sarif(findings)
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    for r in results:
        assert "suppressions" not in r, f"High/critical false-positive should not have suppressions: {r['ruleId']}"


def test_sarif_false_positive_low_medium_has_suppression():
    """Low/medium false-positive findings SHOULD have suppressions entry."""
    findings = [
        Finding(
            title="Low false positive", target="app.py",
            source_tool="semgrep",
            evidence={"type": "code", "file": "app.py", "line": 30,
                      "verification": {"verdict": "false_positive",
                                       "needs_human_review": False}},
            cwe="CWE-79", severity="low",
            status="killed",
        ),
        Finding(
            title="Medium false positive", target="app.py",
            source_tool="semgrep",
            evidence={"type": "code", "file": "app.py", "line": 40,
                      "verification": {"verdict": "false_positive",
                                       "needs_human_review": False}},
            cwe="CWE-89", severity="medium",
            status="killed",
        ),
    ]
    doc = build_sarif(findings)
    results = doc["runs"][0]["results"]
    assert len(results) == 2
    for r in results:
        assert "suppressions" in r, f"Low/medium false-positive should have suppressions: {r['ruleId']}"
        assert r["suppressions"][0]["kind"] == "external"
