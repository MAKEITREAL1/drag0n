"""vulnhuntr adapter tests — fake binary emits real vulnhuntr JSON format."""

import json
import os
import shutil
import stat

import pytest

from drag0n_engine.adapters import vulnhuntr
from drag0n_engine.scope import ScopeError


def _write_py_bin(tmp_path, name, body):
    b = tmp_path / name
    b.write_text("#!/usr/bin/env python3\n" + body)
    b.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    return str(b)


def _make_vulnhuntr_bin(tmp_path, fixture_path):
    """Fake vulnhuntr: copies fixture JSON to the --json output path.

    Records cwd + argv to the VULNHUNTR_MARKER env var path so tests can
    verify flags/cwd.
    """
    body = (
        "import sys, json, shutil, os\n"
        "out = None\n"
        "for i in range(1, len(sys.argv)):\n"
        "    if sys.argv[i] == '--json' and i + 1 < len(sys.argv):\n"
        "        out = sys.argv[i + 1]\n"
        "marker = os.environ.get('VULNHUNTR_MARKER')\n"
        "if marker:\n"
        "    with open(marker, 'a') as mf:\n"
        "        mf.write(f'cwd={os.getcwd()} argv=' + json.dumps(sys.argv) + '\\\\n')\n"
        "if out:\n"
        f"    shutil.copyfile('{fixture_path}', out)\n"
    )
    return _write_py_bin(tmp_path, "vulnhuntr", body)


def _set_key(monkeypatch, provider):
    """Set the API key env var for the given provider."""
    env = {"claude": "ANTHROPIC_API_KEY",
           "gpt": "OPENAI_API_KEY",
           "openrouter": "OPENROUTER_API_KEY"}[provider]
    monkeypatch.setenv(env, "test-key-12345")


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    # scope check happens before provider/key checks, so no key needed.
    fixture = tmp_path / "vh.json"
    fixture.write_text("{}")
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", _make_vulnhuntr_bin(tmp_path, str(fixture)))
    with pytest.raises(ScopeError):
        vulnhuntr.run("/etc", scope,
                      artifacts_dir=str(tmp_path / "artifacts"))


def test_refuses_missing_api_key(scope, monkeypatch, tmp_path):
    fixture = tmp_path / "vh.json"
    fixture.write_text("{}")
    bin_path = _make_vulnhuntr_bin(tmp_path, str(fixture))
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", bin_path)
    # claude without ANTHROPIC_API_KEY
    with pytest.raises(RuntimeError, match="ANTHROPIC_API_KEY"):
        vulnhuntr.run("https://example.invalid", scope, llm="claude",
                      artifacts_dir=str(tmp_path / "artifacts"))


def test_refuses_unsupported_llm(scope, monkeypatch, tmp_path):
    fixture = tmp_path / "vh.json"
    fixture.write_text("{}")
    bin_path = _make_vulnhuntr_bin(tmp_path, str(fixture))
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", bin_path)
    with pytest.raises(RuntimeError, match="not supported"):
        vulnhuntr.run("https://example.invalid", scope, llm="claude-code",
                      artifacts_dir=str(tmp_path / "artifacts"))
    with pytest.raises(RuntimeError, match="not supported"):
        vulnhuntr.run("https://example.invalid", scope, llm="codex",
                      artifacts_dir=str(tmp_path / "artifacts"))
    with pytest.raises(RuntimeError, match="not supported"):
        vulnhuntr.run("https://example.invalid", scope, llm="gemini-cli",
                      artifacts_dir=str(tmp_path / "artifacts"))
    with pytest.raises(RuntimeError, match="not supported"):
        vulnhuntr.run("https://example.invalid", scope, llm="qwen-code",
                      artifacts_dir=str(tmp_path / "artifacts"))


def test_ollama_needs_no_key(scope, monkeypatch, tmp_path):
    import shutil
    shutil.copyfile("tests/fixtures/vulnhuntr_sample.json", tmp_path / "vh.json")
    bin_path = _make_vulnhuntr_bin(tmp_path, str(tmp_path / "vh.json"))
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", bin_path)
    # ollama needs no key even though no env vars are set
    findings = vulnhuntr.run("https://example.invalid", scope, llm="ollama",
                             min_confidence=1.0,
                             artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2


def test_passes_budget_and_llm(scope, monkeypatch, tmp_path):
    fixture = tmp_path / "vh.json"
    fixture.write_text('{"findings": []}')
    marker = tmp_path / "marker.log"
    bin_path = _make_vulnhuntr_bin(tmp_path, str(fixture))
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", bin_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("VULNHUNTR_MARKER", str(marker))
    monkeypatch.chdir(tmp_path)
    scope.limits.spend_cap_usd = 1.0
    vulnhuntr.run(str(tmp_path), scope, llm="claude", min_confidence=1.0,
                  artifacts_dir=str(tmp_path / "artifacts"))
    log = marker.read_text()
    assert "--budget" in log and "1.0" in log
    assert "-l" in log and "claude" in log


def test_runs_in_temp_cwd(scope, monkeypatch, tmp_path):
    fixture = tmp_path / "vh.json"
    fixture.write_text('{"findings": []}')
    marker = tmp_path / "marker.log"
    bin_path = _make_vulnhuntr_bin(tmp_path, str(fixture))
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", bin_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.setenv("VULNHUNTR_MARKER", str(marker))
    real_cwd = os.getcwd()
    vulnhuntr.run(str(tmp_path), scope, llm="ollama", min_confidence=1.0,
                  artifacts_dir=str(tmp_path / "artifacts"))
    log = marker.read_text()
    ran_cwd = log.split("cwd=")[1].split(" ")[0]
    assert ran_cwd != real_cwd
    assert ran_cwd.startswith("/tmp")


def test_severity_from_rule_id_impact(scope, monkeypatch, tmp_path):
    fixture = tmp_path / "vh.json"
    fixture.write_text(json.dumps({
        "findings": [
            {"rule_id": "RCE-eval", "title": "t", "severity": "low",
             "confidence_score": 9, "file_path": "a.py"},
            {"rule_id": "SQLI-query", "title": "t", "severity": "low",
             "confidence_score": 9, "file_path": "a.py"},
            {"rule_id": "XSS-reflected", "title": "t", "severity": "critical",
             "confidence_score": 9, "file_path": "a.py"},
            {"rule_id": "unknown-thing", "title": "t", "severity": "medium",
             "confidence_score": 9, "file_path": "a.py"},
        ]
    }))
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", _make_vulnhuntr_bin(tmp_path, str(fixture)))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.chdir(tmp_path)
    findings = vulnhuntr.run(str(tmp_path), scope, min_confidence=1.0,
                  artifacts_dir=str(tmp_path / "artifacts"))
    by_rule = {f.evidence["rule"]: f for f in findings}
    assert by_rule["RCE-eval"].severity == "critical"
    assert by_rule["SQLI-query"].severity == "high"
    assert by_rule["XSS-reflected"].severity == "medium"
    # unknown falls back to vulnhuntr's own severity
    assert by_rule["unknown-thing"].severity == "medium"
    # vulnhuntr's own severity is preserved in evidence
    assert by_rule["RCE-eval"].evidence["vulnhuntr_severity"] == "low"
    assert by_rule["XSS-reflected"].evidence["vulnhuntr_severity"] == "critical"


def test_parses_json_and_filters_by_confidence(scope, monkeypatch, tmp_path):
    import shutil
    shutil.copyfile("tests/fixtures/vulnhuntr_sample.json", tmp_path / "vh.json")
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", _make_vulnhuntr_bin(tmp_path, str(tmp_path / "vh.json")))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.chdir(tmp_path)
    findings = vulnhuntr.run(str(tmp_path), scope, min_confidence=7.0,
                             artifacts_dir=str(tmp_path / "artifacts"))

    assert len(findings) == 1          # the score-3 XSS is filtered out
    f = findings[0]
    assert f.evidence["rule"] == "RCE-eval-injection"
    assert f.severity == "critical"     # from rule_id impact, NOT vulnhuntr's "high"
    assert f.confidence == 0.9          # 9/10
    assert f.source_tool == "vulnhuntr"
    assert "eval()" in f.description
    assert f.evidence["file"] == "app.py"
    assert f.evidence["poc"].startswith("curl")
    assert f.evidence["raw_report_path"]   # raw kept as a path, not the full report
    assert f.evidence["sources"] == [{"tool": "vulnhuntr", "severity": "critical"}]
    assert f.evidence["vulnhuntr_severity"] == "high"   # vulnhuntr's own field preserved


def test_lower_threshold_keeps_both(scope, monkeypatch, tmp_path):
    import shutil
    shutil.copyfile("tests/fixtures/vulnhuntr_sample.json", tmp_path / "vh.json")
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", _make_vulnhuntr_bin(tmp_path, str(tmp_path / "vh.json")))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    monkeypatch.chdir(tmp_path)
    findings = vulnhuntr.run(str(tmp_path), scope, min_confidence=1.0,
                  artifacts_dir=str(tmp_path / "artifacts"))
    assert len(findings) == 2


def test_no_json_report_raises(scope, monkeypatch, tmp_path):
    # fake binary that writes no JSON -> should raise, not return 0 findings
    b = tmp_path / "vulnhuntr"
    b.write_text("#!/usr/bin/env bash\nexit 0\n")
    b.chmod(0o755)
    monkeypatch.setenv("DRAG0N_VULNHUNTR_BIN", str(b))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    with pytest.raises(RuntimeError):
        vulnhuntr.run(str(tmp_path), scope,
                      artifacts_dir=str(tmp_path / "artifacts"))
