"""The semgrep air-gap guard is decoupled from DRAG0N_OFFLINE (LLM-only).

DRAG0N_OFFLINE routes the LLM to a local model but says nothing about whether
the host has internet for tools. Only DRAG0N_TOOLS_OFFLINE should make the
semgrep adapter refuse `--config auto` (which needs the semgrep registry).
These tests don't need the semgrep binary — the guard runs before it's invoked.
"""

import pytest

from drag0n_engine.adapters import semgrep


def test_tools_offline_refuses_config_auto(scope, tmp_path, monkeypatch):
    monkeypatch.setenv("DRAG0N_TOOLS_OFFLINE", "1")
    with pytest.raises(RuntimeError, match="TOOLS_OFFLINE"):
        semgrep.run(str(tmp_path), scope, config="auto")


def test_llm_offline_alone_still_runs_semgrep_auto(scope, tmp_path, monkeypatch):
    """DRAG0N_OFFLINE (local LLM) must NOT disable semgrep when tools have
    internet — the common "local model + online tools" setup."""
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.delenv("DRAG0N_TOOLS_OFFLINE", raising=False)

    class _Proc:
        stdout = '{"results": []}'
        stderr = ""
        returncode = 0

    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: _Proc())
    out = semgrep.run(str(tmp_path), scope, config="auto")
    assert out == []


def test_baseline_rules_file_exists():
    """B6b: the bundled baseline ruleset ships with the package."""
    import os
    assert os.path.isfile(semgrep.BASELINE_RULES)


def test_clean_rule_id_strips_only_baseline_prefix():
    """B6b: drag0n baseline rule ids are shown without the file-path namespace;
    registry check_ids are left intact."""
    assert semgrep._clean_rule_id(
        "drag0n_engine.adapters.rules.drag0n-js-eval") == "drag0n-js-eval"
    assert semgrep._clean_rule_id("drag0n-py-os-system") == "drag0n-py-os-system"
    assert semgrep._clean_rule_id(
        "python.flask.security.xss.foo") == "python.flask.security.xss.foo"
    assert semgrep._clean_rule_id(None) is None


def test_baseline_runs_offline_without_registry(scope, tmp_path, monkeypatch):
    """B6b: the bundled baseline runs even with DRAG0N_TOOLS_OFFLINE set — it's a
    local file, not the registry, so the air-gap guard must NOT refuse it."""
    monkeypatch.setenv("DRAG0N_TOOLS_OFFLINE", "1")

    class _Proc:
        stdout = '{"results": [], "errors": []}'
        stderr = ""
        returncode = 0
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: _Proc())
    assert semgrep.run(str(tmp_path), scope) == []   # default config='baseline'


def test_nonzero_exit_no_findings_raises(scope, tmp_path, monkeypatch):
    """B6a (hermetic): a semgrep error (non-zero exit, empty stdout) raises,
    never a silent '0 findings'."""
    class _Proc:
        stdout = ""   # error -> no JSON on stdout
        stderr = "[ERROR]: Cannot create auto config when metrics are off."
        returncode = 2
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: _Proc())
    with pytest.raises(RuntimeError, match="semgrep failed"):
        semgrep.run(str(tmp_path), scope, config=str(tmp_path / "r.yaml"))


def test_exit_zero_empty_results_returns_empty(scope, tmp_path, monkeypatch):
    """B6a (hermetic): a legit clean run (exit 0, empty results) returns [] and
    does NOT raise — a real no-findings result is not an error."""
    class _Proc:
        stdout = '{"results": [], "errors": []}'
        stderr = ""
        returncode = 0
    monkeypatch.setattr(semgrep.subprocess, "run", lambda *a, **k: _Proc())
    assert semgrep.run(str(tmp_path), scope, config=str(tmp_path / "r.yaml")) == []
