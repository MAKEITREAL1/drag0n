import shutil
import textwrap

import pytest

from drag0n_engine.adapters import semgrep
from drag0n_engine.scope import ScopeError

# A local rule so the test runs fully offline (no semgrep registry needed).
_RULE = """
rules:
  - id: python-eval-use
    languages: [python]
    severity: ERROR
    message: "Use of eval() on untrusted input can lead to code execution."
    metadata:
      cwe: ["CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code"]
      confidence: HIGH
    patterns:
      - pattern: eval(...)
"""

_VULN = "def handle(user_input):\n    return eval(user_input)\n"


pytestmark = pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed"
)


def _setup(tmp_path):
    (tmp_path / "rule.yaml").write_text(textwrap.dedent(_RULE))
    (tmp_path / "app.py").write_text(_VULN)


def test_refuses_out_of_scope_path(scope, tmp_path):
    _setup(tmp_path)
    with pytest.raises(ScopeError):
        semgrep.run("/etc", scope, config=str(tmp_path / "rule.yaml"))


def test_baseline_default_finds_with_clean_rule_id(scope, tmp_path):
    """B6b: the default 'baseline' config (bundled offline rules) runs and flags a
    known pattern, with a clean drag0n-* rule id, correct severity and CWE."""
    (tmp_path / "v.py").write_text("import os\ndef f(c):\n    os.system('ls ' + c)\n")
    findings = semgrep.run(str(tmp_path), scope)   # default config='baseline'
    hit = [f for f in findings if f.evidence["rule"] == "drag0n-py-os-system"]
    assert hit, f"baseline did not flag os.system; got {[f.evidence['rule'] for f in findings]}"
    assert hit[0].severity == "high" and hit[0].cwe == "CWE-78"


def test_error_surfaces_not_silent_zero(scope, tmp_path):
    """B6a: a semgrep failure (here, a missing config file) must raise, never be
    swallowed into a silent '0 findings' that looks like clean code."""
    _setup(tmp_path)   # creates app.py
    missing = str(tmp_path / "no_such_rules.yaml")
    with pytest.raises(RuntimeError, match="semgrep failed"):
        semgrep.run(str(tmp_path), scope, config=missing)


def test_finds_eval_with_file_line_evidence(scope, tmp_path):
    _setup(tmp_path)
    findings = semgrep.run(
        str(tmp_path), scope, config=str(tmp_path / "rule.yaml")
    )
    assert len(findings) >= 1
    f = findings[0]
    assert f.source_tool == "semgrep"
    assert f.severity == "high"
    assert f.cwe == "CWE-95"
    assert f.evidence["type"] == "code"
    assert f.evidence["file"].endswith("app.py")
    assert f.evidence["line"] == 2
