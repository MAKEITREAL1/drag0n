"""gitleaks adapter — git-history secret scanning, with value redaction."""

import shutil
import subprocess

import pytest

from drag0n_engine.adapters import gitleaks
from drag0n_engine.scope import ScopeError


def test_refuses_out_of_scope(scope):
    with pytest.raises(ScopeError):
        gitleaks.run("/etc", scope)


def test_to_finding_never_stores_the_secret_value():
    """The secret VALUE must never reach the finding — only rule/file/line/commit."""
    item = {
        "RuleID": "aws-access-token", "Description": "AWS Access Key",
        "File": "config/old.py", "StartLine": 12, "Commit": "abcdef1234567890",
        "Date": "2024-01-02", "Secret": "AKIAIOSFODNN7EXAMPLE",
        "Match": "aws_key = 'AKIAIOSFODNN7EXAMPLE'",
    }
    f = gitleaks._to_finding(item, "/repo")
    blob = repr(f.evidence) + (f.description or "")
    assert "AKIAIOSFODNN7EXAMPLE" not in blob and "aws_key =" not in blob
    assert f.evidence["redacted"] is True and f.evidence["git_history"] is True
    assert f.evidence["commit"] == "abcdef12" and f.cwe == "CWE-798"
    assert f.evidence["rule"] == "aws-access-token"


def test_binary_absent_is_honest_coverage_not_clean(scope, tmp_path, monkeypatch):
    monkeypatch.setenv("DRAG0N_GITLEAKS_BIN", "definitely-not-a-real-binary-xyz")
    out = gitleaks.run(str(tmp_path), scope)
    assert len(out) == 1 and out[0].evidence["type"] == "coverage"
    assert out[0].evidence["ran"] is False and "not installed" in out[0].evidence["reason"]


def test_not_a_git_repo_is_honest_coverage(scope, tmp_path, monkeypatch):
    # make is_available() true via an existing binary so we reach the git-repo check
    monkeypatch.setenv("DRAG0N_GITLEAKS_BIN", "true")
    out = gitleaks.run(str(tmp_path), scope)   # tmp_path has no .git
    assert len(out) == 1 and out[0].evidence["type"] == "coverage"
    assert "not a git repository" in out[0].evidence["reason"]


@pytest.mark.skipif(shutil.which("gitleaks") is None, reason="gitleaks not installed")
def test_real_run_finds_history_secret_redacted(scope, tmp_path):
    """End-to-end: a secret committed then deleted is still found in history, redacted."""
    repo = tmp_path
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "t@t.t"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=repo, check=True)
    # NOT the canonical AWS doc key (AKIAIOSFODNN7EXAMPLE) — gitleaks allowlists that
    # by default as a known example, so it would never be "found". Use a realistic,
    # non-allowlisted AWS-shaped key so the end-to-end history scan actually fires.
    secret = "AKIA4HZ7QP2R9VKX3TBW"
    (repo / "config.py").write_text(f"AWS_KEY = '{secret}'\n")
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "add"], cwd=repo, check=True)
    (repo / "config.py").write_text("AWS_KEY = os.environ['AWS_KEY']\n")  # 'fix' it
    subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "fix"], cwd=repo, check=True)

    out = gitleaks.run(str(repo), scope, artifacts_dir=str(tmp_path / "art"))
    secrets = [f for f in out if f.evidence.get("type") == "secret"]
    assert secrets, "history secret not found"
    assert all(secret not in (repr(f.evidence) + (f.description or "")) for f in out)
