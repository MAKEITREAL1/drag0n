"""CLI tests — exit codes and SARIF for partial failures."""

import json
import os
from unittest.mock import patch

from click.testing import CliRunner

from drag0n_engine.cli import main
from drag0n_engine.findings import FindingStore
from tests.conftest import make_fake_binary


def _write_scope(tmp_path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\n  ip_ranges: [\"127.0.0.1/32\"]\n"
        "  images: [\"alpine:3.10\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    return scope


def _fake_urlopen(response_json, status=200):
    """Mock urllib.request.urlopen returning a fake /api/tags response."""
    class _Resp:
        def __init__(self, data, status):
            self._data = json.dumps(data).encode()
            self.status = status
        def read(self):
            return self._data
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    return _Resp(response_json, status)


def test_scan_exits_4_on_partial_failure(monkeypatch, tmp_path):
    """A tool error must produce exit code 4 even if another tool succeeded."""
    # trivy succeeds; grype fails loud.
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'SchemaVersion':2,'Results':[{'Class':'os-pkgs',"
        "'Vulnerabilities':[{'VulnerabilityID':'CVE-1','PkgName':'pkg',"
        "'InstalledVersion':'1.0','FixedVersion':'2.0','Severity':'HIGH',"
        "'CweIDs':['CWE-1']}]}]}, sys.stdout)\n"
    )
    trivy_bin.chmod(0o755)

    grype_bin = tmp_path / "grype"
    grype_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "print('grype boom', file=sys.stderr)\n"
        "sys.exit(1)\n"
    )
    grype_bin.chmod(0o755)

    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(grype_bin))

    scope = _write_scope(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts"),
         "--sarif", str(tmp_path / "out.sarif")],
    )
    assert result.exit_code == 4, result.output

    # SARIF must record the partial failure.
    sarif = json.loads((tmp_path / "out.sarif").read_text())
    run = sarif["runs"][0]
    invocations = run["invocations"]
    by_tool = {i["tool"]["name"]: i for i in invocations}
    assert by_tool["grype"]["executionSuccessful"] is False
    assert "toolExecutionNotifications" in by_tool["grype"]
    assert by_tool["trivy"]["executionSuccessful"] is True


def test_scan_writes_scan_status_json(monkeypatch, tmp_path):
    """drag0n scan persists scan_status.json to the run dir with the errored
    scanner recorded, so a later run-dir report can disclose incomplete coverage.
    This covers the cli.py -> write_scan_status wiring end to end."""
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'SchemaVersion':2,'Results':[]}, sys.stdout)\n"
    )
    trivy_bin.chmod(0o755)
    grype_bin = tmp_path / "grype"
    grype_bin.write_text(
        "#!/usr/bin/env python3\nimport sys\n"
        "print('grype boom', file=sys.stderr)\nsys.exit(1)\n"
    )
    grype_bin.chmod(0o755)
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(grype_bin))
    runs_root = tmp_path / "runs"
    monkeypatch.setenv("DRAG0N_RUNS_ROOT", str(runs_root))

    scope = _write_scope(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts")],
    )
    assert result.exit_code == 4, result.output

    run_dirs = [p for p in runs_root.iterdir() if p.is_dir()]
    assert len(run_dirs) == 1, run_dirs
    ss = json.loads((run_dirs[0] / "scan_status.json").read_text())
    assert ss["status"] == "partial_failure"
    assert ss["target"] == "image:alpine:3.10"
    assert "trivy" in ss["ran"]
    assert any("grype" in e for e in ss["errors"])


def test_scan_exits_0_when_all_tools_succeed(monkeypatch, tmp_path):
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'SchemaVersion':2,'Results':[]}, sys.stdout)\n"
    )
    trivy_bin.chmod(0o755)

    grype_bin = tmp_path / "grype"
    grype_bin.write_text("#!/usr/bin/env python3\nimport json, sys\njson.dump({'matches':[]}, sys.stdout)\n")
    grype_bin.chmod(0o755)

    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(grype_bin))

    scope = _write_scope(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts")],
    )
    assert result.exit_code == 0, result.output


# ---------------------------------------------------------------------------
# Item 7: doctor reports Ollama status when DRAG0N_OFFLINE=1
# ---------------------------------------------------------------------------

def test_doctor_reports_ollama_reachable_with_model(monkeypatch, tmp_path):
    """doctor should report Ollama reachable with model when DRAG0N_OFFLINE=1."""
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "ollama/qwen2.5-coder:7b-instruct")

    fake_tags = {
        "models": [
            {"name": "qwen2.5-coder:7b-instruct", "size": 4683087561},
        ]
    }
    with patch("drag0n_engine.cli.urllib.request.urlopen", return_value=_fake_urlopen(fake_tags)):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--scope", str(scope)])
        assert result.exit_code == 0, result.output
        assert "Offline API base" in result.output
        assert "qwen2.5-coder:7b-instruct" in result.output


def test_doctor_reports_ollama_model_missing(monkeypatch, tmp_path):
    """doctor should report when Ollama model is not installed."""
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "ollama/nonexistent:7b")

    fake_tags = {
        "models": [
            {"name": "qwen2.5-coder:7b-instruct", "size": 4683087561},
        ]
    }
    with patch("drag0n_engine.cli.urllib.request.urlopen", return_value=_fake_urlopen(fake_tags)):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--scope", str(scope)])
        assert result.exit_code == 0, result.output
        assert "not installed" in result.output.replace("\n", "")


def test_doctor_reports_ollama_unreachable(monkeypatch, tmp_path):
    """doctor should report when Ollama is not reachable."""
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")

    def boom(*a, **k):
        raise OSError("connection refused")

    with patch("drag0n_engine.cli.urllib.request.urlopen", side_effect=boom):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--scope", str(scope)])
        assert result.exit_code == 0, result.output
        assert "not reachable" in result.output


def test_doctor_reports_openai_compatible_api_base_reachable(monkeypatch, tmp_path):
    """doctor should treat an OpenAI-compatible api_base (/models 200) as
    reachable, not blocked as Ollama."""
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_API_BASE", "http://localhost:8080/v1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "qwen2.5-coder:7b-instruct")

    fake_models = {"data": [{"id": "qwen2.5-coder:7b-instruct"}]}
    called_urls = []

    def fake_urlopen(req, *a, **k):
        called_urls.append(req if isinstance(req, str) else getattr(req, "full_url", req))
        return _fake_urlopen(fake_models)

    with patch("drag0n_engine.cli.urllib.request.urlopen", side_effect=fake_urlopen):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--scope", str(scope)])
        assert result.exit_code == 0, result.output
        assert "http://localhost:8080/v1/models" in called_urls, called_urls
        assert "qwen2.5-coder:7b-instruct" in result.output


def test_doctor_openai_compatible_strips_provider_prefix(monkeypatch, tmp_path):
    """Configured model 'openai/qwen2.5-coder' should match listed id
    'qwen2.5-coder' after stripping the litellm provider prefix; not blocked."""
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_API_BASE", "http://localhost:8080/v1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "openai/qwen2.5-coder")

    fake_models = {"data": [{"id": "qwen2.5-coder"}]}

    def fake_urlopen(req, *a, **k):
        return _fake_urlopen(fake_models)

    with patch("drag0n_engine.cli.urllib.request.urlopen", side_effect=fake_urlopen):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--scope", str(scope)])
        assert result.exit_code == 0, result.output
        assert "qwen2.5-coder" in result.output
        assert "FAIL" not in result.output


def test_doctor_openai_compatible_name_missing_warns_not_blocks(monkeypatch, tmp_path):
    """If the configured name is absent from an OpenAI-compatible server's
    /models list, doctor warns but does NOT block (single-model servers ignore
    the requested name)."""
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_API_BASE", "http://localhost:8080/v1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "openai/some-other-model")

    fake_models = {"data": [{"id": "qwen2.5-coder"}]}

    def fake_urlopen(req, *a, **k):
        return _fake_urlopen(fake_models)

    with patch("drag0n_engine.cli.urllib.request.urlopen", side_effect=fake_urlopen):
        runner = CliRunner()
        result = runner.invoke(main, ["doctor", "--scope", str(scope)])
        assert result.exit_code == 0, result.output
        assert "WARNING" in result.output
        assert "warning only" in result.output
        assert "FAIL" not in result.output


def test_stored_count_is_current_run_only(monkeypatch, tmp_path):
    """The 'stored N finding(s)' message must count only current run_id findings."""
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'SchemaVersion':2,'Results':[{'Class':'os-pkgs',"
        "'Vulnerabilities':[{'VulnerabilityID':'CVE-1','PkgName':'pkg',"
        "'InstalledVersion':'1.0','FixedVersion':'2.0','Severity':'HIGH',"
        "'CweIDs':['CWE-1']}]}]}, sys.stdout)\n"
    )
    trivy_bin.chmod(0o755)

    grype_bin = tmp_path / "grype"
    grype_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'matches':[]}, sys.stdout)\n"
    )
    grype_bin.chmod(0o755)

    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(grype_bin))

    scope = _write_scope(tmp_path)
    runner = CliRunner()

    # First scan: stores findings with run_id_1
    result1 = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts")],
    )
    assert result1.exit_code == 0, result1.output
    store = FindingStore(str(tmp_path / "run.db"))
    assert store.count() == 1  # dedup collapses both trivy findings into 1
    store.close()

    # Second scan: stores findings with run_id_2, old ones remain
    result2 = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts")],
    )
    assert result2.exit_code == 0, result2.output
    store = FindingStore(str(tmp_path / "run.db"))
    assert store.count() == 2  # run1 finding + run2 finding (same CVE but different run_id)
    store.close()

    # Now check that "stored N finding(s)" message counts only current run findings
    # We verify this by checking that the message reports the count for this run only
    result3 = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts")],
    )
    assert result3.exit_code == 0, result3.output
    # The stored message should say 1 finding (this run's count), not from other runs
    assert "stored 1 finding(s)" in result3.output, result3.output

    store = FindingStore(str(tmp_path / "run.db"))
    assert store.count() == 3  # total across all runs
    store.close()


def test_scan_verify_end_to_end_cli(monkeypatch, tmp_path):
    """End-to-end: scan a repo with semgrep + verify + SARIF."""
    from drag0n_engine.router import Router

    # tmp repo with app.py containing eval()
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = eval(input())\n")

    # scope authorizing the tmp repo
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\n  ip_ranges: [\"127.0.0.1/32\"]\n"
        f"  repo_paths: [\"{repo}\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )

    # fake semgrep binary printing semgrep JSON with one ERROR result
    payload = json.dumps({
        "results": [{
            "check_id": "python.lang.security.audit.dangerous-eval-use",
            "path": str(repo / "app.py"),
            "start": {"line": 1},
            "extra": {
                "message": "Use of eval() detected",
                "severity": "ERROR",
            }
        }],
        "errors": [],
    })
    semgrep_bin = make_fake_binary(tmp_path, "semgrep", f"echo '{payload}'")

    # fake trivy binary returning empty results (trivy also runs on code targets)
    trivy_bin = make_fake_binary(tmp_path, "trivy", "echo '{\"SchemaVersion\":2,\"Results\":[]}'")

    monkeypatch.setenv("DRAG0N_SEMGREP_BIN", semgrep_bin)
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", trivy_bin)

    # monkeypatch Router.complete to return a valid verifier reply
    def fake_complete(self, role, messages, **kw):
        return '{"verdict":"true_positive","confidence":0.9,"reason":"test"}'
    monkeypatch.setattr(Router, "complete", fake_complete)
    # The model is reachable/credentialed for this test — stub the preflight so
    # this exercises the verify flow, not the credential gate (covered elsewhere).
    monkeypatch.setattr(Router, "check_model", lambda self, role="verifier": (True, "ok"))

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", str(repo), "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts"),
         "--verify", "--sarif", str(tmp_path / "out.sarif")],
    )
    assert result.exit_code == 0, result.output
    assert "verifier:" in result.output

    sarif = json.loads((tmp_path / "out.sarif").read_text())
    props = sarif["runs"][0]["properties"]
    assert "grype_db_built" in props
    assert "verifier_counts" in props
    assert props["verifier_verified_count"] == 1
    assert props["verifier_total_eligible"] == 1
    assert props["verifier_counts"]["true_positive"] == 1


def test_scan_verify_unreachable_model_skips_loudly(monkeypatch, tmp_path):
    """--verify with an unreachable offline verifier model must fail loud,
    never quietly exit 0 with every finding marked all-uncertain."""
    # trivy produces one HIGH finding (eligible for verification)
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        "json.dump({'SchemaVersion':2,'Results':[{'Class':'os-pkgs',"
        "'Vulnerabilities':[{'VulnerabilityID':'CVE-1','PkgName':'pkg',"
        "'InstalledVersion':'1.0','FixedVersion':'2.0','Severity':'HIGH',"
        "'CweIDs':['CWE-1']}]}]}, sys.stdout)\n"
    )
    trivy_bin.chmod(0o755)
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "ollama/nonexistent:7b")

    def boom(*a, **k):
        raise OSError("connection refused")

    with patch("drag0n_engine.cli.urllib.request.urlopen", side_effect=boom):
        runner = CliRunner()
        result = runner.invoke(
            main,
            ["scan", "image:alpine:3.10", "--scope", str(_write_scope(tmp_path)), "--db",
             str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts"),
             "--verify"],
        )
    assert result.exit_code != 0, result.output
    out = result.output
    assert "VERIFICATION SKIPPED" in out, out
    assert "No findings were LLM-verified" in out, out
    # Never a silent all-uncertain pass.
    assert "verifier unavailable" not in out, out


def test_scan_writes_findings_under_runner_run_dir(monkeypatch, tmp_path):
    """Post-merge (U1): findings + ledger go into the cyber-ops RUNNER's run dir
    (runs/<run_id>/), not drag0n_run_artifacts/, so the runner + dual-graph see
    them. The run root is isolated here via DRAG0N_RUNS_ROOT. Nothing leaks to CWD."""
    monkeypatch.chdir(tmp_path)
    runs_root = tmp_path / "runs"
    monkeypatch.setenv("DRAG0N_RUNS_ROOT", str(runs_root))
    trivy_bin = tmp_path / "trivy"
    trivy_bin.write_text(
        "#!/usr/bin/env python3\nimport json, sys\n"
        "json.dump({'SchemaVersion':2,'Results':[]}, sys.stdout)\n"
    )
    trivy_bin.chmod(0o755)
    grype_bin = tmp_path / "grype"
    grype_bin.write_text("#!/usr/bin/env python3\nimport json, sys\njson.dump({'matches':[]}, sys.stdout)\n")
    grype_bin.chmod(0o755)
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", str(trivy_bin))
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", str(grype_bin))

    scope = _write_scope(tmp_path)
    artifacts_base = tmp_path / "artifacts"
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["scan", "image:alpine:3.10", "--scope", str(scope), "--db",
         str(tmp_path / "run.db"), "--artifacts-dir", str(artifacts_base)],
    )
    assert result.exit_code == 0, result.output

    # Exactly one run_id subdir under the runner run root, with a findings/ dir.
    subdirs = [e for e in runs_root.iterdir() if e.is_dir()]
    assert len(subdirs) == 1, subdirs
    run_dir = subdirs[0]
    assert len(run_dir.name) == 12            # run_id is 12 hex chars
    assert (run_dir / "findings").is_dir()    # findings land in the runner's dir

    # Nothing written to the production CWD dir.
    assert not os.path.exists("drag0n_run_artifacts")


def test_scan_writes_into_existing_runner_run_dir(monkeypatch, tmp_path):
    """When --scope is a scope.json inside an existing runner run dir (next to
    state.json), the scan writes findings INTO that run — not an orphaned random
    runs/<hex> dir — so the runner's gates + dual-graph see them. (agy U1 blocker C.)"""
    monkeypatch.chdir(tmp_path)
    runs_root = tmp_path / "runs"
    monkeypatch.setenv("DRAG0N_RUNS_ROOT", str(runs_root))

    # Simulate `hackbots_runner init my-run` + a proxy audit log.
    run = runs_root / "my-run"
    (run / "findings").mkdir(parents=True)
    (run / "state.json").write_text('{"stage": "RECON"}')
    (run / "ledger.json").write_text(
        '{"domain": "x", "endpoints": {}, "params": {}, "secrets": {}, "sinks": {}}')
    (run / "audit.jsonl").write_text("")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = eval(input())\n")
    scope = run / "scope.json"
    scope.write_text(json.dumps({
        "target": str(repo), "owner_proof": "t", "in_scope": [str(repo)],
        "out_of_scope": [], "forbidden": ["none"], "rate_limit": "100 requests/second",
        "environment": "lab", "approved": True, "approved_by": "t",
        "approved_at": "2026-01-01T00:00:00Z", "cvss_version": "4.0",
        "scope_hash": "h", "repo_paths": [str(repo)],
    }))

    payload = json.dumps({"results": [{
        "check_id": "python.lang.security.audit.dangerous-eval-use",
        "path": str(repo / "app.py"), "start": {"line": 1},
        "extra": {"message": "Use of eval() detected", "severity": "ERROR"}}], "errors": []})
    monkeypatch.setenv("DRAG0N_SEMGREP_BIN", make_fake_binary(tmp_path, "semgrep", f"echo '{payload}'"))
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", make_fake_binary(
        tmp_path, "trivy", "echo '{\"SchemaVersion\":2,\"Results\":[]}'"))

    result = CliRunner().invoke(main, ["scan", str(repo), "--scope", str(scope),
        "--db", str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "artifacts")])
    assert result.exit_code == 0, result.output

    # Findings landed in the runner's run dir, not a fresh random one.
    assert list((run / "findings").glob("*.json")), "no findings written into the runner run dir"
    orphans = [d for d in runs_root.iterdir() if d.is_dir() and d.name != "my-run"]
    assert not orphans, f"orphaned random run dir(s) created: {orphans}"


def _verify_repo_and_scope(tmp_path, monkeypatch):
    """Shared setup: a scoped repo with a fake semgrep ERROR finding."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = eval(input())\n")
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: test\nauthorized: true\nauthorized_by: tester\n"
        "targets:\n  domains: [\"example.invalid\"]\n  ip_ranges: [\"127.0.0.1/32\"]\n"
        f"  repo_paths: [\"{repo}\"]\nlimits:\n  spend_cap_usd: 10.0\n"
    )
    payload = json.dumps({"results": [{
        "check_id": "python.lang.security.audit.dangerous-eval-use",
        "path": str(repo / "app.py"), "start": {"line": 1},
        "extra": {"message": "Use of eval() detected", "severity": "ERROR"}}],
        "errors": []})
    monkeypatch.setenv("DRAG0N_SEMGREP_BIN", make_fake_binary(tmp_path, "semgrep", f"echo '{payload}'"))
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", make_fake_binary(
        tmp_path, "trivy", "echo '{\"SchemaVersion\":2,\"Results\":[]}'"))
    return repo, scope


def test_scan_verify_skipped_when_model_unreachable(monkeypatch, tmp_path):
    """--verify must refuse (exit 2, loud) when the verifier model isn't
    reachable, instead of silently filing everything as uncertain."""
    from drag0n_engine.router import Router
    repo, scope = _verify_repo_and_scope(tmp_path, monkeypatch)
    monkeypatch.setattr(Router, "check_model",
                        lambda self, role="verifier": (False, "online model needs ANTHROPIC_API_KEY"))
    result = CliRunner().invoke(main, ["scan", str(repo), "--scope", str(scope),
        "--db", str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "a"),
        "--verify"])
    assert result.exit_code == 2, result.output
    assert "VERIFICATION SKIPPED" in result.output


def test_scan_verify_failed_when_all_errored(monkeypatch, tmp_path):
    """If the preflight passes but every verifier call errors, the scan must
    exit non-zero and say so — never a silent exit 0."""
    from drag0n_engine.router import Router
    repo, scope = _verify_repo_and_scope(tmp_path, monkeypatch)
    monkeypatch.setattr(Router, "check_model", lambda self, role="verifier": (True, "ok"))

    def boom(self, role, messages, **kw):
        raise ValueError("auth failed")
    monkeypatch.setattr(Router, "complete", boom)

    result = CliRunner().invoke(main, ["scan", str(repo), "--scope", str(scope),
        "--db", str(tmp_path / "run.db"), "--artifacts-dir", str(tmp_path / "a"),
        "--verify"])
    assert result.exit_code == 2, result.output
    assert "VERIFICATION FAILED" in result.output
    # findings are still stored despite the verification failure
    assert "stored 1 finding" in result.output


def test_doctor_runs_with_no_scope_and_expired_grype_db(tmp_path, monkeypatch):
    """Regression: `drag0n doctor` must work on a fresh install (no scope.yaml) even
    when the grype DB is expired. The expired-db branch used to reference an unbound
    `sc` and crash with UnboundLocalError — the first command a new user runs."""
    from drag0n_engine.adapters import grype, trivy, syft
    from drag0n_engine.adapters import httpx as _httpx, naabu as _naabu
    monkeypatch.setattr(grype, "is_available", lambda: True)
    monkeypatch.setattr(grype, "db_status",
                        lambda: {"valid": False, "built": "2020-01-01T00:00:00Z"})
    monkeypatch.setattr(trivy, "is_available", lambda: False)
    monkeypatch.setattr(syft, "is_available", lambda: False)
    monkeypatch.setattr(_httpx, "is_available", lambda: False)
    monkeypatch.setattr(_naabu, "is_available", lambda: False)

    runner = CliRunner()
    result = runner.invoke(main, ["doctor", "--scope", str(tmp_path / "nope.yaml")])
    assert result.exit_code == 0, result.output
    assert "Traceback" not in result.output          # no crash
    assert "db expired" in result.output
    assert "max age 5 days" in result.output          # default used when no scope
