"""GATE-3 report metrics are computed from run artifacts, not a placeholder."""
import datetime
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import hackbots_runner as runner  # noqa: E402


def _iso(t0, secs):
    return (t0 + datetime.timedelta(seconds=secs)).isoformat(timespec="seconds")


def _build_run(root: Path) -> None:
    run = root / "r1"
    (run / "findings").mkdir(parents=True)
    findings = [
        {"id": "a", "title": "x", "status": "validated", "severity": "high",
         "class": "SQLi", "evidence": ["e1"], "poc": "p", "description": "d"},
        {"id": "b", "title": "y", "status": "killed", "severity": "low",
         "class": "x", "evidence": [], "description": "d", "killed_reason": "fp"},
        {"id": "c", "title": "z", "status": "downgraded", "severity": "low",
         "class": "x", "evidence": [], "description": "d"},
        {"id": "e", "title": "w", "status": "candidate", "severity": "medium",
         "class": "x", "evidence": [], "description": "d"},
    ]
    for f in findings:
        (run / "findings" / f"{f['id']}.json").write_text(json.dumps(f))
    (run / "state.json").write_text(json.dumps(
        {"stage": "REPORT", "usage": {"requests": 42, "tokens": 13000, "wall_seconds": 87}}))
    (run / "scope.json").write_text(json.dumps({"target": "t", "in_scope": ["t"]}))
    (run / "manifest.json").write_text("{}")
    # Includes non-object JSON lines (null, []) that must be skipped, not crash.
    audit = [{"scope_check": "allow"}, {"scope_check": "allow"},
             {"scope_check": "deny"}, {"scope_check": "allow"}, {"scope_check": "deny"}]
    (run / "audit.jsonl").write_text(
        "\n".join([json.dumps(a) for a in audit] + ["null", "[]", "123"]))
    t0 = datetime.datetime(2026, 12, 11, 16, 0, 0, tzinfo=datetime.timezone.utc)
    evs = [{"ts": _iso(t0, s), "type": "stage.enter", "stage": st}
           for s, st in [(0, "RECON"), (30, "HUNT"), (75, "REPORT")]]
    # A later non-stage event bounds the final stage (REPORT -> 100-75 = 25s).
    evs.append({"ts": _iso(t0, 100), "type": "timeline.generated"})
    # A bad-ts stage.enter must be skipped, never fabricate a duration.
    evs.append({"ts": "not-a-timestamp", "type": "stage.enter", "stage": "GHOST"})
    lines = [json.dumps(e) for e in evs] + ["[]", "not json at all"]
    (run / "events.jsonl").write_text("\n".join(lines))
    (run / "timeline.mmd").write_text("graph TD")


def test_gate3_metrics_are_computed_not_placeholder(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path)
    _build_run(tmp_path)
    runner.cmd_report(type("A", (), {"run": "r1", "print": False})())
    report = (tmp_path / "r1" / "report.md").read_text(encoding="utf-8")

    # The old placeholder instruction is gone.
    assert "fill from run artifacts" not in report
    # Real, computed metrics are present.
    assert "Validator kills: 1   Downgraded: 1" in report
    assert "Proxied requests: 5 (scope-blocked: 2)" in report
    assert "Budget usage: 42 requests, 13000 tokens, 87s wall" in report
    assert "RECON 30s" in report and "HUNT 45s" in report
    # Final stage bounded by the latest event (25s), NOT now() -> stable on re-run.
    assert "REPORT 25s" in report
    # Bad-ts stage.enter skipped; non-object JSON lines don't crash or inflate counts.
    assert "GHOST" not in report
    assert "Proxied requests: 5 (scope-blocked: 2)" in report   # null/[]/123 skipped
    # Untracked metrics are omitted, not fabricated.
    assert "planted" not in report.lower()
    assert "convergence" not in report.lower()


def test_gate3_metrics_survive_missing_artifacts(tmp_path, monkeypatch):
    """No audit.jsonl / events.jsonl -> zeros, never a crash."""
    monkeypatch.setattr(runner, "RUNS_ROOT", tmp_path)
    run = tmp_path / "r2"
    (run / "findings").mkdir(parents=True)
    (run / "state.json").write_text(json.dumps({"stage": "REPORT"}))
    (run / "scope.json").write_text("{}")
    (run / "manifest.json").write_text("{}")
    (run / "timeline.mmd").write_text("graph TD")
    runner.cmd_report(type("A", (), {"run": "r2", "print": False})())
    report = (run / "report.md").read_text(encoding="utf-8")
    assert "Proxied requests: 0 (scope-blocked: 0)" in report
    assert "fill from run artifacts" not in report
