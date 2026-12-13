"""Tests for the drag0n TUI engagement viewer.

The valuable logic lives in pure functions (discover_runs, render_run_detail),
tested hermetically. A headless textual pilot smoke-tests that the app mounts;
it skips when textual isn't installed."""
import json
import time

import pytest

from drag0n_engine.findings import Finding
from drag0n_engine.tui import discover_runs, render_run_detail


def _f(rule, file="/r/a.py", line=3, sev="high", title="os.system shell"):
    return Finding(
        title=title, target="/r", source_tool="semgrep",
        evidence={"type": "code", "rule": rule, "file": file, "line": line},
        severity=sev, confidence=0.9, status="candidate", run_id="x", description="d")


def _mk_run(runs, rid, findings, engagement=None):
    rd = runs / rid
    (rd / "findings").mkdir(parents=True)
    for i, f in enumerate(findings):
        (rd / "findings" / f"F{i}.json").write_text(
            json.dumps(f.to_runner_dict()), encoding="utf-8")
    if engagement:
        (rd / "scope.json").write_text(
            json.dumps({"engagement": engagement}), encoding="utf-8")
    return rd


def test_discover_runs_newest_first_with_counts(tmp_path):
    runs = tmp_path / "runs"
    _mk_run(runs, "older", [_f("drag0n-py-os-system")])
    time.sleep(0.02)
    _mk_run(runs, "newer", [_f("drag0n-py-os-system"), _f("drag0n-py-eval-exec")],
            engagement="YCTP")
    infos = discover_runs(str(runs))
    assert [i.run_id for i in infos] == ["newer", "older"]   # newest first
    assert infos[0].n_findings == 2 and infos[0].engagement == "YCTP"
    assert discover_runs(str(tmp_path / "nope")) == []        # missing dir -> []


def test_render_run_detail_groups_and_shows_real_locations(tmp_path):
    runs = tmp_path / "runs"
    rd = _mk_run(runs, "r", [_f("drag0n-py-os-system", "/r/a.py", 3),
                             _f("drag0n-py-os-system", "/r/b.py", 5)],
                 engagement="YCTP")
    out = render_run_detail(str(rd), run_id="r")
    assert "drag0n-py-os-system" in out and "×2" in out          # B3 grouping
    assert "/r/a.py:3" in out and "/r/b.py:5" in out             # B1 locations (via B8)
    assert "validated" in out                                    # honest framing


def test_render_run_detail_bad_dir_does_not_crash(tmp_path):
    out = render_run_detail(str(tmp_path / "does_not_exist"), run_id="x")
    assert isinstance(out, str)   # degrades to a message, never raises


def test_validated_count_uses_status_not_llm_verified(tmp_path):
    """U7 honesty: the 'validated' count is proof-gated status == 'validated',
    NOT model.verified (which also counts LLM-triaged candidates)."""
    runs = tmp_path / "runs"
    f = _f("drag0n-x")
    # evidence["verification"] is what increments model.verified — set it so the
    # pre-fix code (which showed model.verified) would print "validated: 1".
    f.evidence["verification"] = {"verdict": "true_positive"}   # still status=candidate
    _mk_run(runs, "r", [f])
    out = render_run_detail(str(runs / "r"), run_id="r")
    assert "validated: 0" in out   # status is candidate, so the honest count is 0


def test_render_escapes_markup_injection(tmp_path):
    """U7: a crafted path cannot inject live Rich markup (the \\[ bypass)."""
    from rich.markup import render as _render
    runs = tmp_path / "runs"
    _mk_run(runs, "r", [_f("drag0n-x", r"/r/\[red]INJ[/red].py", 1)])
    out = render_run_detail(str(runs / "r"), run_id="r")
    rendered = _render(out)                     # must not raise MarkupError
    # the injected tag renders as inert literal text, with no 'red' span over it
    assert r"\[red]INJ[/red].py" in rendered.plain
    assert not any("red" in str(s.style) for s in rendered.spans
                   if "INJ" in rendered.plain[s.start:s.end])


def test_discover_runs_survives_malformed_scope(tmp_path):
    """U7: a valid-but-non-object scope.json must not crash discovery."""
    runs = tmp_path / "runs"
    rd = _mk_run(runs, "r", [_f("drag0n-x")])
    (rd / "scope.json").write_text('["not", "an", "object"]', encoding="utf-8")
    infos = discover_runs(str(runs))            # must not raise
    assert len(infos) == 1 and infos[0].engagement == ""


def test_build_cmd_runs_drag0n_module_not_shell():
    """U7b: the command bar runs the drag0n CLI module directly (never a shell),
    so there is no shell injection — metacharacters are inert args."""
    import sys
    from drag0n_engine.tui import build_cmd
    assert build_cmd("scope check yctp.net") == [
        sys.executable, "-m", "drag0n_engine.cli", "scope", "check", "yctp.net"]
    cmd = build_cmd("doctor; rm -rf /")
    assert cmd[:3] == [sys.executable, "-m", "drag0n_engine.cli"]
    assert cmd[3] == "doctor;"               # one inert token, not shell-executed
    assert "rm" in cmd and "/" in cmd        # passed as literal args to drag0n


def test_build_cmd_rejects_unbalanced_quotes():
    """U7b: a line shlex can't parse (unbalanced quotes) raises ValueError with a
    clear message, so the command bar shows an error instead of crashing."""
    from drag0n_engine.tui import build_cmd
    with pytest.raises(ValueError, match="unbalanced quotes"):
        build_cmd('doctor "unterminated')


def test_tui_command_bar_handles_bad_quotes_without_crashing(tmp_path):
    """U7b: submitting a line with unbalanced quotes logs a '[bad command: ...]'
    error, leaves the input usable, and never spawns a subprocess or crashes."""
    pytest.importorskip("textual")
    import asyncio
    from drag0n_engine.tui import build_app

    runs = tmp_path / "runs"
    _mk_run(runs, "r1", [_f("drag0n-x")])
    app = build_app(str(runs))

    async def _drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            cmd_input = app.query_one("#cmd")
            app.set_focus(cmd_input)
            cmd_input.value = 'doctor "unterminated'
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            assert cmd_input.value == ""                    # input cleared, still usable
            text = "\n".join(str(s) for s in app.query_one("#output").lines)
            assert "bad command" in text                    # friendly error shown

    asyncio.run(_drive())


def test_tui_command_bar_present_and_runs(tmp_path):
    """U7b: the command bar + output log mount, and submitting a command runs it
    (via the drag0n module), clears the input, and streams output."""
    pytest.importorskip("textual")
    import asyncio
    from drag0n_engine.tui import build_app

    runs = tmp_path / "runs"
    _mk_run(runs, "r1", [_f("drag0n-x")])
    app = build_app(str(runs))

    async def _drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            cmd_input = app.query_one("#cmd")
            assert cmd_input is not None and app.query_one("#output") is not None
            app.set_focus(cmd_input)
            cmd_input.value = "--help"               # fast, exits 0
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            assert cmd_input.value == ""             # input cleared (handler fired)
            assert len(app.query_one("#output").lines) > 0      # output streamed

    asyncio.run(_drive())


def test_tui_app_mounts_headless(tmp_path):
    """Smoke: the textual app mounts, lists runs, and shows the first run's
    detail. Skips when textual isn't installed."""
    pytest.importorskip("textual")
    import asyncio
    from drag0n_engine.tui import build_app

    runs = tmp_path / "runs"
    _mk_run(runs, "r1", [_f("drag0n-py-os-system")], engagement="YCTP")
    app = build_app(str(runs))

    async def _drive():
        async with app.run_test() as pilot:
            await pilot.pause()
            # App mounts, the run table is populated, and the detail pane exists.
            assert app.query_one("#runs").row_count == 1
            assert app.query_one("#detail") is not None

    asyncio.run(_drive())
