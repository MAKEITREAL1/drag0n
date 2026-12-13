"""drag0n TUI — a terminal engagement viewer.

A read-only, fully-offline terminal dashboard over the same ``runs/`` directory
Mission Control reads: pick a run on the left, see its honest severity summary and
grouped findings on the right. Reuses the exact report model (grouping + framing)
so the TUI never drifts from the Markdown/HTML reports.

textual is an OPTIONAL dependency; the ``drag0n tui`` command imports this module
lazily and tells the user to ``pip install textual`` if it is missing.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich.markup import escape as _esc

from .report.model import extract_model_from_run_dir, group_findings


@dataclass
class RunInfo:
    run_id: str
    path: str
    mtime: float
    n_findings: int
    engagement: str

    @property
    def when(self) -> str:
        try:
            return datetime.fromtimestamp(self.mtime).strftime("%Y-%m-%d %H:%M")
        except (OSError, OverflowError, ValueError):
            return "?"


def discover_runs(runs_dir: str) -> list[RunInfo]:
    """List run directories under ``runs_dir`` (newest first), with a lightweight
    finding count + engagement name — without building the full model for each.
    A run dir is one that holds a ``findings/`` directory. A broken run dir
    (unreadable, or a non-object scope.json) is skipped, never fatal."""
    base = Path(runs_dir)
    out: list[RunInfo] = []
    if not base.is_dir():
        return out
    try:
        entries = sorted(base.iterdir())
    except OSError:
        return out
    for d in entries:
        try:
            if not d.is_dir() or not (d / "findings").is_dir():
                continue
            n = len(list((d / "findings").glob("*.json")))
            engagement = ""
            sj = d / "scope.json"
            if sj.is_file():
                try:
                    parsed = json.loads(sj.read_text(encoding="utf-8"))
                    if isinstance(parsed, dict):
                        engagement = parsed.get("engagement", "") or ""
                except (ValueError, OSError):
                    pass
            out.append(RunInfo(run_id=d.name, path=str(d), mtime=d.stat().st_mtime,
                               n_findings=n, engagement=engagement))
        except OSError:
            continue   # unreadable run dir -> skip, don't crash the list
    out.sort(key=lambda r: r.mtime, reverse=True)
    return out


def render_run_detail(run_dir: str, *, run_id: Optional[str] = None) -> str:
    """Build the right-pane detail for one run as Rich markup: engagement, a
    severity summary, and grouped findings (same grouping as the reports). All
    model-derived text is escaped with rich.markup.escape so a crafted path or
    title can never inject live console markup."""
    try:
        model = extract_model_from_run_dir(run_dir, run_id=run_id)
    except Exception as exc:  # a malformed run dir must not crash the TUI
        return f"[red]Could not read run:[/red] {_esc(str(exc))}"

    # Honest count: only proof-gated status == "validated", NOT model.verified
    # (which also counts LLM-triaged / uncertain candidates).
    validated = sum(1 for r in model.findings if r.status == "validated")

    lines: list[str] = []
    if model.engagement:
        lines.append(f"[bold]Engagement:[/bold] {_esc(str(model.engagement))}")
    lines.append(f"[bold]Total findings:[/bold] {model.total}    "
                 f"[dim](validated: {validated})[/dim]")
    sev_colors = {"critical": "bright_red", "high": "red", "medium": "yellow",
                  "low": "cyan", "informational": "dim"}
    counts = "  ".join(
        f"[{sev_colors[s]}]{s.capitalize()}: {model.sev_counts.get(s, 0)}[/{sev_colors[s]}]"
        for s in ("critical", "high", "medium", "low", "informational")
    )
    lines.append(counts)
    lines.append("[dim]Severities are each tool's own rating; only 'validated' "
                 "findings have a reproducible proof.[/dim]")
    lines.append("")

    groups = group_findings(model.findings)
    if not groups:
        lines.append("[dim italic]No findings.[/dim italic]")
        return "\n".join(lines)

    for g in groups:
        r = g["primary"]
        color = sev_colors.get(r.severity, "white")
        label = r.rule_id if r.rule_id and r.rule_id != "—" else r.title
        count = f" [dim]×{g['count']}[/dim]" if g["count"] > 1 else ""
        lines.append(f"[{color}]\\[{_esc(str(r.severity))}][/{color}] "
                     f"[bold]{_esc(str(label))}[/bold]{count}")
        for loc, _fid in g["locations"][:12]:
            lines.append(f"    [dim]{_esc(str(loc))}[/dim]")
        if g["count"] > 12:
            lines.append(f"    [dim]… and {g['count'] - 12} more[/dim]")
    return "\n".join(lines)


def build_cmd(cmdline: str) -> list[str]:
    """Build the argv for a drag0n subcommand typed in the command bar. Runs the
    drag0n CLI module directly (never a shell), so there is NO shell injection:
    the input is shlex-split into plain args passed to drag0n and nothing else —
    `doctor; rm -rf /` becomes the inert args ['doctor;', 'rm', '-rf', '/'], which
    drag0n rejects as an unknown command. Raises ValueError on unbalanced quotes
    (e.g. `doctor "x`) so the caller can show an error instead of crashing."""
    import shlex
    import sys
    try:
        args = shlex.split(cmdline)
    except ValueError as exc:
        raise ValueError(f"unbalanced quotes: {exc}") from exc
    return [sys.executable, "-m", "drag0n_engine.cli", *args]


def build_app(runs_dir: str = "runs"):
    """Build (but do not run) the TUI App. Imports textual lazily so core drag0n
    doesn't require it; raises SystemExit with install guidance if it's missing.
    Separated from run_tui so the app can be driven headless in tests."""
    try:
        from textual import work
        from textual.app import App, ComposeResult
        from textual.binding import Binding
        from textual.containers import Horizontal, VerticalScroll
        from textual.widgets import DataTable, Footer, Header, Input, RichLog, Static
    except ModuleNotFoundError:
        raise SystemExit(
            "The drag0n TUI needs textual. Install it with:\n"
            "    pip install textual\n"
        )

    class Drag0nTUI(App):
        TITLE = "drag0n — engagement viewer"
        CSS = """
        #main { height: 1fr; }
        #runs { width: 42; border-right: solid $primary; }
        #detail { padding: 0 1; }
        #output { height: 10; border-top: solid $primary; background: $surface; }
        #cmd { border: solid $primary; }
        """
        BINDINGS = [
            Binding("q", "quit", "Quit"),
            Binding("r", "refresh", "Refresh"),
        ]

        def __init__(self, runs_dir: str):
            super().__init__()
            self._runs_dir = runs_dir
            self._runs: list[RunInfo] = []

        def compose(self) -> ComposeResult:
            yield Header()
            with Horizontal(id="main"):
                yield DataTable(id="runs", cursor_type="row")
                with VerticalScroll():
                    yield Static("Select a run.", id="detail")
            yield RichLog(id="output", markup=False, highlight=False, max_lines=1000)
            yield Input(id="cmd", placeholder=(
                "drag0n command (e.g. doctor · scope check example.com · "
                "report --run-dir runs/<id> --lang ar --html out.html) — Enter to run"))
            yield Footer()

        def on_mount(self) -> None:
            table = self.query_one("#runs", DataTable)
            table.add_columns("Run", "When", "Findings")
            self._load()

        def _load(self) -> None:
            table = self.query_one("#runs", DataTable)
            table.clear()
            self._runs = discover_runs(self._runs_dir)
            for r in self._runs:
                table.add_row(r.run_id[:12], r.when, str(r.n_findings))
            detail = self.query_one("#detail", Static)
            if self._runs:
                detail.update(render_run_detail(self._runs[0].path,
                                                run_id=self._runs[0].run_id))
            else:
                detail.update(f"[dim]No runs found under {_esc(str(self._runs_dir))}/[/dim]")

        def on_data_table_row_highlighted(self, event) -> None:
            if 0 <= event.cursor_row < len(self._runs):
                r = self._runs[event.cursor_row]
                self.query_one("#detail", Static).update(
                    render_run_detail(r.path, run_id=r.run_id))

        def action_refresh(self) -> None:
            self._load()

        def on_input_submitted(self, event) -> None:
            cmd = (event.value or "").strip()
            event.input.value = ""
            if cmd:
                self._run_command(cmd)

        @work(exclusive=True)
        async def _run_command(self, cmdline: str) -> None:
            """Run a drag0n subcommand as a subprocess (never a shell), streaming
            its output into the log, then refresh the run list. stdin is closed, so
            a command that would prompt for a gate approval cannot be approved from
            here — it fails closed rather than hanging; drive gates in Mission
            Control instead."""
            import asyncio
            log = self.query_one("#output", RichLog)
            log.write(f"$ drag0n {cmdline}")
            try:
                argv = build_cmd(cmdline)
            except ValueError as exc:            # unbalanced quotes, etc.
                log.write(f"[bad command: {exc}]")
                return
            try:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                    stdin=asyncio.subprocess.DEVNULL,
                )
            except OSError as exc:
                log.write(f"[could not start: {exc}]")
                return
            assert proc.stdout is not None
            try:
                async for raw in proc.stdout:
                    log.write(raw.decode("utf-8", "replace").rstrip("\n"))
                rc = await proc.wait()
                log.write(f"[exit {rc}]")
            finally:
                # If this worker is cancelled (a new command under exclusive=True,
                # or the app exiting) while the child is still running, kill it so
                # a long scan is never orphaned. asyncio's child watcher reaps it.
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
            self._load()   # a scan/report may have produced a new run

    return Drag0nTUI(runs_dir)


def run_tui(runs_dir: str = "runs") -> None:
    """Launch the TUI. Imports textual lazily so core drag0n doesn't require it."""
    build_app(runs_dir).run()
