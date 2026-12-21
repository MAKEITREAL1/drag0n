"""Regression: the findings summary table must not crash on (a) scanner text that
looks like rich markup, or (b) a severity with no style mapping (grype's
'negligible'/'unknown'), which produced an invalid '[]sev[/]' markup cell."""

import io

from rich.console import Console
from rich.markup import escape
from rich.table import Table


def _cell(style: str, text: str) -> str:
    """Mirror cli.py's severity-cell logic (the fixed form)."""
    t = escape(text)
    return f"[{style}]{t}[/]" if style else t


def test_severity_cell_without_style_does_not_crash():
    buf = io.StringIO()
    console = Console(file=buf, width=80)
    table = Table()
    table.add_column("severity")
    table.add_row(_cell("", "negligible"))   # empty style: before the fix -> "[]negligible[/]" crash
    table.add_row(_cell("red", "high"))       # styled path still works
    console.print(table)
    out = buf.getvalue()
    assert "negligible" in out and "high" in out


def test_table_renders_bracketed_finding_text_without_markup_error():
    buf = io.StringIO()
    console = Console(file=buf, width=100)
    table = Table()
    table.add_column("title")
    table.add_column("where")
    table.add_row(escape("CVE-2024-0001 in pkg [/] with [red]unclosed"),
                  escape("/opt/app/[weird]/file.js"))
    console.print(table)
    out = buf.getvalue()
    assert "CVE-2024-0001" in out and "weird" in out
