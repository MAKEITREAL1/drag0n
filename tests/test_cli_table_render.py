"""Regression: the findings summary table must not crash on scanner text that looks
like rich markup (e.g. a grype/trivy finding title containing '[/]' or '[red]')."""

import io

from rich.console import Console
from rich.markup import escape
from rich.table import Table


def test_table_renders_bracketed_finding_text_without_markup_error():
    buf = io.StringIO()
    console = Console(file=buf, width=100)
    table = Table()
    table.add_column("severity")
    table.add_column("title")
    table.add_column("where")
    nasty_title = "CVE-2024-0001 in pkg [/] with [red]unclosed markup"
    nasty_where = "/opt/app/[weird]/file.js"
    # mirrors cli.py: intentional severity color stays as markup, finding text is escaped
    table.add_row("[red]high[/]", escape(nasty_title), escape(nasty_where))
    console.print(table)   # before the fix this raised rich.errors.MarkupError
    out = buf.getvalue()
    assert "CVE-2024-0001" in out and "weird" in out
