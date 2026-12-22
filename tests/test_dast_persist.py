"""DAST findings must persist (db + run-dir) like `scan`, not vanish to console.

Before this, `_execute_dast` only printed — DAST results could not be stored,
reported, or correlated. Now the `dast` command writes them into the shared
FindingStore + run-dir so `drag0n report` / SARIF work on them.
"""

from click.testing import CliRunner

import drag0n_engine.cli as cli
from drag0n_engine.findings import Finding, FindingStore


class _Res:
    def __init__(self, findings):
        self.findings = list(findings)
        self.inconclusive = self.skipped_state_changing = self.auth_required = 0
        self.capped = False


def _scope(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("engagement: t\nauthorized: true\nauthorized_by: t\n"
                 "targets:\n  domains:\n    - localhost\n")
    return p


def test_dast_persists_findings_to_db_and_run_dir(tmp_path, monkeypatch):
    finding = Finding(
        title="SQL injection — UNION (confirmed) in 'department'",
        target="http://localhost:4444/api/v1/progress/super-admin",
        source_tool="dast",
        evidence={"type": "dast-sqli-union", "poc": "?department=1 UNION SELECT 'm'-- -",
                  "evidence_ids": ["ev-union-1"]},
        cwe="89", severity="high", confidence=0.95, status="validated",
    )
    monkeypatch.setattr(cli, "_execute_dast", lambda *a, **k: _Res([finding]))

    db = tmp_path / "d.db"
    rd = tmp_path / "run1"
    result = CliRunner().invoke(cli.main, [
        "dast", "http://localhost:4444",
        "--scope", str(_scope(tmp_path)),
        "--db", str(db), "--run-dir", str(rd),
    ])
    assert result.exit_code == 0, result.output

    # persisted to the db...
    store = FindingStore(str(db), run_dir=rd)
    try:
        titles = [f.title for f in store.all()]
    finally:
        store.close()
    assert any("UNION" in t for t in titles), titles
    # ...and the run-dir exists for `drag0n report`
    assert (rd / "findings").is_dir()
    assert "stored 1 finding" in result.output


def test_dast_default_run_dir_when_unspecified(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)   # so runs/ lands under tmp
    monkeypatch.setattr(cli, "_execute_dast", lambda *a, **k: _Res([]))
    result = CliRunner().invoke(cli.main, [
        "dast", "http://localhost:4444", "--scope", str(_scope(tmp_path)),
    ])
    assert result.exit_code == 0, result.output
    assert "run_id=dast-" in result.output   # auto-generated run id
