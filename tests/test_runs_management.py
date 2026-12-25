"""Run management — the findings DB is cumulative; these lock in pruning.

Covers the FindingStore delete/purge/summary methods and the `drag0n runs`
CLI group (list / rm / purge), including confirmation and --yes.
"""
import time

from click.testing import CliRunner

from drag0n_engine.cli import main
from drag0n_engine.findings import Finding, FindingStore


def _mk(fid, run_id, status="candidate"):
    ev = {"type": "dast-xss", "param": "q"}
    if status == "validated":
        ev = {"type": "dast-sqli", "poc": "x", "evidence_ids": ["e"]}
    return Finding(id=fid, title="t", target="https://uni-a.example/x", source_tool="dast",
                   cwe="CWE-79", severity="medium", confidence=0.5, status=status,
                   evidence=ev, created_at=time.time(), run_id=run_id)


def _seed(db):
    s = FindingStore(db)
    s.add(_mk("a1", "runA", "validated"))
    s.add(_mk("a2", "runA"))
    s.add(_mk("b1", "runB"))
    s.add(_mk("n1", None))          # unnamed run
    s.close()


def test_run_summary_groups_and_counts(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    s = FindingStore(db)
    try:
        summ = {r["run_id"]: r for r in s.run_summary()}
    finally:
        s.close()
    assert summ["runA"]["total"] == 2 and summ["runA"]["validated"] == 1
    assert summ["runB"]["total"] == 1
    assert summ["(unnamed)"]["total"] == 1


def test_delete_run_removes_only_that_run(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    s = FindingStore(db)
    try:
        removed = s.delete_run("runA")
        assert removed == 2
        assert s.count() == 2  # runB + unnamed remain
        assert s.delete_run("(unnamed)") == 1
        assert s.count() == 1
    finally:
        s.close()


def test_purge_all_clears(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    s = FindingStore(db)
    try:
        assert s.purge_all() == 4
        assert s.count() == 0
    finally:
        s.close()


def test_cli_runs_list(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    r = CliRunner().invoke(main, ["runs", "list", "--db", db])
    assert r.exit_code == 0
    assert "runA" in r.output and "runB" in r.output


def test_cli_runs_rm_requires_confirmation(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    # answer "n" to the prompt -> nothing removed
    r = CliRunner().invoke(main, ["runs", "rm", "runA", "--db", db], input="n\n")
    assert r.exit_code == 0 and "aborted" in r.output
    assert FindingStore(db).count() == 4


def test_cli_runs_rm_yes(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    r = CliRunner().invoke(main, ["runs", "rm", "runA", "--db", db, "--yes"])
    assert r.exit_code == 0 and "removed 2" in r.output
    assert FindingStore(db).count() == 2


def test_cli_runs_purge_yes(tmp_path):
    db = str(tmp_path / "d.db")
    _seed(db)
    r = CliRunner().invoke(main, ["runs", "purge", "--db", db, "--yes"])
    assert r.exit_code == 0 and "purged 4" in r.output
    assert FindingStore(db).count() == 0


def test_cli_runs_list_missing_db(tmp_path):
    r = CliRunner().invoke(main, ["runs", "list", "--db", str(tmp_path / "nope.db")])
    assert r.exit_code == 0 and "no findings DB" in r.output
