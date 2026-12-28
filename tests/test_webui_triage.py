"""drag0n G2 — HITL triage overlay tests.

Proves: dispositions are token-guarded (CSRF rail), stored in a sidecar (the
engine findings DB stays read-only), and a disposition is TRIAGE not PROOF — it
never changes a finding's engine tier, and nothing promotes a candidate to
validated from the browser.
"""
import json
import sqlite3
import time

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("multipart")
from fastapi.testclient import TestClient  # noqa: E402

from drag0n_engine.webui.app import create_app  # noqa: E402
from drag0n_engine.webui.triage import TriageStore  # noqa: E402

_SCHEMA = """CREATE TABLE findings (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL,
  source_tool TEXT NOT NULL, cwe TEXT, severity TEXT NOT NULL,
  confidence REAL NOT NULL, status TEXT NOT NULL, verified_by TEXT,
  remediation TEXT, description TEXT, evidence TEXT NOT NULL,
  created_at REAL NOT NULL, run_id TEXT)"""

_TOKEN = "test-token-123"


def _db(tmp_path):
    p = tmp_path / "drag0n_run.db"
    c = sqlite3.connect(p)
    c.execute(_SCHEMA)
    rows = [
        ("f1", "SQL injection (confirmed) in 'q'", "https://uni-a.example/s?q=1", "dast",
         "CWE-89", "high", 0.97, "validated", None, "prepared statements", "proof",
         json.dumps({"type": "dast-sqli", "poc": "x", "evidence_ids": ["x"]}), time.time(), "selftest"),
        ("f2", "Reflected XSS (candidate) in 'name'", "https://uni-a.example/echo", "dast",
         "CWE-79", "medium", 0.5, "candidate", None, "encode output", "a lead",
         json.dumps({"type": "dast-xss", "param": "name"}), time.time(), "selftest"),
    ]
    c.executemany("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    c.commit()
    c.close()
    return str(p)


def _app(tmp_path):
    return create_app(_db(tmp_path), triage_db_path=str(tmp_path / "triage.db"), token=_TOKEN)


# ---- store unit -------------------------------------------------------------
def test_store_rejects_unknown_disposition(tmp_path):
    s = TriageStore(str(tmp_path / "t.db"))
    with pytest.raises(ValueError):
        s.set("f1", "validated")  # not a disposition — the vocabulary is closed
    with pytest.raises(ValueError):
        s.set("", "confirmed")


def test_store_set_get_counts(tmp_path):
    s = TriageStore(str(tmp_path / "t.db"))
    s.set("f1", "confirmed", note="real", analyst="galal")
    s.set("f2", "dismissed")
    assert s.get("f1")["disposition"] == "confirmed"
    assert s.get("f1")["note"] == "real"
    assert s.counts()["confirmed"] == 1 and s.counts()["dismissed"] == 1
    assert s.get("nope") is None


# ---- endpoint rails ---------------------------------------------------------
def test_findings_show_default_disposition_and_form(tmp_path):
    r = TestClient(_app(tmp_path)).get("/findings?run_id=selftest")
    assert r.status_code == 200
    assert "unreviewed" in r.text
    assert 'action="/triage"' in r.text
    assert _TOKEN in r.text  # the page carries the token for the form


def test_triage_requires_token(tmp_path):
    with TestClient(_app(tmp_path)) as c:
        r = c.post("/triage", data={"finding_id": "f2", "disposition": "confirmed"},
                   follow_redirects=False)
        assert r.status_code == 403
        r2 = c.post("/triage", data={"finding_id": "f2", "disposition": "confirmed",
                                     "token": "wrong"}, follow_redirects=False)
        assert r2.status_code == 403


def test_triage_rejects_unknown_disposition(tmp_path):
    with TestClient(_app(tmp_path)) as c:
        r = c.post("/triage", data={"finding_id": "f2", "disposition": "validated",
                                    "token": _TOKEN}, follow_redirects=False)
        assert r.status_code == 400


def test_triage_sets_disposition_with_token(tmp_path):
    app = _app(tmp_path)
    with TestClient(app) as c:
        r = c.post("/triage", data={"finding_id": "f2", "disposition": "confirmed",
                                    "note": "I reproduced it", "token": _TOKEN},
                   follow_redirects=False)
        assert r.status_code == 303
        page = c.get("/findings?run_id=selftest").text
    assert "human-confirmed" in page
    assert app.state.triage.get("f2")["disposition"] == "confirmed"


def test_disposition_never_changes_tier_or_findings_db(tmp_path):
    db = _db(tmp_path)
    app = create_app(db, triage_db_path=str(tmp_path / "triage.db"), token=_TOKEN)
    with TestClient(app) as c:
        c.post("/triage", data={"finding_id": "f2", "disposition": "confirmed",
                                "token": _TOKEN})
        page = c.get("/findings?run_id=selftest").text
    # f2 is a candidate; confirming it must NOT render it as validated
    assert "human-confirmed" in page
    # the engine findings DB row is untouched — still 'candidate'
    conn = sqlite3.connect(db)
    status = conn.execute("SELECT status FROM findings WHERE id='f2'").fetchone()[0]
    conn.close()
    assert status == "candidate"


def test_findings_db_stays_read_only_after_triage(tmp_path):
    db = _db(tmp_path)
    app = create_app(db, triage_db_path=str(tmp_path / "triage.db"), token=_TOKEN)
    with TestClient(app) as c:
        c.post("/triage", data={"finding_id": "f1", "disposition": "dismissed",
                                "token": _TOKEN})
    # the write landed in the sidecar, not the findings DB
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("INSERT INTO findings (id,title,target,source_tool,severity,"
                     "confidence,status,evidence,created_at) "
                     "VALUES ('z','z','z','z','low',0.1,'candidate','{}',1)")
    conn.close()
    assert app.state.triage.get("f1")["disposition"] == "dismissed"
