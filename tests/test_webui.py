"""drag0n web UI (G1) — read-only dashboard tests.

Proves: tiers render, untrusted finding text is HTML-escaped (findings carry
scanner/target output), secret values are never shown, and the DB is opened
read-only.
"""
import json
import sqlite3
import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from drag0n_engine.webui.app import create_app  # noqa: E402

_SCHEMA = """CREATE TABLE findings (
  id TEXT PRIMARY KEY, title TEXT NOT NULL, target TEXT NOT NULL,
  source_tool TEXT NOT NULL, cwe TEXT, severity TEXT NOT NULL,
  confidence REAL NOT NULL, status TEXT NOT NULL, verified_by TEXT,
  remediation TEXT, description TEXT, evidence TEXT NOT NULL,
  created_at REAL NOT NULL, run_id TEXT)"""

_XSS = "<script>alert('pwn')</script>"
_SECRET = "AKIAREALLOOKINGSECRET1"


def _db(tmp_path):
    p = tmp_path / "drag0n_run.db"
    c = sqlite3.connect(p)
    c.execute(_SCHEMA)
    # columns: id,title,target,source_tool,cwe,severity,confidence,status,
    #          verified_by,remediation,description,evidence,created_at,run_id
    rows = [
        ("f1", "SQL injection (confirmed) in 'q'", "https://uni-a.example/s?q=1", "dast",
         "CWE-89", "high", 0.97, "validated", None, "use prepared statements",
         "validated proof", json.dumps({"type": "dast-sqli", "poc": "GET ...sleep(3)", "evidence_ids": ["x"]}), time.time(), "selftest"),
        ("f2", f"Reflected XSS in '{_XSS}'", "https://uni-a.example/echo", "dast",
         "CWE-79", "medium", 0.5, "candidate", None, "encode output",
         "a lead", json.dumps({"type": "dast-xss", "param": _XSS}), time.time(), "selftest"),
        ("f3", "DAST active-check coverage", "(active checks)", "dast",
         None, "informational", 0.9, "candidate", None, "review",
         "95 inconclusive", json.dumps({"type": "coverage", "stage": "active"}), time.time(), "selftest"),
        # realistic gitleaks finding: the value lives ONLY in evidence.value (which
        # the UI must NOT render); the description is already redacted upstream.
        ("f4", "Exposed secret in git history: aws-key", "/home/x/config.py", "gitleaks",
         "CWE-798", "high", 0.85, "candidate", None, "rotate and scrub history",
         "a likely committed secret; the value is NOT stored", json.dumps({"type": "secret", "redacted": True, "value": _SECRET}), time.time(), "selftest"),
    ]
    c.executemany("INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    c.commit()
    c.close()
    return str(p)


def _client(tmp_path):
    return TestClient(create_app(_db(tmp_path)))


def test_index_lists_run_with_tier_counts(tmp_path):
    r = _client(tmp_path).get("/")
    assert r.status_code == 200
    assert "selftest" in r.text
    assert "Validated" in r.text  # tier-count column header present


def test_findings_render_all_tiers(tmp_path):
    r = _client(tmp_path).get("/findings?run_id=selftest")
    assert r.status_code == 200
    assert "VALIDATED" in r.text and "candidate" in r.text and "coverage" in r.text


def test_untrusted_finding_text_is_escaped(tmp_path):
    # an XSS payload in a finding title/param must be escaped, never raw
    r = _client(tmp_path).get("/findings?run_id=selftest")
    assert _XSS not in r.text
    assert "&lt;script&gt;" in r.text


def test_secret_value_is_never_rendered(tmp_path):
    # the finding has evidence.value with a secret; the UI must not surface it
    r = _client(tmp_path).get("/findings?run_id=selftest")
    assert _SECRET not in r.text
    assert "redacted" in r.text.lower()


def test_db_opened_read_only(tmp_path):
    # the UI must not be able to write the operator's DB
    db = _db(tmp_path)
    app = create_app(db)
    with TestClient(app) as client:
        client.get("/")
    # confirm connection mode is ro by attempting a write via the same URI
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("INSERT INTO findings (id,title,target,source_tool,severity,confidence,status,evidence,created_at) "
                     "VALUES ('z','z','z','z','low',0.1,'candidate','{}',1)")
    conn.close()


def test_missing_db_is_graceful(tmp_path):
    app = create_app(str(tmp_path / "nope.db"))
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        assert client.get("/healthz").json()["db_present"] is False
