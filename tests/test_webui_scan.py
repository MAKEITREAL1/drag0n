"""drag0n G2 slice 3 — scan endpoints (token, confirm, scope gate, opt-in spawn)."""
import sqlite3

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("multipart")
from fastapi.testclient import TestClient  # noqa: E402

from drag0n_engine.webui.app import create_app  # noqa: E402

_TOKEN = "scan-token"
_VALID_SCOPE = """engagement: "test"
authorized: true
authorized_by: "owner"
authorized_date: "2026-12-30"
targets:
  domains: ["localhost"]
  ip_ranges: ["127.0.0.1/32"]
limits:
  rate_limit_per_host: 50
"""


def _scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(_VALID_SCOPE)
    return str(p)


def _db(tmp_path):
    p = tmp_path / "drag0n_run.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE findings (id TEXT PRIMARY KEY, title TEXT, target TEXT, "
              "source_tool TEXT, cwe TEXT, severity TEXT, confidence REAL, status TEXT, "
              "verified_by TEXT, remediation TEXT, description TEXT, evidence TEXT, "
              "created_at REAL, run_id TEXT)")
    c.commit(); c.close()
    return str(p)


def _app(tmp_path, *, enable=False, spawn=None):
    app = create_app(_db(tmp_path), triage_db_path=str(tmp_path / "t.db"), token=_TOKEN,
                     scope_path=_scope(tmp_path), enable_scan_launch=enable)
    app.state.launcher.workdir = str(tmp_path)
    if spawn is not None:
        app.state.launcher._spawn = spawn
    return app


class _FakeProc:
    def poll(self):
        return None   # stays running


def test_scan_form_shows_off_by_default(tmp_path):
    r = TestClient(_app(tmp_path)).get("/scan")
    assert r.status_code == 200
    assert "Launching is <b>off</b>" in r.text and 'action="/scan"' in r.text


def test_scan_requires_token(tmp_path):
    with TestClient(_app(tmp_path)) as c:
        r = c.post("/scan", data={"target": "http://127.0.0.1:5000", "confirm": "yes"},
                   follow_redirects=False)
        assert r.status_code == 403


def test_scan_requires_confirm_box(tmp_path):
    with TestClient(_app(tmp_path)) as c:
        r = c.post("/scan", data={"target": "http://127.0.0.1:5000", "token": _TOKEN})
        assert "authorization box" in r.text


def test_scan_refuses_out_of_scope(tmp_path):
    with TestClient(_app(tmp_path)) as c:
        r = c.post("/scan", data={"target": "http://evil.example/x", "confirm": "yes",
                                  "token": _TOKEN})
        assert "Refused" in r.text


def test_scan_refuses_injection_shaped_target(tmp_path):
    with TestClient(_app(tmp_path)) as c:
        r = c.post("/scan", data={"target": "http://x ; rm -rf /", "confirm": "yes",
                                  "token": _TOKEN})
        assert "Refused" in r.text


def test_scan_disabled_shows_vetted_command_no_spawn(tmp_path):
    spawned = []
    app = _app(tmp_path, enable=False, spawn=lambda *a: spawned.append(a) or _FakeProc())
    with TestClient(app) as c:
        r = c.post("/scan", data={"target": "http://127.0.0.1:5000", "confirm": "yes",
                                  "token": _TOKEN})
    assert "in scope" in r.text.lower()
    assert "drag0n_engine.cli" in r.text and "dast" in r.text   # the vetted command
    assert spawned == []                                        # nothing was launched


def test_scan_enabled_spawns_and_redirects_to_job(tmp_path):
    spawned = []

    def spawn(argv, log_path, cwd):
        spawned.append(argv)
        return _FakeProc()

    app = _app(tmp_path, enable=True, spawn=spawn)
    with TestClient(app) as c:
        r = c.post("/scan", data={"target": "http://127.0.0.1:5000", "confirm": "yes",
                                  "token": _TOKEN}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/scan/")
        job_page = c.get(r.headers["location"]).text
    assert len(spawned) == 1 and spawned[0][3] == "dast"
    assert "running" in job_page and "127.0.0.1" in job_page
