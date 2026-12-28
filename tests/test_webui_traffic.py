"""drag0n G2 — live scope-proxy traffic view tests.

Proves: the audit tail classifies allow/deny/throttle/error correctly, untrusted
log fields are escaped, the audit path is fixed at launch (no query-param file
read — an LFI guard), masked headers are never rendered, and the kill-switch
banner shows.
"""
import json

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from drag0n_engine.webui.app import (create_app, _classify_traffic,  # noqa: E402
                                     _read_audit_tail)


def _audit(tmp_path, entries, name="audit.jsonl"):
    p = tmp_path / name
    with open(p, "w", encoding="utf-8") as f:
        for e in entries:
            f.write((e if isinstance(e, str) else json.dumps(e)) + "\n")
    return str(p)


_LINES = [
    {"ts": "2026-12-28T18:54:01+00:00", "evidence_id": "ev-1", "method": "CONNECT",
     "url": "uni-a.example:443", "host": "uni-a.example", "scope_check": "allow",
     "scope_reason": "in_scope", "status": 200, "kill_active": False},
    {"ts": "2026-12-28T18:54:02+00:00", "evidence_id": "ev-2", "method": "GET",
     "url": "https://evil.example/x", "host": "evil.example", "scope_check": "deny",
     "scope_reason": "out of scope", "status": 403, "kill_active": False},
    {"ts": "2026-12-28T18:54:03+00:00", "evidence_id": "ev-3", "method": "GET",
     "url": "https://uni-a.example/y", "host": "uni-a.example", "scope_check": "deny",
     "scope_reason": "rate limit", "status": 429, "kill_active": False},
    {"ts": "2026-12-28T18:54:04+00:00", "evidence_id": "ev-4", "method": "GET",
     "url": "https://uni-a.example/z", "host": "uni-a.example", "scope_check": "error",
     "scope_reason": "upstream failed", "status": 502, "kill_active": False},
    "this is not json — must be skipped",
]


def _client(tmp_path, lines=_LINES, **kw):
    ap = _audit(tmp_path, lines)
    return TestClient(create_app(str(tmp_path / "drag0n_run.db"), audit_path=ap, **kw))


# ---- classification unit -----------------------------------------------------
def test_classify_covers_all_four_classes():
    assert _classify_traffic({"scope_check": "allow"}) == "allowed"
    assert _classify_traffic({"scope_check": "deny", "status": 403}) == "blocked"
    assert _classify_traffic({"scope_check": "deny", "status": 429}) == "throttled"
    assert _classify_traffic({"scope_check": "deny", "scope_reason": "rate limit"}) == "throttled"
    assert _classify_traffic({"scope_check": "error"}) == "error"


def test_read_audit_tail_skips_malformed_and_reports_unconfigured(tmp_path):
    assert _read_audit_tail(None) is None             # not configured
    assert _read_audit_tail(str(tmp_path / "nope.jsonl")) == []  # missing
    rows = _read_audit_tail(_audit(tmp_path, _LINES))
    assert len(rows) == 4                              # the junk line skipped


# ---- page rails --------------------------------------------------------------
def test_traffic_unconfigured_is_graceful(tmp_path):
    c = TestClient(create_app(str(tmp_path / "drag0n_run.db")))  # no audit_path
    r = c.get("/traffic")
    assert r.status_code == 200 and "No audit log configured" in r.text


def test_traffic_renders_counts_and_classes(tmp_path):
    r = _client(tmp_path).get("/traffic")
    assert r.status_code == 200
    assert "allowed: 1" in r.text and "blocked (out of scope): 1" in r.text
    assert "throttled: 1" in r.text and "error: 1" in r.text
    assert 'http-equiv="refresh"' in r.text   # live auto-refresh


def test_traffic_escapes_untrusted_log_fields(tmp_path):
    lines = [{"ts": "2026-12-28T18:54:01+00:00", "method": "GET",
              "url": "https://x/<script>alert(1)</script>", "host": "h",
              "scope_check": "deny", "scope_reason": "<b>nope</b>", "status": 403,
              "kill_active": False}]
    r = _client(tmp_path, lines).get("/traffic")
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text


def test_traffic_does_not_render_masked_headers(tmp_path):
    lines = [{"ts": "2026-12-28T18:54:01+00:00", "method": "GET", "url": "https://x/a",
              "host": "x", "scope_check": "allow", "scope_reason": "ok", "status": 200,
              "kill_active": False, "cookie": "SECRETCOOKIEVALUE",
              "authorization": "Bearer SECRETTOKEN"}]
    r = _client(tmp_path, lines).get("/traffic")
    assert "SECRETCOOKIEVALUE" not in r.text and "SECRETTOKEN" not in r.text


def test_traffic_path_is_fixed_not_query_param(tmp_path):
    # LFI guard: a crafted ?path= must NOT cause an arbitrary file read
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRETFILECONTENT")
    r = _client(tmp_path).get(f"/traffic?path={secret}")
    assert r.status_code == 200
    assert "TOPSECRETFILECONTENT" not in r.text   # the query path was ignored


def test_traffic_kill_switch_banner(tmp_path):
    lines = [{"ts": "2026-12-28T18:54:01+00:00", "method": "GET", "url": "https://x/a",
              "host": "x", "scope_check": "deny", "scope_reason": "kill_switch_active",
              "status": 403, "kill_active": True}]
    r = _client(tmp_path, lines).get("/traffic")
    assert "kill switch is active" in r.text.lower()


def test_traffic_json_shape(tmp_path):
    j = _client(tmp_path).get("/traffic.json").json()
    assert j["configured"] is True and j["count"] == 4
    decisions = [e["decision"] for e in j["entries"]]
    assert decisions == ["allowed", "blocked", "throttled", "error"]


def test_traffic_json_unconfigured(tmp_path):
    c = TestClient(create_app(str(tmp_path / "drag0n_run.db")))
    j = c.get("/traffic.json").json()
    assert j["configured"] is False and j["entries"] == []
