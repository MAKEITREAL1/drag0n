"""Tests for the proof capsule (U2a) — real executor, real local target.

No mocks for the network path: replay runs the real HttpExecutor against a local
ThreadingHTTPServer, so "the proof re-confirms" is proven, not asserted.
"""

from __future__ import annotations

import http.server
import socket
import threading

import pytest

from drag0n_engine.exploit.capsule import (
    CapsuleScopeError,
    build_capsule,
    capsule_integrity,
    is_replayable,
    replay_capsule,
    verify_capsule_integrity,
)
from drag0n_engine.exploit.executor import HttpExecutor

_FINDING = {
    "id": "abc123def456", "title": "Reflected marker", "target": "http://127.0.0.1/",
    "severity": "medium", "source_tool": "httpx", "cwe": "CWE-79",
    "description": "probe",
}
_RECEIPT = {"verdict": "confirmed", "mode": "active", "response_status": 200,
            "proof_summary": "GET / -> 200", "checked_at": "2026-12-08T00:00:00Z"}


def _server():
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_build_and_integrity_roundtrip():
    cap = build_capsule(_FINDING, {"method": "GET", "url": "http://127.0.0.1/"}, _RECEIPT,
                        drag0n_version="0.0.1", created_at="2026-12-08T00:00:00Z")
    assert verify_capsule_integrity(cap)
    assert cap["finding"]["id"] == "abc123def456"
    assert cap["verification_recipe"] == {"method": "GET", "url": "http://127.0.0.1/"}


def test_tamper_detected():
    cap = build_capsule(_FINDING, {"method": "GET", "url": "http://127.0.0.1/"}, _RECEIPT)
    cap["finding"]["severity"] = "critical"  # edit after build
    assert not verify_capsule_integrity(cap)
    assert cap["integrity_sha256"] != capsule_integrity(cap)


def test_replay_reconfirms_against_live_target():
    srv, port = _server()
    try:
        url = f"http://127.0.0.1:{port}/probe"
        cap = build_capsule(_FINDING, {"method": "GET", "url": url}, _RECEIPT)
        receipt = replay_capsule(cap, HttpExecutor(timeout=5), allowed_hosts=["127.0.0.1"])
        assert receipt is not None
        assert receipt["verdict"] == "confirmed"
        assert receipt["response_status"] == 200
    finally:
        srv.shutdown()


def test_replay_refuses_off_allowlist_host():
    cap = build_capsule(_FINDING, {"method": "GET", "url": "http://evil.example.com/"}, _RECEIPT)
    with pytest.raises(CapsuleScopeError):
        replay_capsule(cap, HttpExecutor(timeout=5), allowed_hosts=["127.0.0.1"])


def test_replay_refuses_when_no_allowlist():
    cap = build_capsule(_FINDING, {"method": "GET", "url": "http://127.0.0.1/"}, _RECEIPT)
    with pytest.raises(CapsuleScopeError):
        replay_capsule(cap, HttpExecutor(timeout=5), allowed_hosts=[])


def test_state_changing_recipe_not_replayable():
    cap = build_capsule(_FINDING, {"method": "POST", "url": "http://127.0.0.1/"}, _RECEIPT)
    assert is_replayable(cap) is False
    # Even if asked, a POST recipe is not auto-replayed.
    assert replay_capsule(cap, HttpExecutor(timeout=5), allowed_hosts=["127.0.0.1"]) is None


def test_replay_dead_target_is_inconclusive():
    port = _free_port()  # nothing listening
    cap = build_capsule(_FINDING, {"method": "GET", "url": f"http://127.0.0.1:{port}/"}, _RECEIPT)
    receipt = replay_capsule(cap, HttpExecutor(timeout=3), allowed_hosts=["127.0.0.1"])
    assert receipt is not None
    assert receipt["verdict"] == "inconclusive"
    assert receipt["response_status"] == 0
