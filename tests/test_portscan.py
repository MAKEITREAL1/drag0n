"""portscan adapter — native SOCKS5 connect scan. Loopback only, no network."""
from __future__ import annotations

import contextlib
import json
import socket
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from drag0n_engine.adapters import portscan
from drag0n_engine.scope import ScopeError

ROOT = Path(__file__).resolve().parent.parent
SHIM = ROOT / "tools" / "socks5_scope_proxy.py"

# The `scope` fixture (conftest) admits 127.0.0.1 (ip_ranges) and example.invalid /
# localhost (domains); evil.invalid is out of scope.


def _free_port():
    with contextlib.closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---- unit: findings come only from "open", via an injected probe ----

def test_only_open_ports_become_findings(scope):
    states = {80: "open", 443: "open", 22: "closed", 8080: "filtered", 25: "denied"}
    findings = portscan.run(
        "127.0.0.1", scope, ports=list(states),
        probe=lambda proxy, host, port, timeout: states[port],
    )
    open_ports = sorted(f.evidence["port"] for f in findings)
    assert open_ports == [80, 443]
    f = next(f for f in findings if f.evidence["port"] == 443)
    assert f.source_tool == "portscan" and f.status == "candidate"
    assert f.evidence["state"] == "open" and f.evidence["via"] == "scope-proxy"
    assert f.title == "Open port 443/tcp on 127.0.0.1"


def test_dedupe_by_ip_discloses_aliases(scope, monkeypatch):
    """Two in-scope hosts sharing one IP are scanned once; the second is
    disclosed as an alias (same ports), never silently dropped."""
    monkeypatch.setattr(portscan, "_resolve_ip", lambda host: "203.0.113.7")
    seen: dict = {}
    probe = lambda proxy, host, port, timeout: "open" if port == 443 else "closed"

    first = portscan.run("127.0.0.1", scope, ports=[443, 22],
                         probe=probe, seen_ips=seen)
    assert sorted(f.evidence["port"] for f in first) == [443]
    assert first[0].evidence["ip"] == "203.0.113.7"

    # a different in-scope host on the same IP: disclosed, not re-scanned
    second = portscan.run("localhost", scope, ports=[443, 22],
                          probe=probe, seen_ips=seen)
    assert len(second) == 1
    ev = second[0].evidence
    assert ev["type"] == "host-alias" and ev["ip"] == "203.0.113.7"
    assert ev["same_as"] == "127.0.0.1" and ev["open_ports"] == [443]


def test_out_of_scope_raises(scope):
    with pytest.raises(ScopeError):
        portscan.run("evil.invalid", scope, ports=[80],
                     probe=lambda *a, **k: "open")


def test_missing_proxy_fails_loud(scope, monkeypatch):
    """No injected probe + no DRAG0N_SOCKS5_PROXY = RuntimeError, never []."""
    monkeypatch.delenv("DRAG0N_SOCKS5_PROXY", raising=False)
    with pytest.raises(RuntimeError):
        portscan.run("127.0.0.1", scope, ports=[80])


# ---- end-to-end: real scan through the real shim against a real listener ----

class _Accept(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _AcceptH(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.recv(16)
        except OSError:
            pass


def _wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        with contextlib.closing(socket.socket()) as s:
            s.settimeout(0.3)
            try:
                s.connect(("127.0.0.1", port)); return True
            except OSError:
                time.sleep(0.1)
    return False


def test_end_to_end_through_real_shim(scope, tmp_path, monkeypatch):
    # scope.json for the shim (its own minimal format)
    sj = tmp_path / "scope.json"
    sj.write_text(json.dumps({
        "in_scope": ["127.0.0.1"], "out_of_scope": [],
        "rate_limit": "200 second", "approved": True, "approved_by": "test",
    }))
    # one real open port (a listener) + one closed port (reserved, nothing on it)
    listener = _Accept(("127.0.0.1", 0), _AcceptH)
    threading.Thread(target=listener.serve_forever, daemon=True).start()
    open_port = listener.server_address[1]
    closed_port = _free_port()   # free == nothing listening == closed

    shim_port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(SHIM), "--scope", str(sj), "--run-dir", str(tmp_path),
         "--audit", str(tmp_path / "audit.jsonl"), "--listen", f"127.0.0.1:{shim_port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert _wait_port(shim_port), "shim did not start"
        monkeypatch.setenv("DRAG0N_SOCKS5_PROXY", f"socks5://127.0.0.1:{shim_port}")
        # no injected probe -> real SOCKS5 CONNECT path
        findings = portscan.run("127.0.0.1", scope, ports=[open_port, closed_port],
                                timeout=4.0)
        ports = sorted(f.evidence["port"] for f in findings)
        assert ports == [open_port]                 # open found, closed not
        # the shim audited the scope-allowed CONNECTs
        audit = (tmp_path / "audit.jsonl").read_text()
        assert '"proto": "socks5"' in audit and '"scope_check": "allow"' in audit
    finally:
        listener.shutdown()
        proc.terminate()
        with contextlib.suppress(Exception):
            proc.wait(timeout=5)
