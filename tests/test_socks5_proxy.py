"""Scope-enforcing SOCKS5 proxy — spawn the real proxy, raw SOCKS5 client, loopback only."""
from __future__ import annotations

import contextlib
import json
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "socks5_scope_proxy.py"


def _free_port():
    with contextlib.closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Echo(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _EchoH(socketserver.BaseRequestHandler):
    def handle(self):
        data = self.request.recv(1024)
        if data:
            self.request.sendall(data)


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


def _socks5_connect(proxy_port, host: str, port: int):
    """Minimal raw SOCKS5 client. Returns (reply_code, socket-or-None)."""
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(b"\x05\x01\x00")                       # ver, 1 method, no-auth
    assert s.recv(2) == b"\x05\x00"
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port))
    hdr = s.recv(4)                                  # ver rep rsv atyp
    s.recv(4 + 2)                                    # bnd addr + port (IPv4 reply)
    rep = hdr[1]
    if rep != 0x00:
        s.close()
        return rep, None
    return rep, s


@pytest.fixture
def scope_json(tmp_path):
    p = tmp_path / "scope.json"
    p.write_text(json.dumps({
        "in_scope": ["127.0.0.1", "localhost"], "out_of_scope": [],
        "rate_limit": "100 second", "approved": True, "approved_by": "test",
    }))
    return p


@pytest.fixture
def socks_proxy(scope_json, tmp_path):
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, str(SCRIPT), "--scope", str(scope_json),
         "--run-dir", str(tmp_path), "--audit", str(tmp_path / "audit.jsonl"),
         "--listen", f"127.0.0.1:{port}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert _wait_port(port), "socks5 proxy did not start"
    yield port, tmp_path
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()


def test_in_scope_connect_relays(socks_proxy):
    proxy_port, run_dir = socks_proxy
    echo = _Echo(("127.0.0.1", 0), _EchoH)
    threading.Thread(target=echo.serve_forever, daemon=True).start()
    echo_port = echo.server_address[1]

    rep, s = _socks5_connect(proxy_port, "127.0.0.1", echo_port)
    assert rep == 0x00 and s is not None
    s.sendall(b"ping")
    assert s.recv(16) == b"ping"                     # relayed through the proxy
    s.close()
    echo.shutdown()

    # the allow decision is audited
    audit = (run_dir / "audit.jsonl").read_text()
    assert '"scope_check": "allow"' in audit and '"proto": "socks5"' in audit


def test_out_of_scope_is_refused(socks_proxy):
    proxy_port, run_dir = socks_proxy
    rep, s = _socks5_connect(proxy_port, "10.254.254.254", 80)   # not in scope
    assert rep == 0x02 and s is None                 # SOCKS5 "not allowed by ruleset"
    time.sleep(0.2)
    assert '"scope_check": "deny"' in (run_dir / "audit.jsonl").read_text()


def test_bad_handshake_is_audited(socks_proxy):
    """A client that reaches the proxy but can't speak SOCKS5 is logged, not
    swallowed — so 'can't talk to the proxy' never looks like a clean scan."""
    proxy_port, run_dir = socks_proxy
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")             # not SOCKS5 at all
    time.sleep(0.3)
    s.close()
    audit = (run_dir / "audit.jsonl").read_text()
    assert '"scope_check": "error"' in audit and "bad version" in audit
