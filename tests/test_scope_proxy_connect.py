"""The scope proxy's HTTPS CONNECT tunnel must deliver its '200 Connection
Established' to the client BEFORE relaying, or every HTTPS request through it
hangs and every active check comes back 'inconclusive'. Regression for the
missing wfile.flush() after end_headers() in do_CONNECT."""

import importlib.util
import json
import pathlib
import socket
import threading
import time

_SP = pathlib.Path(__file__).resolve().parents[1] / "tools" / "scope_proxy.py"
_spec = importlib.util.spec_from_file_location("scope_proxy_under_test", _SP)
sp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sp)


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _echo_server(port, ready):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    ready.set()
    try:
        conn, _ = srv.accept()
        data = conn.recv(1024)
        conn.sendall(data)         # echo once
        conn.close()
    finally:
        srv.close()


def test_connect_tunnel_delivers_200_then_relays(tmp_path):
    echo_port = _free_port()
    ready = threading.Event()
    threading.Thread(target=_echo_server, args=(echo_port, ready), daemon=True).start()
    assert ready.wait(3)

    scope_json = tmp_path / "scope.json"
    scope_json.write_text(json.dumps({
        "in_scope": ["127.0.0.1"], "out_of_scope": [], "rate_limit": "1000/second",
    }))
    sp.ProxyHandler.scope = sp.Scope(scope_json, tmp_path, tmp_path / "audit.jsonl")

    proxy_port = _free_port()
    srv = sp.ThreadingHTTPServer(("127.0.0.1", proxy_port), sp.ProxyHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    time.sleep(0.2)

    try:
        c = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
        c.settimeout(5)            # a regression (no flush) must FAIL here, not hang
        c.sendall(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n"
                  f"Host: 127.0.0.1:{echo_port}\r\n\r\n".encode())
        resp = c.recv(1024)
        assert b"200" in resp, resp          # the flush makes this arrive promptly
        c.sendall(b"ping-through-tunnel")
        assert c.recv(1024) == b"ping-through-tunnel"   # relay works end to end
        c.close()
    finally:
        srv.shutdown()
        srv.server_close()
