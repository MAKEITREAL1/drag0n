"""Real unit tests for the scope-proxy preflight (no fake binaries).

These prove the guard that stops a dead proxy from producing a silent empty
"clean" result: require_proxy raises when the proxy is unreachable and passes
when it is up. A real listener is started/stopped — nothing is mocked.
"""

from __future__ import annotations

import socket
import threading

import pytest

from drag0n_engine.proxy_preflight import proxy_reachable, require_proxy


def _listener():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def _serve():
        while True:
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                break

    threading.Thread(target=_serve, daemon=True).start()
    return srv, port


def test_reachable_true_when_proxy_up():
    srv, port = _listener()
    try:
        assert proxy_reachable(f"http://127.0.0.1:{port}") is True
        require_proxy(f"http://127.0.0.1:{port}")  # must not raise
    finally:
        srv.close()


def test_reachable_false_when_proxy_down():
    # Bind then immediately close to get a port that is definitely not listening.
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert proxy_reachable(f"http://127.0.0.1:{port}") is False


def test_require_proxy_raises_loud_on_dead_proxy():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    with pytest.raises(RuntimeError) as exc:
        require_proxy(f"http://127.0.0.1:{port}")
    assert "unreachable" in str(exc.value).lower()


def test_socks5_scheme_parsed():
    srv, port = _listener()
    try:
        assert proxy_reachable(f"socks5://127.0.0.1:{port}") is True
    finally:
        srv.close()
