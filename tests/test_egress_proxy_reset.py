"""The scope proxy swallows client resets instead of dumping a traceback."""

import http.server

from drag0n_engine.exploit import egress_proxy


def test_handle_one_request_swallows_connection_reset(monkeypatch):
    h = egress_proxy._ScopeProxyHandler.__new__(egress_proxy._ScopeProxyHandler)
    h.close_connection = False

    def boom(self):
        raise ConnectionResetError("peer reset")
    monkeypatch.setattr(http.server.BaseHTTPRequestHandler, "handle_one_request", boom)

    h.handle_one_request()                 # must not raise
    assert h.close_connection is True


def test_handle_one_request_swallows_broken_pipe(monkeypatch):
    h = egress_proxy._ScopeProxyHandler.__new__(egress_proxy._ScopeProxyHandler)
    h.close_connection = False
    monkeypatch.setattr(http.server.BaseHTTPRequestHandler, "handle_one_request",
                        lambda self: (_ for _ in ()).throw(BrokenPipeError()))
    h.handle_one_request()
    assert h.close_connection is True
