"""katana's crawl runs DIRECT by default; it must not inherit a proxy from the
environment (Go honors HTTP(S)_PROXY), or its concurrent fetches get strangled
by the threaded scope proxy and fail outright on external HTTPS."""

from drag0n_engine.adapters.katana import _proxy_env
from drag0n_engine.scope import Scope

_PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")


def _scope(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("engagement: t\nauthorized: true\nauthorized_by: t\n"
                 "targets:\n  domains:\n    - example.com\n")
    return Scope.load(p)


def test_direct_crawl_strips_inherited_proxy(tmp_path, monkeypatch):
    # even if the shell / --proxy auto exported a proxy, a direct crawl must not use it
    for k in _PROXY_KEYS:
        monkeypatch.setenv(k, "http://127.0.0.1:8899")
    env = _proxy_env(_scope(tmp_path), use_proxy=False)
    for k in _PROXY_KEYS:
        assert k not in env, f"{k} leaked into a direct crawl"
    assert env["NO_PROXY"] == "*" and env["no_proxy"] == "*"


def test_use_proxy_forces_scope_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:9999")
    env = _proxy_env(_scope(tmp_path), use_proxy=True)
    for k in _PROXY_KEYS:
        assert env[k] == "http://127.0.0.1:9999"
    assert env["NO_PROXY"] == "" and env["no_proxy"] == ""
