import socket
import textwrap
import threading
from pathlib import Path

import pytest

from drag0n_engine.scope import Scope


@pytest.fixture(autouse=True)
def _neutralize_ambient_offline_env(monkeypatch):
    """drag0n is offline-first, so an operator's shell normally has DRAG0N_OFFLINE*
    set (e.g. a local model server). The hermetic tests use fake binaries and must
    NOT inherit that ambient state — each test starts from a clean slate and opts
    into offline explicitly via its own monkeypatch when it is testing offline
    behavior. Without this, the whole suite goes red in the tool's own native
    (offline) environment, burying real regressions in env noise."""
    for var in ("DRAG0N_OFFLINE", "DRAG0N_OFFLINE_MODEL", "DRAG0N_OFFLINE_API_BASE"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture(autouse=True)
def _reachable_scope_proxy(monkeypatch):
    """Adapters preflight the scope proxy (require_proxy) and fail loud if it is
    down. Hermetic tests use fake binaries and don't run the real proxy, so bind a
    throwaway listener on an EPHEMERAL port (port 0 — never a hardcoded one, which
    leaks the host into tests and breaks when that port is taken) and point
    DRAG0N_HTTP_PROXY / DRAG0N_SOCKS5_PROXY at it. Dead-proxy behavior is covered
    by tests/test_proxy_preflight.py and the integration test, which manage their
    own ports."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    port = srv.getsockname()[1]
    srv.listen(50)

    def _serve():
        while True:
            try:
                c, _ = srv.accept()
                c.close()
            except OSError:
                break

    threading.Thread(target=_serve, daemon=True).start()
    monkeypatch.setenv("DRAG0N_HTTP_PROXY", f"http://127.0.0.1:{port}")
    monkeypatch.setenv("DRAG0N_SOCKS5_PROXY", f"socks5://127.0.0.1:{port}")
    yield
    srv.close()

_SCOPE = """
engagement: test
authorized: true
authorized_by: tester
targets:
  domains: ["example.invalid", "localhost"]
  allow_subdomains: true
  ip_ranges: ["127.0.0.1/32"]
  repo_paths: ["{repo}"]
  images:
    - "example/lab:*"
    - "alpine:3.10"
limits:
  allow_destructive: false
  spend_cap_usd: 10.0
  rate_limit_per_host: 5
"""


@pytest.fixture
def scope(tmp_path: Path) -> Scope:
    # allow the tmp dir itself as an in-scope repo path for code-scan tests
    p = tmp_path / "scope.yaml"
    p.write_text(textwrap.dedent(_SCOPE).format(repo=str(tmp_path)))
    return Scope.load(p)


def make_fake_binary(tmp_path: Path, name: str, body: str) -> str:
    """Write an executable shell script and return its path."""
    b = tmp_path / name
    b.write_text("#!/usr/bin/env bash\n" + body)
    b.chmod(0o755)
    return str(b)
