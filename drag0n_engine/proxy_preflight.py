"""Proxy preflight — fail loud when the scope proxy is down.

Every HTTP-touching adapter routes through the cyber-ops scope_proxy so that
GATE-1 scope, rate limits, and the kill switch are enforced at the network
layer. If that proxy is NOT running, a tool like httpx-toolkit or nuclei will
often exit 0 with empty output — which looks exactly like "scan ran, found
nothing." That silent empty result is dangerous: it reports a clean bill of
health for a scan that never actually went through scope enforcement (and may
not have run at all).

So before any adapter spawns its tool, it calls ``require_proxy``. If the proxy
is unreachable, we raise loudly instead of returning ``[]``. A missing scanner
binary is a different, acceptable case (the adapter skips with a note); an
unreachable proxy when we intend to route through it is a hard error.
"""

from __future__ import annotations

import socket
from urllib.parse import urlparse


def proxy_reachable(proxy_url: str, timeout: float = 3.0) -> bool:
    """True if a TCP connection to the proxy's host:port succeeds."""
    p = urlparse(proxy_url)
    host = p.hostname or "127.0.0.1"
    port = p.port or (443 if p.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def require_proxy(proxy_url: str) -> None:
    """Raise RuntimeError if the scope proxy is not reachable.

    This is the guard that turns a silent dead-proxy empty result into a loud
    failure. Call it in every adapter that routes traffic through the proxy,
    after the scope check and the binary-availability check, before spawning
    the tool.
    """
    if not proxy_reachable(proxy_url):
        raise RuntimeError(
            f"scope proxy unreachable at {proxy_url}: refusing to run. "
            f"A dead proxy would let the scan silently bypass scope enforcement "
            f"and report a false 'clean'. Start tools/scope_proxy.py (pointed at "
            f"this run's scope.json + audit.jsonl) or fix DRAG0N_HTTP_PROXY."
        )
