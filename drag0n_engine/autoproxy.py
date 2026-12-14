"""Auto-start the scope-enforcing proxy for a web scan (``drag0n scan --proxy auto``).

A web scan's probes (httpx, nuclei, banner) refuse to run unless HTTP traffic
is routed through tools/scope_proxy.py, so that scope is enforced and every
request is audited — otherwise a scan could silently bypass scope and report a
false "clean". Normally the operator starts that proxy by hand in another
terminal. This module does it for them: it serializes the loaded Scope into the
proxy's scope.json, spawns the proxy on a free local port bound to the run dir
(so its audit.jsonl is the one wire_findings reads), waits until it is
listening, points DRAG0N_HTTP_PROXY at it for the duration of the scan, and
tears it down afterwards. Scope enforcement is unchanged — the same proxy,
started automatically.
"""
from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Optional


def _free_port() -> int:
    """Grab a free loopback TCP port (racy but fine — the proxy binds it next)."""
    with contextlib.closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def scope_proxy_script() -> Path:
    """Path to tools/scope_proxy.py, relative to this package's repo root."""
    return Path(__file__).resolve().parent.parent / "tools" / "scope_proxy.py"


def runner_scope(scope) -> dict:
    """Serialize a drag0n Scope into the proxy's scope.json shape.

    The proxy matches a host exactly or by an explicit ``*.`` wildcard — it does
    not infer subdomains — so when the scope admits subdomains we emit both the
    apex and its wildcard, mirroring what Scope.check() would allow.
    """
    in_scope: list[str] = []
    allow_sub = bool(getattr(scope, "allow_subdomains", False))
    for d in (getattr(scope, "domains", None) or []):
        in_scope.append(d)
        if allow_sub and not d.startswith("*."):
            in_scope.append(f"*.{d}")
    for cidr in (getattr(scope, "ip_ranges", None) or []):
        in_scope.append(str(cidr))
    rate = getattr(getattr(scope, "limits", None), "rate_limit_per_host", 5) or 5
    return {
        "in_scope": in_scope,
        "out_of_scope": list(getattr(scope, "out_of_scope", None) or []),
        "rate_limit": f"{int(rate)} second",
        "approved": True,
        "approved_by": getattr(scope, "authorized_by", "") or "drag0n",
        "environment": "auto-proxy",
    }


@contextlib.contextmanager
def scope_proxy_process(scope, run_dir, *, timeout: float = 10.0,
                        on_event: Optional[Callable[[str], None]] = None):
    """Spawn the scope proxy for the life of the ``with`` block, yielding its URL.

    Sets (and restores) DRAG0N_HTTP_PROXY so the web adapters route through it.
    Raises RuntimeError if the proxy script is missing or never becomes ready.
    """
    log = on_event or (lambda _m: None)
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    script = scope_proxy_script()
    if not script.exists():
        raise RuntimeError(
            f"--proxy auto: scope proxy not found at {script}. Start it manually "
            f"(tools/scope_proxy.py) and set DRAG0N_HTTP_PROXY instead.")

    scope_json = run_dir / "_autoproxy_scope.json"
    scope_json.write_text(json.dumps(runner_scope(scope), indent=2), encoding="utf-8")
    audit = run_dir / "audit.jsonl"
    audit.touch(exist_ok=True)

    port = _free_port()
    listen = f"127.0.0.1:{port}"
    proc = subprocess.Popen(
        [sys.executable, str(script), "--scope", str(scope_json),
         "--run-dir", str(run_dir), "--audit", str(audit), "--listen", listen],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.time() + timeout
        ready = False
        while time.time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError("--proxy auto: scope proxy exited before it was ready")
            with contextlib.closing(socket.socket()) as s:
                s.settimeout(0.3)
                try:
                    s.connect(("127.0.0.1", port))
                    ready = True
                    break
                except OSError:
                    time.sleep(0.2)
        if not ready:
            raise RuntimeError("--proxy auto: scope proxy did not become ready in time")

        proxy_url = f"http://{listen}"
        log(f"auto-proxy: scope proxy on {listen} (scope-enforced; audit {audit})")
        prev = os.environ.get("DRAG0N_HTTP_PROXY")
        os.environ["DRAG0N_HTTP_PROXY"] = proxy_url
        try:
            yield proxy_url
        finally:
            if prev is None:
                os.environ.pop("DRAG0N_HTTP_PROXY", None)
            else:
                os.environ["DRAG0N_HTTP_PROXY"] = prev
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        log("auto-proxy: scope proxy stopped")
