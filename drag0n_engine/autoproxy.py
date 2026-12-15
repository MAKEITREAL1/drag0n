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


def socks5_proxy_script() -> Path:
    """Path to tools/socks5_scope_proxy.py (the portscan SOCKS5 gate)."""
    return Path(__file__).resolve().parent.parent / "tools" / "socks5_scope_proxy.py"


def _spawn(script: Path, scope_json: Path, run_dir: Path, audit: Path, listen: str):
    return subprocess.Popen(
        [sys.executable, str(script), "--scope", str(scope_json),
         "--run-dir", str(run_dir), "--audit", str(audit), "--listen", listen],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _wait_ready(proc, port: int, timeout: float, label: str) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"--proxy auto: {label} exited before it was ready")
        with contextlib.closing(socket.socket()) as s:
            s.settimeout(0.3)
            try:
                s.connect(("127.0.0.1", port))
                return
            except OSError:
                time.sleep(0.2)
    raise RuntimeError(f"--proxy auto: {label} did not become ready in time")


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
def _env(name: str, value):
    """Set an env var for the block, restoring its previous value after."""
    prev = os.environ.get(name)
    os.environ[name] = value
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = prev


@contextlib.contextmanager
def scope_proxy_process(scope, run_dir, *, timeout: float = 10.0,
                        on_event: Optional[Callable[[str], None]] = None):
    """Spawn the scope proxies for the life of the ``with`` block, yielding the
    HTTP proxy URL.

    Starts BOTH the HTTP scope proxy (httpx/nuclei/banner → DRAG0N_HTTP_PROXY) and
    the SOCKS5 scope proxy (portscan → DRAG0N_SOCKS5_PROXY), each on a free loopback
    port bound to the same run dir + scope.json + audit.jsonl. Sets and restores
    both env vars. The SOCKS5 proxy is best-effort: if its script is missing or
    won't start, the HTTP proxy still runs and portscan fails loud (never a silent pass) —
    only the HTTP proxy is required.
    """
    log = on_event or (lambda _m: None)
    run_dir = Path(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    http_script = scope_proxy_script()
    if not http_script.exists():
        raise RuntimeError(
            f"--proxy auto: scope proxy not found at {http_script}. Start it "
            f"manually (tools/scope_proxy.py) and set DRAG0N_HTTP_PROXY instead.")

    scope_json = run_dir / "_autoproxy_scope.json"
    scope_json.write_text(json.dumps(runner_scope(scope), indent=2), encoding="utf-8")
    audit = run_dir / "audit.jsonl"
    audit.touch(exist_ok=True)

    # --- HTTP scope proxy (required) ---
    http_port = _free_port()
    http_listen = f"127.0.0.1:{http_port}"
    http_proc = _spawn(http_script, scope_json, run_dir, audit, http_listen)

    # --- SOCKS5 scope proxy for portscan (best-effort to start) ---
    socks_proc = None
    socks_url = None
    socks_script = socks5_proxy_script()
    try:
        _wait_ready(http_proc, http_port, timeout, "scope proxy")
        http_url = f"http://{http_listen}"
        log(f"auto-proxy: scope proxy on {http_listen} (scope-enforced; audit {audit})")

        if socks_script.exists():
            try:
                socks_port = _free_port()
                socks_listen = f"127.0.0.1:{socks_port}"
                socks_proc = _spawn(socks_script, scope_json, run_dir, audit, socks_listen)
                _wait_ready(socks_proc, socks_port, timeout, "socks5 proxy")
                socks_url = f"socks5://{socks_listen}"
                log(f"auto-proxy: socks5 proxy on {socks_listen} (portscan, scope-enforced)")
            except Exception as exc:    # portscan will fail loud; the rest of the web scan is unaffected
                log(f"auto-proxy: socks5 proxy unavailable ({exc}); portscan will fail loud")
                if socks_proc is not None:
                    socks_proc.terminate()
                    socks_proc = None
                socks_url = None

        with _env("DRAG0N_HTTP_PROXY", http_url):
            if socks_url:
                with _env("DRAG0N_SOCKS5_PROXY", socks_url):
                    yield http_url
            else:
                yield http_url
    finally:
        for proc, label in ((socks_proc, "socks5 proxy"), (http_proc, "scope proxy")):
            if proc is None:
                continue
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        log("auto-proxy: scope proxies stopped")
