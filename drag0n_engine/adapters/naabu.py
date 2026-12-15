"""naabu adapter (port scan) — L3.

Shells out to projectdiscovery naabu, parses its JSONL output, and returns
Finding objects. It checks scope BEFORE spawning the process: an out-of-scope
target never reaches naabu.

TCP connections are routed through the cyber-ops scope_proxy. The proxy enforces
GATE 1 scope at CONNECT time (host only), rate limits, governor, and kill switch.

Install naabu separately (https://github.com/projectdiscovery/naabu). Override
the binary with DRAG0N_NAABU_BIN (used by the tests with a fake binary).

The scan is non-intrusive: a connect (SYN/CONNECT) scan over the top 100
ports only — no full-range floods, no exploitation.

The naabu command line mirrors real projectdiscovery naabu flags:

    naabu -host <host> -json -silent -s c -Pn -top-ports 100 [-rate <n>]

where -s c = TCP CONNECT scan (non-root safe), -Pn = skip host discovery,
-top-ports 100 = scan the 100 most common ports.

naabu's -timeout is a per-port connection timeout whose unit varies by
release (older: milliseconds; newer: Go duration), so drag0n does NOT pass
it and relies on naabu's default. drag0n instead enforces the overall
subprocess wall-clock timeout itself.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from typing import Optional
from urllib.parse import urlparse

from ..findings import Finding
from ..proxy_preflight import require_proxy
from ..scope import Scope, ScopeError


def _binary() -> str:
    return os.getenv("DRAG0N_NAABU_BIN", "naabu")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def _normalize_host(target: str) -> str:
    """Derive the bare host/IP for naabu's -host flag.

    If target contains a scheme, use urlparse's hostname. Otherwise strip any
    :port and /path. httpx keeps the full URL; only naabu needs the bare host.
    """
    if "://" in target:
        hostname = urlparse(target).hostname
        if hostname:
            return hostname
    # Strip a trailing :port and /path from a bare host/host:port.
    return target.split("/")[0].split(":")[0] or target


def _first(obj: dict, *keys):
    """Return the first non-None value for any of ``keys`` in ``obj``.

    Tolerates both underscore and hyphen spellings for cross-version
    robustness (naabu changes key spellings between releases).
    """
    for k in keys:
        v = obj.get(k)
        if v is not None:
            return v
    return None


def _service_of(obj: dict) -> dict:
    """Extract service info from naabu output.

    Service data may be nested under ``obj["service"]`` as a dict
    ({name, product, version, extra_info/banner, cpe}) or as a plain string
    (e.g. "https"), or may appear at top level as name/product/version/banner
    / cpes / cpe.
    """
    svc = obj.get("service")
    if isinstance(svc, dict):
        name = svc.get("name") or ""
        product = svc.get("product") or ""
        version = svc.get("version") or ""
        banner = svc.get("extra_info") or svc.get("banner") or ""
        cpes = svc.get("cpe") or svc.get("cpes") or []
        return {
            "name": name,
            "product": product,
            "version": version,
            "banner": banner,
            "cpes": cpes,
        }
    if isinstance(svc, str) and svc:
        return {"name": svc}
    # Fall back to top-level fields.
    name = _first(obj, "name") or ""
    product = _first(obj, "product") or ""
    version = _first(obj, "version") or ""
    banner = _first(obj, "banner") or ""
    cpes = obj.get("cpes") or obj.get("cpe") or []
    return {
        "name": name,
        "product": product,
        "version": version,
        "banner": banner,
        "cpes": cpes,
    }


def _proxy_env(scope: Scope) -> dict:
    """Return environment with HTTP(S)_PROXY set to scope_proxy."""
    env = os.environ.copy()
    proxy = "http://127.0.0.1:8899"
    env["HTTP_PROXY"] = proxy
    env["HTTPS_PROXY"] = proxy
    env["NO_PROXY"] = ""
    return env


def _to_finding(obj: dict, target: str) -> Optional[Finding]:
    """Map one naabu JSON object to a Finding. Returns None if unparseable."""
    # Real naabu -json emits port under ``port``; host/ip may be present.
    port = _first(obj, "port")
    if port is None:
        return None

    host = _first(obj, "host") or ""
    ip = _first(obj, "ip") or ""
    protocol = _first(obj, "protocol") or "tcp"

    svc = _service_of(obj)
    name = svc.get("name") or ""
    product = svc.get("product") or ""
    version = svc.get("version") or ""
    banner = svc.get("banner") or ""
    cpes = svc.get("cpes") or []
    if isinstance(cpes, str):
        cpes = [cpes]

    # The receipt: everything naabu observed about this open port.
    evidence: dict = {
        "type": "port",
        "host": host or None,
        "ip": ip or None,
        "port": port,
        "protocol": protocol,
        "service_name": name or None,
        "service_product": product or None,
        "service_version": version or None,
        "service_banner": banner or None,
        "cpes": cpes or None,
    }
    # Drop None values for a cleaner receipt.
    evidence = {k: v for k, v in evidence.items() if v is not None}

    display_host = host or ip or target
    parts = [f"{port}/{protocol}"]
    if name:
        parts.append(f"name: {name}")
    if product:
        parts.append(f"product: {product}")
    if version:
        parts.append(f"version: {version}")

    title = f"Open port {port}/{protocol} on {display_host}"
    description = "naabu port scan: " + "; ".join(parts)

    return Finding(
        title=title,
        target=target,
        source_tool="naabu",
        evidence=evidence,
        severity="informational",
        confidence=0.85,
        status="candidate",
        description=description,
    )


def run(
    target: str,
    scope: Scope,
    top_ports: int = 100,
    timeout: int = 60,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
    **kwargs,
) -> list[Finding]:
    """Run naabu against `target`. Raises ScopeError if target is out of scope.

    TCP connections are routed through the scope_proxy. The proxy enforces
    scope at CONNECT time, rate limits, governor, and kill switch.

    If the naabu binary is absent, returns an empty list (and prints a note to
    stderr) rather than crashing the run — naabu is optional in the web plan.

    Raises RuntimeError if naabu exits non-zero and produces no parseable
    output (never silently reports zero findings for a scan that didn't run).
    
    Note: naabu only supports SOCKS5 proxy via -proxy flag. The scope_proxy.py
    is an HTTP proxy, so naabu cannot route through it directly. To enforce
    proxy routing, naabu requires a SOCKS5 proxy URL (via DRAG0N_SOCKS5_PROXY
    env var or --socks5-proxy argument) and will refuse to run if unavailable.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"naabu refused '{target}': {reason}")

    if not is_available():
        print(
            "[naabu] binary not found (install naabu or set DRAG0N_NAABU_BIN); "
            "skipping port scan.",
            file=sys.stderr,
        )
        return []

    # Require SOCKS5 proxy for naabu to enforce scope at network layer
    socks5_proxy = os.getenv("DRAG0N_SOCKS5_PROXY")
    if not socks5_proxy:
        raise RuntimeError(
            "naabu requires a SOCKS5 proxy to enforce scope at network layer. "
            "Set DRAG0N_SOCKS5_PROXY environment variable (e.g., socks5://127.0.0.1:1080) "
            "or run with a SOCKS5 proxy that enforces scope."
        )
    # Fail loud if that SOCKS5 proxy is down — never silently return [] for a
    # scan that would have bypassed scope enforcement.
    require_proxy(socks5_proxy)

    host = _normalize_host(target)

    cmd = [
        _binary(), "-host", host,
        "-json", "-silent",
        "-s", "c",
        "-Pn",
        "-top-ports", str(top_ports),
        "-proxy", socks5_proxy,
        "-duc",  # disable update check: no phone-home for version/update
    ]
    # Rate-limit per host when the scope sets a rate limit.
    rate = scope.limits.rate_limit_per_host
    if rate:
        cmd += ["-rate", str(rate)]
    if extra_args:
        cmd += extra_args

    env = os.environ.copy()

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL, env=env,
    )

    findings: list[Finding] = []
    raw = proc.stdout.strip()
    if raw:
        # naabu -json emits JSONL: one JSON object per line. Try line-by-line first.
        parsed_any = False
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue  # naabu can emit non-JSON status lines; skip them
            if not isinstance(obj, dict):
                continue  # skip non-dict JSON values
            parsed_any = True
            f = _to_finding(obj, target)
            if f is not None:
                findings.append(f)

        if not parsed_any:
            # Fall back: maybe the whole output is a single JSON array/object.
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                data = None
            if data is not None:
                candidates = data if isinstance(data, list) else [data]
                for obj in candidates:
                    if isinstance(obj, dict):
                        f = _to_finding(obj, target)
                        if f is not None:
                            findings.append(f)

    # Non-zero exit with nothing parsed = a real failure, never "0 findings".
    if proc.returncode != 0 and not findings:
        raise RuntimeError(
            f"naabu failed (exit {proc.returncode}, no usable output): "
            f"{(proc.stderr or proc.stdout or '').strip()[:500]}"
        )

    # Observability: a connect scan routed through a proxy that reaches NO open
    # ports is suspicious (a proxy/DNS failure looks identical to "all closed").
    # naabu writes its proxy and resolution warnings to stderr, so surface them
    # when the scan came back empty — a silent proxy failure must never read as
    # a clean "0 ports" result.
    if not findings and (proc.stderr or "").strip():
        print(
            f"[naabu] {host}: 0 open ports via proxy; naabu stderr: "
            f"{proc.stderr.strip()[:300]}",
            file=sys.stderr,
        )

    return findings