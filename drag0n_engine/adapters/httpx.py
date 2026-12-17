"""httpx adapter (web probe) — L3.

Shells out to projectdiscovery httpx, parses its JSONL output, and returns
Finding objects. It checks scope BEFORE spawning the process: an out-of-scope
target never reaches httpx.

HTTP traffic is routed through the cyber-ops scope_proxy (respects HTTP(S)_PROXY
env vars). The proxy enforces GATE 1 scope, rate limits, governor, and kill switch.

Install httpx separately (https://github.com/projectdiscovery/httpx). Override
the binary with DRAG0N_HTTPX_BIN (used by the tests with a fake binary).

The probe is non-intrusive: a single GET/HEAD per target. It surfaces live
URLs and passive banner/technology disclosure (server header, detected
technologies, TLS basics) as informational findings, and makes live URLs
available to feed nuclei.

The httpx command line mirrors real projectdiscovery httpx flags:

    httpx -u <target> -json -silent -no-color -title -sc -web-server -td -tls-grab
          -timeout <seconds> [-rl <rate>]

where -sc emits status-code, -web-server the server header, -td tech-detect
output and -tls-grab TLS/certificate data.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from typing import Optional

from ..findings import Finding
from ..proxy_preflight import require_proxy
from ..scope import Scope, ScopeError


def _binary() -> str:
    """Resolve the httpx binary.

    Prefer projectdiscovery httpx (installed as ``httpx-toolkit`` on many
    distros; the name ``httpx`` is often the unrelated Python httpx CLI on
    Kali/Debian).  Override with ``DRAG0N_HTTPX_BIN``.
    """
    override = os.getenv("DRAG0N_HTTPX_BIN")
    if override:
        return override
    if shutil.which("httpx-toolkit"):
        return "httpx-toolkit"
    return "httpx"


def _looks_like_python_httpx(stderr: str) -> bool:
    """True if stderr looks like the Python httpx CLI (not projectdiscovery httpx)."""
    return (
        "No such option" in stderr
        or "Usage: httpx [OPTIONS] URL" in stderr
        or "httpx [OPTIONS] URL" in stderr
    )


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def _first(obj: dict, *keys):
    """Return the first non-None value for any of ``keys`` in ``obj``.

    Tolerates both underscore and hyphen spellings for cross-version
    robustness (httpx changes key spellings between releases).
    """
    for k in keys:
        v = obj.get(k)
        if v is not None:
            return v
    return None


def _proxy_env(scope: Scope) -> dict:
    """Return environment with HTTP(S)_PROXY set to scope_proxy.
    
    Reads proxy URL from DRAG0N_HTTP_PROXY env var (default: http://127.0.0.1:8899).
    Also sets lowercase variants and clears NO_PROXY to prevent bypass.
    """
    env = os.environ.copy()
    proxy = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
    env["HTTP_PROXY"] = proxy
    env["HTTPS_PROXY"] = proxy
    env["http_proxy"] = proxy
    env["https_proxy"] = proxy
    env["NO_PROXY"] = ""
    env["no_proxy"] = ""
    return env


def _to_finding(obj: dict, target: str) -> Optional[Finding]:
    """Map one httpx JSON object to a Finding. Returns None if unparseable."""
    # Real httpx -json emits URL under ``final_url`` (newer) or ``url`` (older).
    url = _first(obj, "final_url", "url")
    if not url:
        return None

    # Real httpx emits status code under ``status_code`` or ``status-code``.
    status_code = _first(obj, "status_code", "status-code")
    title = _first(obj, "title") or ""
    webserver = _first(obj, "webserver") or ""
    # Real httpx emits detected technologies under ``tech`` (an array).
    tech = _first(obj, "tech") or []

    tls = obj.get("tls") or {}
    if not isinstance(tls, dict):
        tls = {}
    issuer_cn = _first(tls, "issuer_cn", "issuer-dn")
    subject_cn = _first(tls, "subject_cn", "subject-dn")

    # The receipt: everything httpx observed about this live host.
    evidence: dict = {
        "type": "http",
        "url": url,
        "scheme": obj.get("scheme"),
        "host": obj.get("host"),
        "port": obj.get("port"),
        "path": obj.get("path"),
        "status_code": status_code,
        "title": title or None,
        "status_line": obj.get("status_line"),
        "content_type": obj.get("content_type"),
        "content_length": obj.get("content_length"),
        "webserver": webserver or None,
        "tech": tech or None,
        "tls": {
            "issuer_cn": issuer_cn,
            "subject_cn": subject_cn,
        } if tls else None,
        "request": obj.get("request"),
    }
    # Drop None values for a cleaner receipt.
    evidence = {k: v for k, v in evidence.items() if v is not None}

    # A live host with server/technology disclosure is informational exposure.
    parts = []
    if webserver:
        parts.append(f"server: {webserver}")
    if tech:
        parts.append(f"tech: {', '.join(tech)}")
    if status_code is not None:
        parts.append(f"status: {status_code}")

    if title:
        display_title = title
    else:
        display_title = f"Live host: {url}"

    if parts:
        description = "httpx probe: " + "; ".join(parts)
    else:
        description = "httpx probe: host responded"

    return Finding(
        title=display_title,
        target=url,
        source_tool="httpx",
        evidence=evidence,
        severity="informational",
        confidence=0.8,
        status="candidate",
        description=description,
    )


def run(
    target: str,
    scope: Scope,
    timeout: int = 120,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
    **kwargs,
) -> list[Finding]:
    """Run httpx against `target`. Raises ScopeError if target is out of scope.

    HTTP traffic is routed through the scope_proxy via HTTP_PROXY/HTTPS_PROXY.
    The proxy enforces scope, rate limits, and kill switch.

    If the httpx binary is absent, returns an empty list (and prints a note to
    stderr) rather than crashing the run — httpx is optional in the web plan.

    Raises RuntimeError if httpx exits non-zero and produces no parseable
    output (never silently reports zero findings for a scan that didn't run).
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"httpx refused '{target}': {reason}")

    if not is_available():
        print(
            "[httpx] binary not found (install httpx or set DRAG0N_HTTPX_BIN); "
            "skipping web probe.",
            file=sys.stderr,
        )
        return []

    proxy_url = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
    # Fail loud if the scope proxy is down — never silently return [] for a scan
    # that would have bypassed scope enforcement.
    require_proxy(proxy_url)
    cmd = [
        _binary(), "-u", target,
        "-json", "-silent", "-no-color",
        "-title", "-sc", "-web-server", "-td", "-tls-grab",
        "-timeout", str(timeout),
        "-http-proxy", proxy_url,
        "-duc",  # Disable update check
    ]
    # Rate-limit per host when the scope sets a rate limit.
    rate = scope.limits.rate_limit_per_host
    if rate:
        cmd += ["-rl", str(rate)]
    if extra_args:
        cmd += extra_args

    # Also set env vars as fallback
    env = _proxy_env(scope)

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL, env=env,
    )

    # Detect the Python httpx CLI being invoked instead of projectdiscovery httpx.
    stderr = proc.stderr or ""
    if proc.returncode != 0 and _looks_like_python_httpx(stderr):
        hint = (
            f"[httpx] resolved binary '{cmd[0]}' looks like the Python httpx CLI "
            f"(not projectdiscovery httpx). Install projectdiscovery httpx "
            f"(httpx-toolkit) or set DRAG0N_HTTPX_BIN to the correct binary. "
            f"Original error: {stderr.strip()[:300]}"
        )
        raise RuntimeError(hint)

    findings: list[Finding] = []
    raw = proc.stdout.strip()
    if raw:
        # httpx -json emits JSONL: one JSON object per line. Try line-by-line first.
        parsed_any = False
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue  # httpx can emit non-JSON status lines; skip them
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
            f"httpx failed (exit {proc.returncode}, no usable output): "
            f"{(proc.stderr or proc.stdout or '').strip()[:500]}"
        )

    return findings