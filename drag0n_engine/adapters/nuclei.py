"""nuclei adapter (web) — L3.

Shells out to nuclei, parses its JSONL, and returns Finding objects. It checks
scope BEFORE spawning the process: an out-of-scope target never reaches nuclei.

HTTP traffic is routed through the cyber-ops scope_proxy (respects HTTP(S)_PROXY
env vars). The proxy enforces GATE 1 scope, rate limits, governor, and kill switch.

Install nuclei separately (https://github.com/projectdiscovery/nuclei). Override
the binary with DRAG0N_NUCLEI_BIN (used by the tests with a fake binary).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Optional

from ..findings import Finding
from ..proxy_preflight import require_proxy
from ..scope import Scope, ScopeError

# nuclei severities line up with ours; anything unexpected becomes "info".
_SEV = {"info", "low", "medium", "high", "critical"}


class NoTemplateError(RuntimeError):
    """nuclei was asked for a template selection (e.g. ``-id CVE-...``) that
    matched no locally available template. This is a COVERAGE LIMIT — there is no
    test to run for that selection here — not a tool failure. Subclasses
    RuntimeError so existing ``except RuntimeError`` handlers still catch it, but
    callers that care can tell "no test available" apart from "the tool broke"."""


def _binary() -> str:
    return os.getenv("DRAG0N_NUCLEI_BIN", "nuclei")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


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
    """Map one nuclei JSONL object to a Finding. Returns None if unparseable."""
    info = obj.get("info", {}) or {}
    name = info.get("name") or obj.get("template-id") or "nuclei finding"
    sev = (info.get("severity") or "info").lower()
    # Map nuclei "info" to runner "informational"
    if sev == "info":
        sev = "informational"
    if sev not in _SEV:
        sev = "informational"

    classification = info.get("classification", {}) or {}
    cwe_ids = classification.get("cwe-id") or []
    if isinstance(cwe_ids, str):
        cwe_ids = [cwe_ids]
    cwe_ids = [c.upper() for c in cwe_ids]
    cwe = cwe_ids[0] if cwe_ids else None

    # The receipt: the actual request/response is what makes this checkable.
    evidence = {
        "type": "http",
        "template_id": obj.get("template-id"),
        "matched_at": obj.get("matched-at") or obj.get("host"),
        "request": obj.get("request"),
        "response_excerpt": (obj.get("response") or "")[:2000] or None,
        "extracted": obj.get("extracted-results"),
        "cwes": cwe_ids or None,  # keep all; `cwe` is just the primary
    }
    return Finding(
        title=name,
        target=obj.get("matched-at") or target,
        source_tool="nuclei",
        evidence=evidence,
        cwe=cwe,
        severity=sev,
        # Matcher-based, not yet independently verified -> moderate confidence.
        confidence=0.7,
        status="candidate",
        remediation=info.get("remediation"),
        description=info.get("description"),
    )


def run(
    target: str,
    scope: Scope,
    severity: Optional[str] = None,
    tags: Optional[str] = None,
    timeout: int = 900,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
    templates_dir: Optional[str] = None,
    **kwargs,
) -> list[Finding]:
    """Run nuclei against `target`. Raises ScopeError if target is out of scope.
    
    Traffic is routed through the scope_proxy via HTTP_PROXY/HTTPS_PROXY.
    The proxy enforces scope, rate limits, and kill switch.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"nuclei refused '{target}': {reason}")

    proxy_url = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
    # Fail loud if the scope proxy is down — never silently return [] for a scan
    # that would have bypassed scope enforcement.
    require_proxy(proxy_url)
    cmd = [
        _binary(), "-u", target,
        "-jsonl", "-silent", "-no-color",
        "-rate-limit", str(scope.limits.rate_limit_per_host),
        "-proxy", proxy_url,
        "-proxy-internal",  # route nuclei's OWN internal requests through the scope proxy too
        "-duc",  # disable update check: no phone-home for engine/template updates
        "-ni",  # Disable phone-home interactsh
    ]
    if templates_dir:
        # Load templates from a specific directory (drag0n's curated SAFE templates)
        # instead of the default store. Combined with "-id <cve>" in extra_args, it
        # runs only that CVE's template from this dir.
        cmd += ["-t", templates_dir]
    if severity:
        cmd += ["-severity", severity]
    if tags:
        cmd += ["-tags", tags]
    if extra_args:
        cmd += extra_args

    # Also set env vars as fallback
    env = _proxy_env(scope)

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL, env=env,
    )

    findings: list[Finding] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue  # nuclei can emit non-JSON status lines; skip them
        f = _to_finding(obj, target)
        if f is not None:
            findings.append(f)

    # Non-zero exit with nothing parsed = a real failure, never "0 findings".
    # (A dead proxy, a crashed run, or a config error must not look like a clean scan.)
    if proc.returncode != 0 and not findings:
        err = (proc.stderr or proc.stdout or "").strip()
        # nuclei exits fatal with "no templates provided for scan" when a
        # requested selection (e.g. -id CVE-XXXX for a CVE with no shipped
        # template) matches nothing. That is a coverage limit, not a crash — flag
        # it distinctly so callers don't read "no test exists" as "the tool broke".
        if "no templates provided for scan" in err.lower():
            raise NoTemplateError(
                f"no nuclei template available for this selection "
                f"(exit {proc.returncode}): {err[:500]}"
            )
        raise RuntimeError(
            f"nuclei failed (exit {proc.returncode}, no usable output): {err[:500]}"
        )

    return findings