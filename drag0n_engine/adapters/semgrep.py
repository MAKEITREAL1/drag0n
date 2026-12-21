"""semgrep adapter (code / white-box) — L3.

Runs semgrep over an in-scope repo path and returns Finding objects with
`file:line` evidence. Deterministic (no LLM), so it's the cheap, fast half of
drag0n's white-box coverage; vulnhuntr (LLM, Python-only) is the deep half.

Install: `pip install semgrep`. The default config is "baseline" — drag0n's own
bundled offline ruleset (rules/semgrep-baseline.yml), which needs no registry and
no telemetry. Pass config="auto" for the semgrep registry (needs network), or any
ruleset name / local path to override. Override the binary with DRAG0N_SEMGREP_BIN.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from typing import Optional

from ..findings import Finding
from ..scope import Scope, ScopeError

# semgrep severity -> ours
_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "informational"}
_CONF = {"HIGH": 0.9, "MEDIUM": 0.75, "LOW": 0.55}


def _binary() -> str:
    return os.getenv("DRAG0N_SEMGREP_BIN", "semgrep")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def _cwes_of(metadata: dict) -> list[str]:
    cwe = metadata.get("cwe")
    if isinstance(cwe, str):
        cwe = [cwe]
    out: list[str] = []
    for c in cwe or []:
        if isinstance(c, str) and c.upper().startswith("CWE-"):
            out.append(c.split(":")[0].strip().upper())
    return out


def _read_source_snippet(file_path: str, line: int | None, context_lines: int = 2) -> str | None:
    """Read source code around a line from a file, returning a snippet.

    Falls back to empty string if the file can't be read or line is None.
    """
    if not line or not file_path:
        return None
    try:
        with open(file_path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except (OSError, IOError):
        return None
    start = max(0, line - context_lines - 1)
    end = min(len(lines), line + context_lines)
    snippet_lines = []
    for i in range(start, end):
        prefix = f"{i + 1}: "
        snippet_lines.append(f"{prefix}{lines[i].rstrip()}")
    return "\n".join(snippet_lines)


def _clean_rule_id(check_id: Optional[str]) -> Optional[str]:
    """semgrep prefixes local-file rules with the dotted path to the rules file
    (e.g. 'drag0n_engine.adapters.rules.drag0n-js-eval'). For drag0n's own
    baseline rules, show just the rule id. Registry check_ids (python.flask.…)
    are left untouched."""
    if check_id and "." in check_id:
        tail = check_id.rsplit(".", 1)[-1]
        if tail.startswith("drag0n-"):
            return tail
    return check_id


def _to_finding(res: dict) -> Finding:
    extra = res.get("extra", {}) or {}
    metadata = extra.get("metadata", {}) or {}
    sev = _SEV.get((extra.get("severity") or "INFO").upper(), "informational")
    conf = _CONF.get((metadata.get("confidence") or "").upper(), 0.8)
    line = (res.get("start", {}) or {}).get("line")
    msg = (extra.get("message") or res.get("check_id") or "semgrep finding").strip()
    cwes = _cwes_of(metadata)

    # Use real source code snippet; fall back to semgrep's extracted lines
    # when the file can't be read.
    snippet = _read_source_snippet(res.get("path"), line)
    if not snippet or snippet.strip() in ("", "requires login"):
        snippet = (extra.get("lines") or "")[:1000] or None

    return Finding(
        title=(msg[:120] + ("…" if len(msg) > 120 else "")),
        target=res.get("path", "?"),
        source_tool="semgrep",
        evidence={
            "type": "code",
            "file": res.get("path"),
            "line": line,
            "rule": _clean_rule_id(res.get("check_id")),
            "snippet": snippet,
            "cwes": cwes or None,  # keep all; `cwe` is just the primary
        },
        cwe=cwes[0] if cwes else None,
        severity=sev,
        confidence=conf,
        status="candidate",
        remediation=metadata.get("fix") or extra.get("fix"),
        description=msg if len(msg) > 120 else None,  # full text when title was cut
    )


# drag0n's own bundled baseline ruleset: offline, no registry, no telemetry.
BASELINE_RULES = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules", "semgrep-baseline.yml")


def run(
    target: str,
    scope: Scope,
    config: str = "baseline",
    timeout: int = 900,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
    excludes: Optional[list[str]] = None,
    **kwargs,
) -> list[Finding]:
    """Run semgrep on `target` (a repo path). Raises ScopeError if out of scope.

    config defaults to "baseline" — drag0n's bundled offline ruleset (no registry,
    no telemetry). Pass "auto" for the semgrep registry (needs network), or any
    semgrep ruleset name / local path to override.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"semgrep refused '{target}': {reason}")

    # Offline-first default: resolve the bundled baseline to its on-disk path.
    if config in ("baseline", "", None):
        config = BASELINE_RULES

    # `--config auto` fetches rules from the semgrep registry over the network.
    # This is a TOOL-network concern, independent of DRAG0N_OFFLINE (which only
    # routes the LLM to a local model — the host may still have internet for
    # tools). Only refuse when the operator explicitly declares the tools
    # air-gapped via DRAG0N_TOOLS_OFFLINE, so "local LLM + online tools" (the
    # common case) still runs semgrep with registry rules.
    if config == "auto" and os.getenv("DRAG0N_TOOLS_OFFLINE", "0") in ("1", "true", "True"):
        raise RuntimeError(
            "semgrep --config auto needs network access to the semgrep registry, "
            "but DRAG0N_TOOLS_OFFLINE is set. Pass a local rules file/dir via "
            "config= (e.g. a cloned semgrep-rules checkout)."
        )

    # --metrics=off: never send telemetry to semgrep.dev (pure phone-home).
    cmd = [_binary(), "--config", config, "--metrics=off", "--json", "--quiet", target]
    # Skip byproduct/dep dirs (drag0n's own artifacts, .venv, caches). These are
    # NOT the project's source — real source, test fixtures included, is still
    # scanned; triaging deliberately-vulnerable fixtures stays the operator's call.
    for name in (excludes or []):
        cmd += ["--exclude", name]
    if extra_args:
        cmd += extra_args

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL,
    )
    try:
        results = json.loads(proc.stdout or "{}").get("results", [])
        findings = [_to_finding(r) for r in results]
    except json.JSONDecodeError:
        findings = []
    # Surface a real failure instead of silently reporting "0 findings". semgrep
    # exits non-zero (and logs [ERROR] on stderr) for config/ruleset/parse errors
    # — e.g. "Cannot create auto config when metrics are off". A tool that errored
    # must never be mistaken for clean code, so raise and let the scan report it as
    # a tool error (PARTIAL FAILURE) rather than returning an empty result.
    if proc.returncode != 0 and not findings:
        detail = (proc.stderr or proc.stdout or "").strip()[:500]
        raise RuntimeError(f"semgrep failed (exit {proc.returncode}, no usable output): {detail}")
    return findings
