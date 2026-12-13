"""vulnhuntr adapter (deep white-box, Python-only) — L3.

vulnhuntr (Protect AI, AGPL-3.0) uses an LLM + static call-chain analysis to find
remotely exploitable bugs in Python code and writes a PoC + confidence score.

It emits machine-readable JSON via ``--json`` (one object per finding with
``rule_id``, ``title``, ``severity``, ``confidence_score`` (0-10), ``file_path``,
``description``, ``analysis``, ``poc``, ``cwe_id``, ``cwe_name``). We parse that
JSON and keep the raw report path in ``evidence["raw_report_path"]`` — the full
report is never copied into each Finding.

Two things make this adapter different from nuclei/semgrep:

  1. It spends money on ITS OWN LLM, through its own key — not through drag0n's
     Router. So drag0n's Router spend cap does NOT meter vulnhuntr. Because it's
     slow and billable, it is opt-in (the supervisor only runs it with --deep)
     and, offline, it is pointed at Ollama.

  2. It scans Python source repos, not container images — the supervisor only
     schedules it for code targets that actually contain Python.

Install vulnhuntr separately (pipx/docker). Override the binary with
DRAG0N_VULNHUNTR_BIN.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from ..findings import Finding
from ..scope import Scope, ScopeError

# vulnhuntr severity (already lowercase) is kept in evidence["vulnhuntr_severity"],
# but Finding.severity is derived from the rule_id impact instead (see below).
_SEV = {"critical": "critical", "high": "high", "medium": "medium",
        "low": "low", "info": "informational"}

# rule_id impact codes -> our severity.  vulnhuntr's own ``severity`` field is
# intentionally *not* used for Finding.severity.
_IMPACT_SEVERITY = {
    "RCE": "critical",
    "AFO": "high", "SQLI": "high", "LFI": "high", "SSRF": "high",
    "XSS": "medium", "IDOR": "medium",
}


def _binary() -> str:
    return os.getenv("DRAG0N_VULNHUNTR_BIN", "vulnhuntr")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


# API providers and the env var that must hold their key.  ollama needs no key.
_API_KEY_ENV = {"claude": "ANTHROPIC_API_KEY",
                "gpt": "OPENAI_API_KEY",
                "openrouter": "OPENROUTER_API_KEY"}
_ALLOWED_LLM = {"claude", "gpt", "openrouter", "ollama"}


def _impact_severity(rule_id: Optional[str], title: Optional[str]) -> Optional[str]:
    """Derive Finding.severity from the rule_id impact, not vulnhuntr's field."""
    text = f"{rule_id or ''} {title or ''}".upper()
    for code, sev in _IMPACT_SEVERITY.items():
        if code in text:
            return sev
    return None


def run(
    target: str,
    scope: Scope,
    llm: Optional[str] = None,
    analyze: Optional[str] = None,
    min_confidence: float = 7.0,   # vulnhuntr's own guidance: <7 likely noise
    timeout: int = 1800,
    artifacts_dir: Optional[str] = None,
) -> list[Finding]:
    """Run vulnhuntr on an in-scope Python repo. Raises ScopeError if refused.

    ``min_confidence`` is on vulnhuntr's 0-10 scale; findings below it are
    dropped. The raw JSON report is written once per run under ``artifacts_dir``
    (default ``drag0n_run_artifacts``) and its path is stored in
    ``evidence["raw_report_path"]`` — the full report is never copied into each
    Finding.

    Provider selection:
      * ``claude``/``gpt``/``openrouter`` require the matching API key env var.
      * ``ollama`` needs no key (offline mode).
      * ``claude-code``/``codex``/``gemini-cli``/``qwen-code`` are refused.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"vulnhuntr refused '{target}': {reason}")

    if llm is None:
        llm = "ollama" if os.getenv("DRAG0N_OFFLINE", "0") in ("1", "true", "True") else "claude"

    llm = llm.strip().lower()
    if llm not in _ALLOWED_LLM:
        raise RuntimeError(
            f"vulnhuntr LLM '{llm}' is not supported. "
            f"Allowed providers: {', '.join(sorted(_ALLOWED_LLM))}."
        )
    key_env = _API_KEY_ENV.get(llm)
    if key_env is not None and not os.getenv(key_env):
        raise RuntimeError(
            f"vulnhuntr provider '{llm}' requires the {key_env} environment "
            f"variable to be set. vulnhuntr exits 0 with 'no vulnerabilities' "
            f"without a key, which would look like a clean scan."
        )

    # --budget is always passed so vulnhuntr respects drag0n's spend cap;
    # -l is explicit so the provider can never silently fall back.
    spend_cap = scope.limits.spend_cap_usd

    artifacts_dir = artifacts_dir or "drag0n_run_artifacts"
    # Make absolute so the subprocess (which runs in a temp cwd) and the parent
    # (which reads back in the original cwd) agree on the path.
    artifacts_dir = os.path.abspath(artifacts_dir)
    Path(artifacts_dir).mkdir(parents=True, exist_ok=True)
    safe = target.replace(os.sep, "_").replace(":", "_").replace("/", "_")
    json_path = str(Path(artifacts_dir) / f"vulnhuntr_{safe}.json")

    # Run in a temporary directory so vulnhuntr cannot read/write outside it.
    tmpdir = tempfile.TemporaryDirectory(prefix="drag0n-vulnhuntr-")
    try:
        cmd = [_binary(), "-r", target, "-l", llm, "--budget", str(spend_cap),
               "--json", json_path]
        if analyze:
            cmd += ["-a", analyze]

        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout,
            check=False, cwd=tmpdir.name, stdin=subprocess.DEVNULL,
        )

        # vulnhuntr may exit non-zero on some errors; if no JSON was written,
        # fail loud rather than reporting "0 findings" for a scan that didn't
        # happen.
        if not Path(json_path).exists():
            raise RuntimeError(
                f"vulnhuntr did not write a JSON report (exit {proc.returncode}): "
                f"{(proc.stderr or proc.stdout or '').strip()[:500]}"
            )

        try:
            data = json.loads(Path(json_path).read_text())
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"vulnhuntr did not emit valid JSON: {(proc.stderr or '')[:500]}"
            ) from exc

        findings: list[Finding] = []
        for f in data.get("findings") or []:
            score = f.get("confidence_score")
            if score is None:
                continue
            try:
                score = float(score)
            except (TypeError, ValueError):
                continue
            if score * 1.0 < min_confidence:
                continue
            cwe = f.get("cwe_id")
            if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
                cwe = cwe.split(":")[0].strip().upper()
            elif cwe is not None:
                cwe = str(cwe)
            rule_id = f.get("rule_id") or ""
            title = f.get("title") or ""
            # Severity comes from the rule_id impact; vulnhuntr's own field is
            # kept in evidence for reference.
            severity = _impact_severity(rule_id, title)
            vulnhuntr_severity = _SEV.get((f.get("severity") or "info").lower(),
                                          "info")
            if severity is None:
                severity = vulnhuntr_severity
            evidence = {
                "type": "code",
                "file": f.get("file_path") or target,
                "rule": rule_id,
                "line": (f.get("location") or {}).get("start_line"),
                "poc": f.get("poc"),
                "cwe_id": cwe,
                "cwe_name": f.get("cwe_name"),
                "confidence_score": score,
                "vulnhuntr_severity": vulnhuntr_severity,
                "sources": [{"tool": "vulnhuntr", "severity": severity}],
                "raw_report_path": json_path,
            }
            findings.append(
                Finding(
                    title=f.get("title") or rule_id or "vulnhuntr finding",
                    target=target,
                    source_tool="vulnhuntr",
                    evidence=evidence,
                    cwe=cwe,
                    severity=severity,
                    confidence=round(score / 10.0, 2),
                    status="candidate",
                    description=f.get("analysis") or f.get("description"),
                    remediation=None,
                )
            )
        return findings
    finally:
        tmpdir.cleanup()
