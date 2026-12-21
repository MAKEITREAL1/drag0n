"""gitleaks adapter — committed-secret detection across FULL GIT HISTORY.

Why it matters: trivy fs scans the working tree, so a secret that was committed and
later deleted is invisible to it — yet it still sits in the git history and is one of
the most common real-world leaks. gitleaks walks every commit and finds those.

Like the trivy secret path, the secret VALUE is NEVER stored — only the rule, file,
line, and the short commit hash — so the finding (and the report) cannot itself leak
the credential. Override the binary with ``DRAG0N_GITLEAKS_BIN``.

Honest degrade: if gitleaks is not installed, or the target is not a git repository,
run() returns a single coverage finding that says the history scan did NOT happen —
never a silent "0 secrets".
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from ..findings import Finding
from ..scope import Scope, ScopeError


def _binary() -> str:
    return os.getenv("DRAG0N_GITLEAKS_BIN", "gitleaks")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def _is_git_repo(path: str) -> bool:
    root = Path(path)
    return (root / ".git").exists() or (root.is_dir() and (root / ".git").is_dir())


def _coverage(target: str, note: str) -> Finding:
    return Finding(
        title="Git-history secret scan NOT run",
        target=target, source_tool="gitleaks",
        evidence={"type": "coverage", "stage": "gitleaks-history", "ran": False, "reason": note},
        severity="informational", confidence=0.9, status="candidate",
        description=(f"gitleaks did not scan git history: {note}. Secrets committed and later "
                     f"deleted would not be detected — treat as a coverage gap, not a clean result."),
    )


def _to_finding(item: dict, target: str) -> Finding:
    rule = item.get("RuleID") or item.get("Rule") or "secret"
    desc = (item.get("Description") or rule)
    file = item.get("File") or item.get("SymlinkFile") or "?"
    line = item.get("StartLine")
    commit = (item.get("Commit") or "")[:8]
    date = item.get("Date") or ""
    return Finding(
        title=f"Exposed secret in git history: {desc}"[:120],
        target=target, source_tool="gitleaks",
        evidence={
            "type": "secret",
            "git_history": True,            # distinguishes from trivy's working-tree scan
            "rule": rule,
            "file": file,
            "line": line,
            "commit": commit,
            "date": date,
            "redacted": True,               # secret value intentionally omitted
        },
        cwe="CWE-798", severity="high", confidence=0.85, status="candidate",
        description=(f"gitleaks found a likely committed secret ({rule}) at {file}:{line} "
                     f"in commit {commit or '?'}. The value is NOT stored. It remains in "
                     f"history even if deleted from the current tree."),
        remediation=("Rotate the credential immediately (assume it is compromised), purge it "
                     "from history (git-filter-repo / BFG), and load secrets from a manager, "
                     "never from committed files."),
    )


def run(target: str, scope: Scope, timeout: int = 900,
        artifacts_dir: Optional[str] = None, **kwargs) -> list[Finding]:
    """Scan `target`'s git history for secrets. Raises ScopeError if out of scope.
    Returns secret findings (values redacted), or a single coverage finding on degrade."""
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"gitleaks refused '{target}': {reason}")

    if not is_available():
        return [_coverage(target, f"the '{_binary()}' binary is not installed")]
    if not _is_git_repo(target):
        return [_coverage(target, "target is not a git repository")]

    artifacts_dir = artifacts_dir or "drag0n_run_artifacts"
    Path(artifacts_dir).mkdir(parents=True, exist_ok=True)
    safe = target.replace(os.sep, "_").replace(":", "_").replace("/", "_")
    report_path = str(Path(artifacts_dir) / f"gitleaks_{safe}.json")

    # `detect` walks git history. --exit-code 0 so "leaks found" isn't treated as an
    # error; a return code > 1 is a real failure. --redact keeps secrets out of the
    # report file too (defence in depth; we also never read the value).
    cmd = [_binary(), "detect", "--source", target, "--report-format", "json",
           "--report-path", report_path, "--redact", "--no-banner", "--exit-code", "0"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                              check=False, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [_coverage(target, f"gitleaks failed to run ({type(e).__name__})")]
    if proc.returncode not in (0, 1):
        return [_coverage(target, f"gitleaks exited {proc.returncode}: {(proc.stderr or '')[:160]}")]

    try:
        items = json.loads(Path(report_path).read_text() or "[]")
    except (OSError, json.JSONDecodeError):
        return [_coverage(target, "gitleaks report could not be read/parsed")]
    if not isinstance(items, list):
        items = []

    # Dedup by (rule, file, line) — the same secret across many commits is one leak.
    seen, findings = set(), []
    for it in items:
        key = (it.get("RuleID"), it.get("File"), it.get("StartLine"))
        if key in seen:
            continue
        seen.add(key)
        findings.append(_to_finding(it, target))
    return findings
