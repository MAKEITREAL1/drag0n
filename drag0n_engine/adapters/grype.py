"""grype adapter (container vulnerabilities) — L3.

grype (Anchore) scans container images and filesystems for vulnerabilities and
emits machine-readable JSON with ``-o json`` (to stdout).

Output is one Finding per vulnerability match (CVE id, package,
installed/fixed version, severity, CweIDs). Package name/version come from the
match's ``artifact``; ``cwes`` is a list of dicts ``[{'cwe': 'CWE-120', ...}]``.

grype downloads its vulnerability database on first run (network beyond the
target). With ``DRAG0N_OFFLINE=1`` automatic DB updates are disabled and grype
fails loud if no DB is cached.

The raw JSON report is written once per run under ``artifacts_dir`` and its path
is stored in ``evidence["raw_report_path"]`` — the full report is never copied
into each Finding.

Override the binary with ``DRAG0N_GRYPE_BIN``.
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

_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
        "LOW": "low", "INFO": "informational", "NEGLIGIBLE": "informational", "UNKNOWN": "informational"}


def _binary() -> str:
    return os.getenv("DRAG0N_GRYPE_BIN", "grype")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def db_status() -> dict | None:
    """Best-effort check of grype's vulnerability DB status.

    Uses ``grype db status --output json`` (machine-readable).  Returns a dict
    with keys like ``valid``, ``error``, ``built``, etc.  Returns None if the
    command can't be run.
    """
    try:
        proc = subprocess.run(
            [_binary(), "db", "status", "--output", "json"],
            capture_output=True, text=True, timeout=30,
            stdin=subprocess.DEVNULL,
        )
        data = json.loads(proc.stdout or "{}")
        return data
    except Exception:
        return None


def db_present() -> bool:
    """True only if grype's vulnerability DB exists *and* is valid (not expired).

    Returns False only if db_status() explicitly reports the DB as invalid.
    Returns True if status is unknown (e.g., binary doesn't support
    ``db status``), so we don't falsely reject a working scan.
    """
    status = db_status()
    if status is None:
        return True
    if "valid" in status:
        return bool(status["valid"])
    return True


def _cvss_of(vuln: dict) -> Optional[dict]:
    """Extract a CVSS score/vector from a grype vulnerability (never computed).

    grype stores ``cvss`` as a list of entries, each with version/vector and a
    ``metrics.baseScore``. Prefer a Primary entry, else the newest version.
    Returns {score, vector, version} or None."""
    items = vuln.get("cvss")
    if not isinstance(items, list) or not items:
        return None

    def _ver(x):
        try:
            return float(x.get("version") or 0)
        except (TypeError, ValueError):
            return 0.0

    chosen = next((it for it in items
                   if isinstance(it, dict) and it.get("type") == "Primary"), None)
    if chosen is None:
        dicts = [it for it in items if isinstance(it, dict)]
        chosen = max(dicts, key=_ver) if dicts else None
    if not isinstance(chosen, dict):
        return None
    metrics = chosen.get("metrics")
    score = metrics.get("baseScore") if isinstance(metrics, dict) else None
    vector = chosen.get("vector")
    version = chosen.get("version")
    if score is None and not vector:
        return None
    return {"score": score, "vector": vector, "version": version}


def _cwes_of(raw) -> list[str]:
    out: list[str] = []
    if raw is None:
        return out
    if isinstance(raw, str):
        raw = [raw]
    for c in raw or []:
        cwe = None
        if isinstance(c, dict):
            cwe = c.get("cwe")
        elif isinstance(c, str):
            cwe = c
        if isinstance(cwe, str) and cwe.upper().startswith("CWE-"):
            out.append(cwe.split(":")[0].strip().upper())
    return out


def run(
    target: str,
    scope: Scope,
    timeout: int = 900,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
) -> list[Finding]:
    """Run ``grype -o json`` against an image or filesystem target.
    Raises ScopeError if refused.

    The raw JSON report is written once per run under ``artifacts_dir`` and its
    path is stored in each Finding's ``evidence["raw_report_path"]``.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"grype refused '{target}': {reason}")

    offline = os.getenv("DRAG0N_OFFLINE", "0") in ("1", "true", "True")
    if offline:
        status = db_status()
        if status and status.get("valid"):
            pass  # DB is valid, proceed
        elif status and not status.get("valid"):
            err = status.get("error", "unknown error")
            raise RuntimeError(
                f"grype vulnerability database is EXPIRED and DRAG0N_OFFLINE=1 "
                f"({err}). Run `grype db update` once without DRAG0N_OFFLINE "
                "to refresh the database, or point GRYPE_DB_CACHE_DIR at a "
                "populated DB."
            )
        else:
            raise RuntimeError(
                "grype vulnerability database is not cached and DRAG0N_OFFLINE=1 "
                "(automatic DB updates disabled). Run `grype db update` once without "
                "DRAG0N_OFFLINE, or point GRYPE_DB_CACHE_DIR at a populated DB."
            )

    artifacts_dir = artifacts_dir or "drag0n_run_artifacts"
    Path(artifacts_dir).mkdir(parents=True, exist_ok=True)
    safe = target.replace(os.sep, "_").replace(":", "_").replace("/", "_")
    json_path = str(Path(artifacts_dir) / f"grype_{safe}.json")

    image_ref = target[len("image:"):] if target.startswith("image:") else target
    cmd = [_binary(), image_ref, "-o", "json", "--quiet"]

    env = os.environ.copy()
    # Never phone home for an app-version check on startup (pure telemetry).
    env["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
    if offline:
        env["GRYPE_DB_AUTO_UPDATE"] = "false"
    max_age_days = scope.limits.grype_max_db_age_days
    if max_age_days is not None:
        env["GRYPE_DB_MAX_ALLOWED_BUILT_AGE"] = f"{max_age_days * 24}h0m0s"

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL, env=env,
    )

    text = proc.stdout or ""

    # Write the raw report once per run so it can be audited later; the path is
    # stored in evidence but the full report is never copied into each Finding.
    Path(json_path).write_text(text, encoding="utf-8")

    if not text.strip():
        raise RuntimeError(
            f"grype failed (exit {proc.returncode}, no usable output): "
            f"{(proc.stderr or proc.stdout or '').strip()[:500]}"
        )

    try:
        data = json.loads(text or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"grype did not emit valid JSON: {(proc.stderr or '')[:500]}"
        ) from exc
    if not isinstance(data, dict):
        data = {}

    findings: list[Finding] = []
    for m in data.get("matches") or []:
        vuln = m.get("vulnerability") or {}
        artifact = m.get("artifact") or {}
        vid = vuln.get("id") or ""
        if not vid:
            continue
        cwes = _cwes_of(vuln.get("cwes"))
        severity = _SEV.get((vuln.get("severity") or "").upper(), "info")
        fix = vuln.get("fix") or {}
        fix_versions = fix.get("versions") if isinstance(fix, dict) else None

        # Record match type(s) from matchDetails for confidence normalization
        # in the L4 verify pipeline.  Use the strongest match type for
        # confidence; keep all types in evidence for auditing.
        match_details = m.get("matchDetails") or []
        match_types = [d.get("type") for d in match_details if d.get("type")]
        match_type = match_types[0] if match_types else None

        findings.append(
            Finding(
                title=f"{vid} in {artifact.get('name', '?')}",
                target=target,
                source_tool="grype",
                evidence={
                    "type": "container",
                    "cve": vid,
                    "package": artifact.get("name"),
                    "installed_version": artifact.get("version"),
                    "fixed_version": fix_versions[0] if isinstance(fix_versions, list) and fix_versions else None,
                    "cwes": cwes or None,
                    "cvss": _cvss_of(vuln),
                    "severity_raw": vuln.get("severity"),
                    "match_type": match_type,
                    "match_types": match_types or None,
                    "sources": [{"tool": "grype", "severity": severity}],
                    "raw_report_path": json_path,
                },
                cwe=cwes[0] if cwes else None,
                severity=severity,
                confidence=0.9,
                status="candidate",
                description=vuln.get("description") or vuln.get("advisory"),
                remediation=(
                    f"upgrade to {fix_versions[0]}"
                    if isinstance(fix_versions, list) and fix_versions
                    else None
                ),
            )
        )
    return findings
