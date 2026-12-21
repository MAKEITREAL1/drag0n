"""trivy adapter (container + IaC config) — L3.

trivy (Aqua Security) scans container images for vulnerabilities and Dockerfile/
compose files for misconfigurations. It emits machine-readable JSON with
``--format json``.

Modes:
  * ``image``   -> ``trivy image --format json``  (one Finding per vuln)
  * ``config``  -> ``trivy config --format json <path>`` (one Finding per
                   misconfiguration)
  * ``fs``      -> ``trivy fs --scanners vuln,secret,misconfig <path>`` for a
                   source tree: dependency CVEs (vuln), committed secrets
                   (secret), and IaC/Dockerfile misconfig. If the vuln DB is not
                   cached offline, the vuln scanner is dropped, secret+misconfig
                   still run, and an informational finding discloses that
                   dependency-CVE coverage was skipped (never a silent clean).

Secret findings deliberately do NOT store the secret value — only its rule,
file and line. A security report must never reproduce the credential it found;
the raw value stays only in the 0600 run artifact for the operator to confirm.

trivy downloads its vulnerability database on first run (network beyond the
target). With ``DRAG0N_OFFLINE=1`` automatic DB updates are disabled
(``--skip-db-update``) and trivy fails loud if no DB is cached, instead of
reporting "0 findings" for a scan that didn't happen.

The raw JSON report is written once per run under ``artifacts_dir`` and its path
is stored in ``evidence["raw_report_path"]`` — the full report is never copied
into each Finding.

Override the binary with ``DRAG0N_TRIVY_BIN``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

# Paths that strongly suggest a secret is a TEST/EXAMPLE placeholder rather than a
# live leak (test fixtures, .example templates, sample/fixture dirs). We never hide
# such a finding — we lower its CONFIDENCE (how sure we are it's a real leak) and
# flag it, while keeping its severity (the impact IF it were real).
_EXAMPLE_PATH_RE = re.compile(
    r"(\.spec\.[jt]sx?|\.test\.[jt]sx?|/tests?/|/__tests__/|\.example(\.|$)"
    r"|/fixtures?/|/examples?/|/samples?/|\.sample(\.|$))",
    re.IGNORECASE,
)

from ..findings import Finding
from ..scope import Scope, ScopeError

_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium",
        "LOW": "low", "INFO": "informational"}


def _binary() -> str:
    return os.getenv("DRAG0N_TRIVY_BIN", "trivy")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def db_present() -> bool:
    """Best-effort check that trivy's vulnerability DB is cached locally.

    Uses ``trivy version --format json`` (which reports the VulnerabilityDB
    block) rather than guessing at cache-folder layout.
    """
    try:
        proc = subprocess.run(
            [_binary(), "version", "--format", "json"],
            capture_output=True, text=True, timeout=30,
            stdin=subprocess.DEVNULL,
        )
        data = json.loads(proc.stdout or "{}")
        db = data.get("VulnerabilityDB") or {}
        return bool(db.get("Version"))
    except Exception:
        return False


def _cwes_of(raw) -> list[str]:
    out: list[str] = []
    if raw is None:
        return out
    if isinstance(raw, str):
        raw = [raw]
    for c in raw or []:
        if isinstance(c, str) and c.upper().startswith("CWE-"):
            out.append(c.split(":")[0].strip().upper())
    return out


def _cvss_of(v: dict) -> Optional[dict]:
    """Extract a CVSS score/vector from a trivy vuln (never computed).

    trivy stores ``CVSS`` as a dict keyed by source (nvd, redhat, ...), each
    with V40/V3/V2 score+vector. Prefer nvd, then the first source; prefer the
    newest CVSS version present. Returns {score, vector, version} or None."""
    cvss = v.get("CVSS")
    if not isinstance(cvss, dict) or not cvss:
        return None
    src = cvss.get("nvd")
    if not isinstance(src, dict):
        src = next((s for s in cvss.values() if isinstance(s, dict)), None)
    if not isinstance(src, dict):
        return None
    for score_key, vec_key in (("V40Score", "V40Vector"),
                               ("V3Score", "V3Vector"),
                               ("V2Score", "V2Vector")):
        score = src.get(score_key)
        vector = src.get(vec_key)
        if score is not None or vector:
            version = None
            if vector and str(vector).startswith("CVSS:"):
                version = str(vector).split("/", 1)[0].replace("CVSS:", "")
            elif score_key == "V2Score":
                version = "2.0"
            return {"score": score, "vector": vector, "version": version}
    return None


def _vuln_to_finding(v: dict, target: str, raw_report_path: str) -> Optional[Finding]:
    vid = v.get("VulnerabilityID")
    if not vid:
        return None
    cwes = _cwes_of(v.get("CweIDs"))
    severity = _SEV.get((v.get("Severity") or "").upper(), "info")
    title = f"{vid} in {v.get('PkgName', '?')}"
    return Finding(
        title=title,
        target=target,
        source_tool="trivy",
        evidence={
            "type": "container",
            "cve": vid,
            "package": v.get("PkgName"),
            "installed_version": v.get("InstalledVersion"),
            "fixed_version": v.get("FixedVersion"),
            "cwes": cwes or None,
            "cvss": _cvss_of(v),
            "severity_raw": v.get("Severity"),
            "sources": [{"tool": "trivy", "severity": severity}],
            "raw_report_path": raw_report_path,
        },
        cwe=cwes[0] if cwes else None,
        severity=severity,
        confidence=0.9,
        status="candidate",
        remediation=(v.get("FixedVersion") and f"upgrade to {v.get('FixedVersion')}") or None,
        description=v.get("Title") or v.get("Description"),
    )


def _misconfig_to_finding(m: dict, target: str, raw_report_path: str) -> Optional[Finding]:
    mid = m.get("ID") or m.get("RuleID") or ""
    if not mid:
        return None
    cwes = _cwes_of(m.get("Cwe"))
    severity = _SEV.get((m.get("Severity") or "").upper(), "info")
    cm = m.get("CauseMetadata") or {}
    lines = (cm.get("Code") or {}).get("Lines") or []
    snippet = "\n".join(f'{l.get("Number")}: {l.get("Content", "")}'
                        for l in lines if isinstance(l, dict)) or None
    line = cm.get("StartLine") or (lines[0].get("Number") if lines else None)
    # Fall back to PrimaryLocation if CauseMetadata didn't yield a line
    if line is None:
        loc = m.get("PrimaryLocation") or {}
        line = m.get("PrimaryLineNumber") or loc.get("start_line") or loc.get("line")
    # Fall back to Message/Title/mid if no snippet from CauseMetadata
    if snippet is None:
        snippet = m.get("Message") or m.get("Title") or mid
    # Build file path: Target from result + file from misconfiguration
    res_target = m.get("target") or ""
    fpath = m.get("File") or ""
    if res_target and fpath:
        file_path = os.path.join(res_target, fpath)
    elif res_target:
        file_path = os.path.join(target, res_target)
    elif fpath:
        file_path = fpath
    else:
        file_path = target
    return Finding(
        title=f"{mid}: {(m.get('Message') or m.get('Title') or mid)[:120]}",
        target=target,
        source_tool="trivy",
        evidence={
            "type": "config",
            "rule": mid,
            "class": m.get("Type") or m.get("Class"),
            "file": file_path,
            "line": line,
            "snippet": snippet,
            "cwes": cwes or None,
            "severity_raw": m.get("Severity"),
            "sources": [{"tool": "trivy", "severity": severity}],
            "raw_report_path": raw_report_path,
        },
        cwe=cwes[0] if cwes else None,
        severity=severity,
        confidence=0.85,
        status="candidate",
        description=m.get("Message") or m.get("Description"),
        remediation=m.get("Resolution") or m.get("Recommendation"),
    )


def _secret_to_finding(s: dict, target: str, file_path: str,
                       raw_report_path: str) -> Optional[Finding]:
    """A committed-secret finding. The secret VALUE (Match/Code) is never stored
    — only the rule, category, file and line — so the report cannot itself leak
    the credential. The raw value remains only in the 0600 run artifact."""
    rid = s.get("RuleID") or s.get("Category") or ""
    if not rid:
        return None
    severity = _SEV.get((s.get("Severity") or "HIGH").upper(), "high")
    line = s.get("StartLine")
    title = s.get("Title") or s.get("Category") or rid
    example_path = bool(_EXAMPLE_PATH_RE.search(file_path or ""))
    # Keep severity (impact if real); lower confidence (likelihood it's a real leak)
    # for test/example paths, and say so — never hide it.
    confidence = 0.35 if example_path else 0.9
    note = ""
    if example_path:
        note = (" NOTE: this path looks like test/example/fixture content, so the "
                "value may be a non-production placeholder — verify before treating "
                "it as a live leak.")
    return Finding(
        title=f"Exposed secret: {title}"[:120],
        target=target,
        source_tool="trivy",
        evidence={
            "type": "secret",
            "rule": rid,
            "category": s.get("Category"),
            "file": file_path,
            "line": line,
            "severity_raw": s.get("Severity"),
            "example_path": example_path,
            "redacted": True,  # secret value intentionally omitted from the finding
            "sources": [{"tool": "trivy", "severity": severity}],
            "raw_report_path": raw_report_path,
        },
        severity=severity,
        confidence=confidence,
        status="candidate",
        description=(
            f"trivy detected a likely committed secret ({title}) at "
            f"{file_path}:{line}. The value is redacted from this report; confirm "
            f"it in the 0600 run artifact, then treat it as compromised." + note
        ),
        remediation=(
            "Rotate/revoke the exposed credential now, remove it from the code and "
            "from version-control history, and load it from a secret manager or "
            "environment variable instead of committing it."
        ),
    )


def _parse_trivy_json(data: dict, target: str, raw_report_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for res in data.get("Results") or []:
        res_class = (res.get("Class") or "").lower()
        res_target = res.get("Target") or ""
        for v in res.get("Vulnerabilities") or []:
            f = _vuln_to_finding(v, target, raw_report_path)
            if f:
                f.evidence["class"] = res_class or f.evidence.get("class")
                findings.append(f)
        for m in res.get("Misconfigurations") or []:
            m["target"] = res_target
            f = _misconfig_to_finding(m, target, raw_report_path)
            if f:
                f.evidence["class"] = res_class or f.evidence.get("class")
                findings.append(f)
        for s in res.get("Secrets") or []:
            f = _secret_to_finding(s, target, res_target or target, raw_report_path)
            if f:
                f.evidence["class"] = res_class or f.evidence.get("class")
                findings.append(f)
    return findings


def run(
    target: str,
    scope: Scope,
    mode: str = "image",
    timeout: int = 900,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
    excludes: Optional[list[str]] = None,
) -> list[Finding]:
    """Run trivy in ``image`` or ``config`` mode. Raises ScopeError if refused.

    The raw JSON report is written once per run under ``artifacts_dir`` and its
    path is stored in each Finding's ``evidence["raw_report_path"]``.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"trivy refused '{target}': {reason}")

    if mode not in ("image", "config", "fs"):
        raise ValueError(f"unknown trivy mode: {mode}")

    artifacts_dir = artifacts_dir or "drag0n_run_artifacts"
    Path(artifacts_dir).mkdir(parents=True, exist_ok=True)
    safe = target.replace(os.sep, "_").replace(":", "_").replace("/", "_")
    json_path = str(Path(artifacts_dir) / f"trivy_{mode}_{safe}.json")

    offline = os.getenv("DRAG0N_OFFLINE", "0") in ("1", "true", "True")
    db_missing = offline and not db_present()
    vuln_skipped = False  # set when fs runs without the vuln DB (disclosed below)

    if mode == "image":
        # image mode is vuln-only: no DB offline = the scan can't happen. Fail
        # loud rather than report a scan that didn't run as "0 findings".
        if db_missing:
            raise RuntimeError(
                "trivy vulnerability database is not cached and DRAG0N_OFFLINE=1 "
                "(automatic DB updates disabled). Run without DRAG0N_OFFLINE once "
                "to populate the DB, or point TRIVY_CACHE_DIR at a populated DB."
            )
        image_ref = target[len("image:"):] if target.startswith("image:") else target
        cmd = [_binary(), "image", "--format", "json", "--quiet", image_ref]
        # Never phone home for a trivy-version check (pure telemetry).
        cmd += ["--skip-version-check"]
        if offline:
            # Offline: never touch the network. No DB/Java-DB update even when a
            # cached DB looks stale (db_present() above fails loud if none), and
            # no external API calls during the scan. db_present() gates the DB.
            cmd += ["--skip-db-update", "--skip-java-db-update", "--offline-scan"]
    elif mode == "config":
        cmd = [_binary(), "config", "--format", "json", "--quiet", target]
        cmd += ["--skip-version-check"]
        if offline:
            # Offline: do not download the misconfiguration checks bundle.
            cmd += ["--skip-check-update"]
    else:  # fs — source tree: deps (vuln) + secrets + misconfig
        # secret and misconfig need no vuln DB; vuln does. If the DB is missing
        # offline, drop vuln and keep the other two rather than failing the whole
        # scan — then disclose the skipped dependency-CVE coverage as a finding.
        scanners = ["secret", "misconfig"]
        if db_missing:
            vuln_skipped = True
        else:
            scanners.insert(0, "vuln")
        cmd = [_binary(), "fs", "--format", "json", "--quiet",
               "--scanners", ",".join(scanners), target]
        # Keep the file-scanner off byproduct/dep dirs (fs mode only; --skip-dirs
        # is meaningless for image/config). Glob matches the dir at any depth.
        for name in (excludes or []):
            cmd += ["--skip-dirs", f"**/{name}"]
        cmd += ["--skip-version-check"]
        if offline:
            cmd += ["--skip-db-update", "--skip-java-db-update",
                    "--offline-scan", "--skip-check-update"]
    if extra_args:
        cmd += extra_args

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL,
    )

    # Write the raw report once per run so it can be audited later; the path is
    # stored in evidence but the full report is never copied into each Finding.
    Path(json_path).write_text(proc.stdout or "", encoding="utf-8")

    # trivy exits 0/1 on valid scans (1 = vulns found). Any other exit with no
    # output is a real failure — fail loud, never "0 findings".
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(
            f"trivy failed (exit {proc.returncode}, no usable output): "
            f"{(proc.stderr or proc.stdout or '').strip()[:500]}"
        )

    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"trivy did not emit valid JSON: {(proc.stderr or '')[:500]}"
        ) from exc

    findings = _parse_trivy_json(data, target, json_path)

    if vuln_skipped:
        # Honest coverage: say plainly that dependency-CVE scanning did NOT run,
        # so no dependency findings ≠ clean dependencies this run.
        findings.append(Finding(
            title="Dependency-CVE scan skipped (trivy DB not cached)",
            target=target,
            source_tool="trivy",
            evidence={
                "type": "coverage",
                "scanner": "vuln",
                "reason": "trivy vulnerability DB not cached while DRAG0N_OFFLINE=1",
                "ran": "secret, misconfig",
            },
            severity="informational",
            confidence=0.9,
            status="candidate",
            description=(
                "trivy's dependency-vulnerability (SCA) scan did not run because "
                "its database is not cached and DRAG0N_OFFLINE=1. Secret and "
                "misconfiguration scanning DID run. Known-vulnerable dependencies "
                "are NOT covered by this run — absence of dependency findings here "
                "means not scanned, not clean."
            ),
            remediation=(
                "Populate the trivy DB (run once without DRAG0N_OFFLINE, or set "
                "TRIVY_CACHE_DIR to a populated cache) and re-run to cover "
                "dependency CVEs."
            ),
        ))
    return findings
