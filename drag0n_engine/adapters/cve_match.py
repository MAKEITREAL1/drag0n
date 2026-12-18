"""Version -> CVE correlation (offline, via grype's vulnerability DB).

Most scanners answer "what did a probe find?". This module answers the other
half: "this service is running <product> <version> — what CVEs are known for
that version?". It is the safe, honest counterpart to active scanning:

  * It sends NOTHING to the target. It takes a (product, version) fingerprint
    the operator already has (from a banner, an error page, a prior scan),
    synthesizes a CPE, and matches it against grype's OFFLINE vulnerability DB
    (the same DB the container scanner already uses).
  * Every result is a ``candidate`` finding, never ``validated``. A version
    match proves the version is in a CVE's affected range — NOT that the target
    is exploitable (that almost always depends on configuration). The finding
    text says so plainly, so an operator never mistakes "known CVE for this
    version" for "confirmed vulnerability".

This is deliberately the same discipline as the rest of drag0n: offline by
default, no silent network calls, and honest about what a result does and does
not prove.
"""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from ..findings import Finding
# Reuse the container grype adapter's helpers so offline handling, severity
# mapping and CVSS extraction stay identical across both code paths.
from . import grype as _grype


# Minimal product -> (vendor, product) map for CPE synthesis. CPE needs a
# vendor; a bare product name usually isn't enough. This is a starter set of
# common network-facing services; unknown products fall back to vendor==product
# (correct for many single-vendor projects, e.g. nginx) and still match when
# grype's DB uses that form. Operators can override with an explicit --cpe.
_VENDOR_MAP: dict[str, tuple[str, str]] = {
    "tomcat": ("apache", "tomcat"),
    "apache": ("apache", "http_server"),
    "httpd": ("apache", "http_server"),
    "apache httpd": ("apache", "http_server"),
    "nginx": ("f5", "nginx"),
    "openssh": ("openbsd", "openssh"),
    "ssh": ("openbsd", "openssh"),
    "exim": ("exim", "exim"),
    "dovecot": ("dovecot", "dovecot"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
    "pureftpd": ("pureftpd", "pure-ftpd"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "proftpd": ("proftpd", "proftpd"),
    "postfix": ("postfix", "postfix"),
    "php": ("php", "php"),
    "openssl": ("openssl", "openssl"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "jenkins": ("jenkins", "jenkins"),
    "wordpress": ("wordpress", "wordpress"),
    "jquery": ("jquery", "jquery"),
}


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def vendor_product(product: str, vendor: Optional[str] = None) -> tuple[str, str]:
    """Resolve (vendor, product) for CPE. An explicit vendor always wins; else
    look up the starter map; else fall back to vendor==product (common for
    single-vendor open-source projects)."""
    p = _norm(product).replace(" ", "_")
    if vendor:
        return _norm(vendor).replace(" ", "_"), p
    mapped = _VENDOR_MAP.get(_norm(product))
    if mapped:
        return mapped
    return p, p


def build_cpe(product: str, version: str, vendor: Optional[str] = None) -> str:
    """Build a CPE 2.3 string for a product/version fingerprint."""
    v, p = vendor_product(product, vendor)
    ver = _norm(version).replace(" ", "_") or "*"
    return f"cpe:2.3:a:{v}:{p}:{ver}:*:*:*:*:*:*:*"


def _synthetic_sbom(product: str, version: str, cpe: str) -> dict:
    """A minimal CycloneDX SBOM carrying one component with the synthesized CPE.
    grype matches CVEs off the component's ``cpe`` with no target contact."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{
            "type": "application",
            "name": _norm(product) or "unknown",
            "version": version,
            "cpe": cpe,
        }],
    }


def _epss_of(vuln: dict) -> Optional[float]:
    """Best-effort EPSS probability from a grype vulnerability entry."""
    items = vuln.get("epss")
    if isinstance(items, list) and items and isinstance(items[0], dict):
        val = items[0].get("epss")
    elif isinstance(items, dict):
        val = items.get("epss")
    else:
        val = None
    try:
        return float(val) if val is not None else None
    except (TypeError, ValueError):
        return None


def _is_kev(vuln: dict) -> bool:
    """Best-effort 'known exploited' (CISA KEV) flag from a grype entry."""
    kev = vuln.get("knownExploited") or vuln.get("kev")
    if isinstance(kev, list):
        return len(kev) > 0
    return bool(kev)


def match(product: str, version: str, *, vendor: Optional[str] = None,
          cpe: Optional[str] = None, timeout: int = 300,
          artifacts_dir: Optional[str] = None,
          on_event=None) -> list[Finding]:
    """Correlate (product, version) against grype's offline DB and return one
    ``candidate`` Finding per known CVE. Sends nothing to any target.

    Raises RuntimeError if grype or its DB is unavailable (offline guard mirrors
    the container adapter: a missing DB is a loud failure, never a silent empty
    'no known CVEs').
    """
    log = on_event or (lambda _m: None)
    if not _grype.is_available():
        raise RuntimeError(
            "grype is not installed — version->CVE correlation needs grype and "
            "its offline DB. Install grype and run `grype db update` once."
        )

    offline = os.getenv("DRAG0N_OFFLINE", "0") in ("1", "true", "True")
    if offline:
        status = _grype.db_status()
        if not (status and status.get("valid")):
            err = (status or {}).get("error", "not cached")
            raise RuntimeError(
                f"grype vulnerability DB is unavailable and DRAG0N_OFFLINE=1 "
                f"({err}). Run `grype db update` once without DRAG0N_OFFLINE to "
                "refresh it, or point GRYPE_DB_CACHE_DIR at a populated DB."
            )

    the_cpe = cpe or build_cpe(product, version, vendor)
    artifacts_dir = artifacts_dir or "drag0n_run_artifacts"
    Path(artifacts_dir).mkdir(parents=True, exist_ok=True)
    safe = f"{_norm(product)}_{_norm(version)}".replace(os.sep, "_").replace(":", "_") or "cve"
    sbom_path = str(Path(artifacts_dir) / f"cpe_sbom_{safe}.json")
    json_path = str(Path(artifacts_dir) / f"cve_match_{safe}.json")
    Path(sbom_path).write_text(
        json.dumps(_synthetic_sbom(product, version, the_cpe), ensure_ascii=False),
        encoding="utf-8")

    log(f"cve-match: {product} {version} -> {the_cpe}")
    env = os.environ.copy()
    env["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
    if offline:
        env["GRYPE_DB_AUTO_UPDATE"] = "false"
    cmd = [_grype._binary(), f"sbom:{sbom_path}", "-o", "json", "--quiet"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                          check=False, stdin=subprocess.DEVNULL, env=env)
    text = proc.stdout or ""
    Path(json_path).write_text(text, encoding="utf-8")
    if not text.strip():
        raise RuntimeError(
            f"grype produced no output for the synthesized CPE (exit "
            f"{proc.returncode}): {(proc.stderr or '').strip()[:400]}"
        )
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"grype did not emit valid JSON for the CPE match: "
            f"{(proc.stderr or '')[:400]}"
        ) from exc
    if not isinstance(data, dict):
        data = {}

    findings: list[Finding] = []
    for m in data.get("matches") or []:
        vuln = m.get("vulnerability") or {}
        vid = vuln.get("id") or ""
        if not vid:
            continue
        cwes = _grype._cwes_of(vuln.get("cwes"))
        severity = _grype._SEV.get((vuln.get("severity") or "").upper(), "informational")
        fix = vuln.get("fix") or {}
        fix_versions = fix.get("versions") if isinstance(fix, dict) else None
        fixed = fix_versions[0] if isinstance(fix_versions, list) and fix_versions else None
        epss = _epss_of(vuln)
        kev = _is_kev(vuln)
        findings.append(Finding(
            title=f"{vid} — {product} {version} (known CVE for this version)",
            target=f"{product} {version}",
            source_tool="grype",
            evidence={
                "type": "version-cve",
                "cve": vid,
                "product": product,
                "version": version,
                "cpe": the_cpe,
                "fixed_version": fixed,
                "cwes": cwes or None,
                "cvss": _grype._cvss_of(vuln),
                "severity_raw": vuln.get("severity"),
                "epss": epss,
                "kev": kev or None,
                "sources": [{"tool": "grype", "severity": severity}],
                "raw_report_path": json_path,
            },
            cwe=cwes[0] if cwes else None,
            severity=severity,
            # Version-only match: lower confidence than a package/artifact match,
            # because applicability still depends on the target's configuration.
            confidence=0.5,
            status="candidate",
            description=(
                f"{product} {version} is within the affected range of {vid}, per "
                f"grype's vulnerability database (matched by version/CPE, offline). "
                f"This is a VERSION-BASED match: it shows the running version is "
                f"known-vulnerable, NOT that this target is exploitable — "
                f"applicability usually depends on configuration and was not "
                f"validated by drag0n."
            ),
            remediation=(f"upgrade {product} to {fixed} or later" if fixed
                         else f"upgrade {product} to a fixed release"),
        ))
    log(f"cve-match: {product} {version} -> {len(findings)} known CVE(s)")
    return findings


def correlate_findings(scan_findings, *, artifacts_dir: Optional[str] = None,
                       on_event=None, status: Optional[dict] = None) -> list[Finding]:
    """Read product/version fingerprints from a list of scan findings' evidence
    (Server header, tech-detect, error-page footer) and return candidate CVE
    findings for each distinct version, via match(). Sends nothing to any target.

    Best-effort by design: if grype or its DB is unavailable it logs via
    on_event and returns what it has (possibly []), rather than raising — a scan
    must not abort over this optional enrichment step.
    """
    from . import fingerprint as _fp
    log = on_event or (lambda _m: None)
    seen: set = set()
    fps: list = []
    for f in scan_findings:
        for fpr in _fp.extract_from_evidence(getattr(f, "evidence", None) or {}):
            if (fpr.product, fpr.version) not in seen:
                seen.add((fpr.product, fpr.version))
                fps.append(fpr)
    out: list[Finding] = []

    def _note(product, version, reason):
        # Record an uncorrelated version so the report can disclose that known
        # CVEs for it are MISSING (a tooling gap, not a clean result). A step that
        # errored or timed out must never let the report read as complete.
        if status is None:
            return
        errs = status.setdefault("correlation_errors", [])
        if (product, version) not in {(e.get("product"), e.get("version")) for e in errs}:
            errs.append({"product": product, "version": version, "reason": reason})

    for i, fpr in enumerate(fps):
        try:
            out.extend(match(fpr.product, fpr.version,
                             artifacts_dir=artifacts_dir, on_event=on_event))
        except subprocess.TimeoutExpired as exc:
            # grype hung on this version — skip just this one and keep going, but
            # record the gap so the report discloses it instead of reading clean.
            log(f"correlation skipped for {fpr.product} {fpr.version} ({exc})")
            _note(fpr.product, fpr.version, "grype timed out")
            continue
        except RuntimeError as exc:
            # grype/DB unavailable — it won't help to try more fingerprints; every
            # remaining version is uncorrelated too, so record them all.
            log(f"correlation skipped ({exc})")
            for rest in fps[i:]:
                _note(rest.product, rest.version, "grype/DB unavailable")
            break
        except (subprocess.SubprocessError, OSError) as exc:
            # a disk/permission error on this one version — skip and keep going.
            log(f"correlation skipped for {fpr.product} {fpr.version} ({exc})")
            _note(fpr.product, fpr.version, "tool error")
            continue
        except Exception as exc:   # never let correlation abort the scan
            log(f"correlation error for {fpr.product} {fpr.version} ({exc})")
            _note(fpr.product, fpr.version, "correlation error")
            break
    return out
