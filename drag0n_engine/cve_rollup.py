"""CVE candidate rollup — collapse the version->CVE flood into one finding.

A single disclosed version (e.g. Apache Tomcat 9.0.91) can expand to dozens of
version-based CVE candidates — 79, in the ust.edu.ye scan — one finding per CVE.
That is honest but unreadable, and it overstates the shape of the fact: it is ONE
version match, not 79 independent findings.

This module groups the ``candidate`` version-CVE findings by (product, version)
and, when a group is large enough, replaces them with ONE rollup finding:

  * title/severity/kev/epss reflect the worst CVE in the group, so it sorts and
    reads at the right priority;
  * the FULL CVE list — every id with its own severity, KEV flag and EPSS — is
    kept in evidence (``cves``) and rendered as a nested breakdown, so nothing is
    lost, only collapsed;
  * it cross-references any CVE that targeted-validation already confirmed
    (``validated_cves``), so the rollup never hides a proven finding;
  * it records the host(s) that disclosed the version, and the ids it replaced
    (``rolled_ids``), so the rollup is auditable back to its sources.

It is a presentation layer over grype's output — it invents no severity and
changes no status (everything stays ``candidate``). Groups below the threshold,
validated findings, and every non-version-CVE finding pass through untouched.
"""

from __future__ import annotations

from typing import Optional

from .findings import Finding

# Collapse only when a product+version has at least this many CVE candidates;
# one or two are clearer left as their own rows.
GROUP_MIN = 3

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}


def _rank(sev: Optional[str]) -> int:
    return _SEV_RANK.get((sev or "informational").lower(), 0)


def _is_candidate_cve(f: Finding) -> bool:
    ev = f.evidence or {}
    return (ev.get("type") == "version-cve"
            and f.status == "candidate"
            and bool(ev.get("product")) and bool(ev.get("version")))


def _validated_map(findings: list) -> dict:
    """(product, version) -> set of CVE ids that targeted-validation confirmed."""
    out: dict = {}
    for f in findings:
        ev = f.evidence or {}
        if ev.get("type") == "targeted-validation" and f.status == "validated":
            key = (ev.get("product"), ev.get("version"))
            cve = ev.get("cve")
            if cve:
                out.setdefault(key, set()).add(cve)
    return out


def _disclosing_hosts(findings: list, product: str, version: str) -> list:
    """Real scan targets whose evidence fingerprinted to this product+version."""
    from .adapters import fingerprint as _fp
    from .ledger import _host_of
    hosts: list = []
    for f in findings:
        if (f.evidence or {}).get("type") == "version-cve":
            continue
        for fpr in _fp.extract_from_evidence(f.evidence or {}):
            if fpr.product == product and fpr.version == version:
                h = _host_of(f.target) or (f.target or "")
                if h and h not in hosts:
                    hosts.append(h)
    return hosts


def _summarize(cves: list, product: str, version: str, hosts: list,
               validated: set) -> str:
    by_sev = {}
    for c in cves:
        by_sev[c["severity"]] = by_sev.get(c["severity"], 0) + 1
    order = [s for s in ("critical", "high", "medium", "low", "informational")
             if by_sev.get(s)]
    breakdown = ", ".join(f"{by_sev[s]} {s}" for s in order)
    kev = [c["id"] for c in cves if c.get("kev")]
    hi = [c for c in cves if (c.get("epss") or 0) >= 0.5]
    parts = [
        f"drag0n grouped {len(cves)} version-based CVE candidate(s) that grype "
        f"reports for {product} {version}"
        + (f" (disclosed on {', '.join(hosts)})" if hosts else "")
        + f": {breakdown}."
    ]
    if kev:
        lead = ", ".join(kev[:8])
        more = "" if len(kev) <= 8 else f" (+{len(kev) - 8} more)"
        parts.append(f"{len(kev)} on CISA KEV (actively exploited): {lead}{more}.")
    if hi:
        parts.append(f"{len(hi)} with EPSS \u2265 0.50 (high exploitation probability).")
    if validated:
        parts.append(f"{len(validated)} already confirmed on-host by targeted "
                     f"validation (see the separate validated finding(s)): "
                     f"{', '.join(sorted(validated))}.")
    parts.append("This is ONE version match expanded to its CVE list — a "
                 "candidate lead, not that many confirmed vulnerabilities. "
                 "Upgrading the component clears them together.")
    return " ".join(parts)


def _make_rollup(group: list, findings: list, validated: set) -> Finding:
    ev0 = group[0].evidence or {}
    product, version = ev0.get("product"), ev0.get("version")
    cves = []
    for f in group:
        ev = f.evidence or {}
        cves.append({
            "id": ev.get("cve") or f.title,
            "severity": f.severity,
            "kev": bool(ev.get("kev")),
            "epss": ev.get("epss"),
            "cvss": ev.get("cvss"),
        })
    # worst-first so the nested list leads with what matters
    cves.sort(key=lambda c: (_rank(c["severity"]), 1 if c["kev"] else 0,
                             c.get("epss") or 0.0), reverse=True)
    top_sev = max((c["severity"] for c in cves), key=_rank, default="informational")
    any_kev = any(c["kev"] for c in cves)
    max_epss = max((c.get("epss") or 0.0 for c in cves), default=0.0) or None
    hosts = _disclosing_hosts(findings, product, version)
    conf = max([float(f.confidence or 0.0) for f in group] + [0.6])

    evidence = {
        "type": "version-cve-rollup",
        "product": product,
        "version": version,
        "hosts": hosts,
        "count": len(cves),
        "kev": any_kev,
        "epss": max_epss,
        "kev_cves": [c["id"] for c in cves if c["kev"]],
        "high_epss_cves": [c["id"] for c in cves if (c.get("epss") or 0) >= 0.5],
        "validated_cves": sorted(validated),
        "cves": cves,
        "rolled_ids": [f.id for f in group],
    }
    rem = (f"Upgrade {product} beyond {version} to a fixed release — one upgrade "
           f"clears these {len(cves)} known CVE(s)"
           + (f", including {len(evidence['kev_cves'])} on CISA KEV" if any_kev else "")
           + ". Verify applicability against the specific deployment.")
    return Finding(
        title=f"{product} {version} — {len(cves)} known CVEs for this version",
        target=f"{product} {version}",
        source_tool="cve-rollup",
        evidence=evidence,
        severity=top_sev,
        confidence=conf,
        status="candidate",
        description=_summarize(cves, product, version, hosts, validated),
        remediation=rem,
    )


def rollup(findings: list, *, group_min: int = GROUP_MIN) -> list:
    """Return findings with large version-CVE groups collapsed into rollups.

    Groups ``candidate`` version-CVE findings by (product, version); any group of
    >= group_min is replaced by a single rollup finding carrying the full CVE
    list. Everything else — smaller groups, validated findings, non-version-CVE
    findings — is returned unchanged and in place. Never mutates inputs.
    """
    groups: dict = {}
    for f in findings:
        if _is_candidate_cve(f):
            ev = f.evidence or {}
            groups.setdefault((ev.get("product"), ev.get("version")), []).append(f)

    collapse = {k: v for k, v in groups.items() if len(v) >= group_min}
    if not collapse:
        return list(findings)

    validated = _validated_map(findings)
    rolled_ids = {f.id for g in collapse.values() for f in g}
    out = [f for f in findings if f.id not in rolled_ids]
    for key, group in collapse.items():
        out.append(_make_rollup(group, findings, validated.get(key, set())))
    return out
