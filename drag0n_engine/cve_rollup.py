"""CVE candidate rollup — collapse the version->CVE flood into one finding.

A single disclosed version (e.g. Apache Tomcat 9.0.91) can expand to dozens of
version-based CVE candidates — 79, in the uni-a.example scan — one finding per CVE.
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

The same collapse applies to **dependency CVEs** (``type == "container"`` from
trivy/grype on a source tree or image): there the fix unit is the package, so the
rows group by (package, installed_version) and roll up to one "upgrade <package>
to <fixed>: clears N CVEs" finding. CVE ids are de-duped within the group, so a
package reported by BOTH trivy and grype is not double-counted; package names are
matched case-insensitively (flask == Flask).

And to **misconfigurations** (``type == "config"`` from trivy): one IaC/Dockerfile/
k8s rule (AWS-0124, KSV-0009, …) can fire dozens of times across a repo, so the
rows group by rule id into one "<rule>: N occurrences across M files" finding with
the per-location breakdown kept in evidence.

It is a presentation layer over trivy/grype output — it invents no severity and
changes no status (everything stays ``candidate``). Groups below the threshold,
validated findings, and every non-rolled finding pass through untouched.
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


def _is_dep_cve(f: Finding) -> bool:
    """A dependency/package CVE from trivy or grype (type 'container'): one row
    per CVE per package, which for a real repo/image floods into hundreds. The
    fix unit is the package upgrade, so these roll up by (package, version)."""
    ev = f.evidence or {}
    return (ev.get("type") == "container"
            and f.status == "candidate"
            and bool(ev.get("package")) and bool(ev.get("installed_version"))
            and bool(ev.get("cve")))


def _is_misconfig(f: Finding) -> bool:
    """A trivy IaC/Dockerfile/k8s misconfiguration (type 'config'). One rule
    (AWS-0124, KSV-0009, DS-0002, …) can fire dozens of times across a repo, which
    walls up the report; the fix unit is the rule, so these group by rule id."""
    ev = f.evidence or {}
    return (ev.get("type") == "config"
            and f.status == "candidate"
            and bool(ev.get("rule")))


def _is_secret(f: Finding) -> bool:
    """A committed-secret finding (type 'secret') from trivy. The same secret
    type can appear on several adjacent lines of ONE file, so these group by
    (rule, file) — each file is a separate thing to rotate."""
    ev = f.evidence or {}
    return (ev.get("type") == "secret"
            and f.status == "candidate"
            and bool(ev.get("rule")) and bool(ev.get("file")))


def _sort_cve_records(cves: list) -> None:
    """Worst-first, in place: severity, then KEV, then EPSS."""
    cves.sort(key=lambda c: (_rank(c["severity"]), 1 if c.get("kev") else 0,
                             c.get("epss") or 0.0), reverse=True)


def _sev_breakdown(cves: list) -> str:
    by_sev: dict = {}
    for c in cves:
        by_sev[c["severity"]] = by_sev.get(c["severity"], 0) + 1
    order = [s for s in ("critical", "high", "medium", "low", "informational")
             if by_sev.get(s)]
    return ", ".join(f"{by_sev[s]} {s}" for s in order)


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


def _dep_summary(cves: list, package: str, installed: str, fixed_list: list) -> str:
    breakdown = _sev_breakdown(cves)
    kev = [c["id"] for c in cves if c.get("kev")]
    hi = [c for c in cves if (c.get("epss") or 0) >= 0.5]
    parts = [
        f"drag0n grouped {len(cves)} known CVE(s) that trivy/grype report for the "
        f"dependency {package} {installed}: {breakdown}."
    ]
    if kev:
        lead = ", ".join(kev[:8])
        more = "" if len(kev) <= 8 else f" (+{len(kev) - 8} more)"
        parts.append(f"{len(kev)} on CISA KEV (actively exploited): {lead}{more}.")
    if hi:
        parts.append(f"{len(hi)} with EPSS \u2265 0.50 (high exploitation probability).")
    if fixed_list:
        parts.append(f"Fixed in: {', '.join(fixed_list[:6])}"
                     + ("" if len(fixed_list) <= 6 else f" (+{len(fixed_list) - 6} more)")
                     + ".")
    parts.append("This is ONE vulnerable dependency expanded to its CVE list — "
                 "upgrading the package clears them together.")
    return " ".join(parts)


def _make_dep_rollup(group: list) -> Finding:
    ev0 = group[0].evidence or {}
    package = ev0.get("package")
    installed = ev0.get("installed_version")
    # Dedupe CVE ids across tools (trivy + grype can both report the same CVE for
    # the same package), keeping the worst/first record for each id.
    seen: set = set()
    cves: list = []
    fixed_set: list = []
    sources: set = set()
    for f in group:
        ev = f.evidence or {}
        cid = ev.get("cve")
        src = (f.source_tool or "").strip()
        if src:
            sources.add(src)
        fx = ev.get("fixed_version")
        if fx and fx not in fixed_set:
            fixed_set.append(fx)
        if not cid or cid in seen:
            continue
        seen.add(cid)
        cves.append({
            "id": cid,
            "severity": f.severity,
            "kev": bool(ev.get("kev")),
            "epss": ev.get("epss"),
            "cvss": ev.get("cvss"),
            "fixed": fx,
        })
    _sort_cve_records(cves)
    top_sev = max((c["severity"] for c in cves), key=_rank, default="informational")
    any_kev = any(c["kev"] for c in cves)
    max_epss = max((c.get("epss") or 0.0 for c in cves), default=0.0) or None
    conf = max([float(f.confidence or 0.0) for f in group] + [0.6])

    evidence = {
        "type": "dep-cve-rollup",
        "package": package,
        "installed_version": installed,
        "fixed_versions": fixed_set,
        "sources": sorted(sources),
        "location": ev0.get("location") or ev0.get("file"),
        "count": len(cves),
        "kev": any_kev,
        "epss": max_epss,
        "kev_cves": [c["id"] for c in cves if c["kev"]],
        "high_epss_cves": [c["id"] for c in cves if (c.get("epss") or 0) >= 0.5],
        "cves": cves,
        "rolled_ids": [f.id for f in group],
    }
    fixed_hint = (f" to {fixed_set[0]}" if len(fixed_set) == 1
                  else " to a patched release (see per-CVE fixes)")
    rem = (f"Upgrade {package} (currently {installed}){fixed_hint} — one upgrade "
           f"clears these {len(cves)} known CVE(s)"
           + (f", including {len(evidence['kev_cves'])} on CISA KEV" if any_kev else "")
           + ".")
    return Finding(
        title=f"{package} {installed} — {len(cves)} known CVEs (dependency)",
        target=group[0].target,
        source_tool="cve-rollup",
        evidence=evidence,
        severity=top_sev,
        confidence=conf,
        status="candidate",
        description=_dep_summary(cves, package, installed, fixed_set),
        remediation=rem,
    )


def _make_misconfig_rollup(group: list) -> Finding:
    ev0 = group[0].evidence or {}
    rule = ev0.get("rule")
    # distinct locations (file:line), so the same rule+file+line reported twice
    # doesn't inflate the count
    locations: list = []
    seen: set = set()
    for f in group:
        ev = f.evidence or {}
        loc = (ev.get("file") or ev.get("target") or f.target or "", ev.get("line"))
        if loc not in seen:
            seen.add(loc)
            locations.append({"file": loc[0], "line": loc[1]})
    files = sorted({loc["file"] for loc in locations if loc["file"]})
    top_sev = max((f.severity for f in group), key=_rank, default="informational")
    conf = max([float(f.confidence or 0.0) for f in group] + [0.6])
    # the rule's message/remediation is the same for every occurrence
    msg = (ev0.get("message") or group[0].title or rule)
    evidence = {
        "type": "misconfig-rollup",
        "rule": rule,
        "message": msg,
        "count": len(locations),
        "locations": locations,
        "files": files,
        "rolled_ids": [f.id for f in group],
    }
    shown = ", ".join(files[:6]) + ("" if len(files) <= 6 else f" (+{len(files) - 6} more)")
    desc = (f"drag0n grouped {len(locations)} occurrence(s) of misconfiguration "
            f"{rule} across {len(files)} file(s): {shown}. Same rule, same fix — "
            f"apply it at each location.")
    return Finding(
        title=f"{rule}: {len(locations)} occurrences — {str(msg)[:80]}",
        target=group[0].target,
        source_tool="misconfig-rollup",
        evidence=evidence,
        severity=top_sev,
        confidence=conf,
        status="candidate",
        description=desc,
        remediation=group[0].remediation or f"Resolve {rule} at each listed location.",
    )


def _make_secret_rollup(group: list) -> Finding:
    ev0 = group[0].evidence or {}
    rule = ev0.get("rule")
    file = ev0.get("file")
    lines = sorted({(f.evidence or {}).get("line") for f in group
                    if (f.evidence or {}).get("line") is not None})
    top_sev = max((f.severity for f in group), key=_rank, default="high")
    conf = max([float(f.confidence or 0.0) for f in group] + [0.6])
    example = any((f.evidence or {}).get("example_path") for f in group)
    base_title = group[0].title or f"Exposed secret: {rule}"
    # keep the "Exposed secret: <kind>" prefix, note the count
    evidence = {
        "type": "secret-rollup",
        "rule": rule,
        "file": file,
        "count": len(group),
        "lines": lines,
        "redacted": True,  # values never stored — see _secret_to_finding
        "example_path": example,
        "rolled_ids": [f.id for f in group],
    }
    line_str = ", ".join(str(x) for x in lines) if lines else "multiple lines"
    desc = (f"trivy detected {len(group)} likely committed secret(s) of type "
            f"'{rule}' in {file} (lines {line_str}). Values are redacted; confirm "
            f"in the 0600 run artifact, then rotate each.")
    if example:
        desc += (" NOTE: this path looks like test/example/fixture content, so the "
                 "values may be non-production placeholders — verify before treating "
                 "them as live leaks.")
    return Finding(
        title=f"{base_title} — {len(group)} in one file",
        target=group[0].target,
        source_tool="trivy",
        evidence=evidence,
        severity=top_sev,
        confidence=conf,
        status="candidate",
        description=desc,
        remediation=group[0].remediation,
    )


def rollup(findings: list, *, group_min: int = GROUP_MIN) -> list:
    """Return findings with large version-CVE groups collapsed into rollups.

    Groups ``candidate`` version-CVE findings by (product, version); any group of
    >= group_min is replaced by a single rollup finding carrying the full CVE
    list. Everything else — smaller groups, validated findings, non-version-CVE
    findings — is returned unchanged and in place. Never mutates inputs.
    """
    # version-CVE groups (web: product+version disclosed by a host)
    ver_groups: dict = {}
    # dependency-CVE groups (code/image: package+version from trivy/grype)
    dep_groups: dict = {}
    # misconfig groups (code/image: one IaC/Dockerfile/k8s rule firing many times)
    cfg_groups: dict = {}
    # secret groups (code: same secret type on several lines of ONE file)
    sec_groups: dict = {}
    for f in findings:
        if _is_candidate_cve(f):
            ev = f.evidence or {}
            ver_groups.setdefault((ev.get("product"), ev.get("version")), []).append(f)
        elif _is_dep_cve(f):
            ev = f.evidence or {}
            # package names are case-insensitive, so group flask/Flask together
            dep_groups.setdefault(
                (str(ev.get("package")).lower(), ev.get("installed_version")), []).append(f)
        elif _is_misconfig(f):
            ev = f.evidence or {}
            cfg_groups.setdefault(ev.get("rule"), []).append(f)
        elif _is_secret(f):
            ev = f.evidence or {}
            sec_groups.setdefault((ev.get("rule"), ev.get("file")), []).append(f)

    ver_collapse = {k: v for k, v in ver_groups.items() if len(v) >= group_min}
    # Gate dep rollup on UNIQUE CVE count, not raw finding count: trivy and grype
    # can both report the same CVE for the same package (deduped later in verify),
    # so a 2-CVE package double-reported must not roll up as if it were 4.
    def _uniq_cves(group: list) -> set:
        return {(f.evidence or {}).get("cve") for f in group} - {None}
    dep_collapse = {k: v for k, v in dep_groups.items()
                    if len(_uniq_cves(v)) >= group_min}
    # Gate misconfig rollup on UNIQUE (file, line) count for the same reason.
    def _uniq_locs(group: list) -> set:
        return {((f.evidence or {}).get("file"), (f.evidence or {}).get("line"))
                for f in group}
    cfg_collapse = {k: v for k, v in cfg_groups.items()
                    if len(_uniq_locs(v)) >= group_min}
    # Secrets group on unique lines within one file (same reason as misconfig).
    sec_collapse = {k: v for k, v in sec_groups.items()
                    if len({(f.evidence or {}).get("line") for f in v}) >= group_min}
    if not ver_collapse and not dep_collapse and not cfg_collapse and not sec_collapse:
        return list(findings)

    validated = _validated_map(findings)
    rolled_ids = {f.id for g in ver_collapse.values() for f in g}
    rolled_ids |= {f.id for g in dep_collapse.values() for f in g}
    rolled_ids |= {f.id for g in cfg_collapse.values() for f in g}
    rolled_ids |= {f.id for g in sec_collapse.values() for f in g}
    out = [f for f in findings if f.id not in rolled_ids]
    for key, group in ver_collapse.items():
        out.append(_make_rollup(group, findings, validated.get(key, set())))
    for group in dep_collapse.values():
        out.append(_make_dep_rollup(group))
    for group in cfg_collapse.values():
        out.append(_make_misconfig_rollup(group))
    for group in sec_collapse.values():
        out.append(_make_secret_rollup(group))
    return out
