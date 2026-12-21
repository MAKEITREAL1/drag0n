"""SBOM license-risk flagging (Phase D-2) — pure-logic, offline.

syft already generates a CycloneDX SBOM for image and code targets (see
``adapters/syft.py``); today that SBOM is stored as an artifact and nothing
reads it. This module parses it and flags *license-compliance* risk — strong
copyleft (AGPL/GPL) pulled into a project you distribute, and dependencies
with no declared license (a legal gray zone: no declared grant of rights).

Design decisions, kept honest on purpose:

* **License risk is NOT a security vulnerability.** Every finding here carries
  security-``severity="informational"`` so it never impersonates an RCE in the
  summary table. The actual legal-risk tier (network-copyleft / strong-copyleft
  / weak-copyleft / unknown) lives in the title and ``evidence['risk']`` — named,
  not inflated.
* **SPDX expressions are evaluated, not string-matched.** ``GPL-2.0 OR MIT`` is
  dual-licensed — you may take MIT, so it is NOT a risk. ``A AND B`` means both
  apply (most-restrictive wins). ``GPL WITH <linking-exception>`` (Classpath,
  GCC, LLVM, …) relaxes strong copyleft to weak — this is exactly why node:14's
  libgcc/libstdc++ are safe to link, so we must not flood the report with them.
* **Findings are grouped by license**, listing affected components (capped),
  like cve-rollup — one row per distinct risky license, not one per package.

Offline, deterministic, no network, no new tool. Policy table is a transparent
curated snapshot, same spirit as the EOL table.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Optional

from .findings import Finding

# --- license policy (SPDX identifiers, normalized to family+version) ----------
# Tiers from most to least reciprocal. Anything not listed and not empty is
# treated as permissive (MIT/BSD/Apache/ISC/…) and produces NO finding.
_NETWORK_COPYLEFT = {"AGPL-1.0", "AGPL-3.0"}
_STRONG_COPYLEFT = {"GPL-1.0", "GPL-2.0", "GPL-3.0", "SSPL-1.0"}
_WEAK_COPYLEFT = {
    "LGPL-2.0", "LGPL-2.1", "LGPL-3.0",
    "MPL-1.1", "MPL-2.0", "EPL-1.0", "EPL-2.0",
    "CDDL-1.0", "CDDL-1.1", "CeCILL-C",
}

# Linking exceptions that relax strong copyleft to weak (safe to link).
_LINKING_EXCEPTIONS = {
    "CLASSPATH-EXCEPTION-2.0", "GCC-EXCEPTION-3.1", "GCC-EXCEPTION-2.0",
    "LLVM-EXCEPTION", "BISON-EXCEPTION-2.2", "AUTOCONF-EXCEPTION-3.0",
    "FONT-EXCEPTION-2.0", "GPL-3.0-LINKING-EXCEPTION", "OPENSSL-EXCEPTION",
}

# risk tiers, ordered so we can take max/min across an expression
_RANK = {"permissive": 0, "weak": 1, "strong": 2, "network": 3}
_TIER_NAME = {
    "network": "network copyleft (AGPL/SSPL)",
    "strong": "strong copyleft (GPL)",
    "weak": "weak copyleft (LGPL/MPL/EPL)",
}
# security-severity is always informational (not a vuln); the legal tier is in
# the title/evidence. confidence reflects certainty of the *observation*.
_RISK_CONF = {"network": 0.9, "strong": 0.9, "weak": 0.85, "unknown": 0.8}

_CAP = 20  # max component names listed per finding


def _normalize_id(raw: str) -> str:
    """Normalize one SPDX license id to FAMILY-VERSION (upper), suffixes stripped."""
    s = raw.strip().upper().rstrip("+")
    s = re.sub(r"-(ONLY|OR-LATER)$", "", s)
    return s


def _tier_of_id(norm: str) -> str:
    if norm in _NETWORK_COPYLEFT:
        return "network"
    if norm in _STRONG_COPYLEFT:
        return "strong"
    if norm in _WEAK_COPYLEFT:
        return "weak"
    return "permissive"


def classify_expression(expr: str) -> str:
    """Return the risk tier of an SPDX license expression.

    OR  -> you may satisfy with the least-restrictive operand (min rank).
    AND -> all operands apply (max rank).
    WITH <linking-exception> -> relax strong copyleft to weak.
    """
    e = expr.strip()
    if not e:
        return "unknown"
    up = e.upper()
    if up in ("NOASSERTION", "NONE", "UNKNOWN", "UNLICENSED"):
        return "unknown"

    # split on OR first (lowest precedence): overall = min across OR-operands
    or_parts = re.split(r"\s+OR\s+", e, flags=re.IGNORECASE)
    if len(or_parts) > 1:
        tiers = [classify_expression(p.strip(" ()")) for p in or_parts]
        known = [t for t in tiers if t != "unknown"]
        if not known:
            return "unknown"
        return min(known, key=lambda t: _RANK[t])

    # then AND: overall = max across AND-operands
    and_parts = re.split(r"\s+AND\s+", e, flags=re.IGNORECASE)
    if len(and_parts) > 1:
        tiers = [classify_expression(p.strip(" ()")) for p in and_parts]
        known = [t for t in tiers if t != "unknown"]
        if not known:
            return "unknown"
        return max(known, key=lambda t: _RANK[t])

    # single term, possibly "LICENSE WITH EXCEPTION"
    with_m = re.split(r"\s+WITH\s+", e, flags=re.IGNORECASE)
    base = _normalize_id(with_m[0].strip(" ()"))
    tier = _tier_of_id(base)
    if len(with_m) > 1:
        exc = with_m[1].strip(" ()").upper()
        if exc in _LINKING_EXCEPTIONS and tier == "strong":
            return "weak"  # linking exception makes GPL safe to link
    return tier


def _license_strings(component: dict) -> list[str]:
    """Pull every declared license string from a CycloneDX component."""
    out: list[str] = []
    for lic in component.get("licenses", []) or []:
        if not isinstance(lic, dict):
            continue
        if "expression" in lic and lic["expression"]:
            out.append(str(lic["expression"]))
        elif "license" in lic and isinstance(lic["license"], dict):
            obj = lic["license"]
            val = obj.get("id") or obj.get("name")
            if val:
                out.append(str(val))
    return out


def _component_tier(component: dict) -> tuple[str, Optional[str]]:
    """Return (worst_tier, label) for a component across all its declared licenses.

    label is the specific expression/id that produced the worst tier (for display).
    A component with no parseable license -> ("unknown", None).
    """
    strings = _license_strings(component)
    if not strings:
        return "unknown", None
    best_tier = "permissive"
    best_label: Optional[str] = None
    saw_known = False
    for s in strings:
        t = classify_expression(s)
        if t == "unknown":
            continue
        saw_known = True
        if _RANK.get(t, 0) >= _RANK.get(best_tier, 0):
            best_tier, best_label = t, s
    if not saw_known:
        return "unknown", None
    return best_tier, best_label


def _name_ver(component: dict) -> str:
    n = component.get("name") or "?"
    v = component.get("version")
    return f"{n}@{v}" if v else str(n)


def _components(sbom: dict) -> Iterable[dict]:
    comps = sbom.get("components")
    return comps if isinstance(comps, list) else []


def _project_name(sbom: dict, fallback: str) -> str:
    meta = sbom.get("metadata") or {}
    comp = meta.get("component") or {}
    return comp.get("name") or fallback


def check(sbom_path: str, target: str) -> list[Finding]:
    """Parse a CycloneDX SBOM and return license-risk findings (may be empty).

    Never raises on a missing/malformed SBOM — returns [] so a scan degrades
    honestly rather than crashing.
    """
    p = Path(sbom_path)
    if not p.is_file():
        return []
    try:
        sbom = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, OSError):
        return []
    if not isinstance(sbom, dict):
        return []

    project = _project_name(sbom, target)

    # group copyleft by (tier, normalized-label); collect unknowns separately
    copyleft: dict[tuple[str, str], list[str]] = {}
    unknown: list[str] = []
    total = 0
    for comp in _components(sbom):
        if not isinstance(comp, dict):
            continue
        total += 1
        tier, label = _component_tier(comp)
        if tier == "permissive":
            continue
        if tier == "unknown":
            unknown.append(_name_ver(comp))
            continue
        key = (tier, (label or "").strip())
        copyleft.setdefault(key, []).append(_name_ver(comp))

    findings: list[Finding] = []

    for (tier, label), comps in sorted(
        copyleft.items(), key=lambda kv: (-_RANK[kv[0][0]], kv[0][1])
    ):
        comps_sorted = sorted(set(comps))
        shown = comps_sorted[:_CAP]
        more = len(comps_sorted) - len(shown)
        listing = ", ".join(shown) + (f", +{more} more" if more > 0 else "")
        tier_label = _TIER_NAME[tier]
        findings.append(Finding(
            title=f"{tier_label}: {label} — {len(comps_sorted)} component(s)",
            target=target, source_tool="sbom-license",
            evidence={
                "type": "sbom-license", "risk": tier, "license": label,
                "project": project, "component_count": len(comps_sorted),
                "components": shown,
                "components_truncated": more if more > 0 else 0,
            },
            cwe=None, severity="informational", confidence=_RISK_CONF[tier],
            status="candidate",
            description=(
                f"{len(comps_sorted)} dependency(ies) are licensed under {label} "
                f"({tier_label}). This is a license-compliance risk, not a security "
                f"vulnerability: "
                + (
                    "AGPL/SSPL impose source-disclosure obligations even when the "
                    "software is only offered over a network (SaaS)."
                    if tier == "network" else
                    "distributing a work that includes GPL code can oblige you to "
                    "release your own source under a compatible license."
                    if tier == "strong" else
                    "weak copyleft is usually satisfiable by dynamic linking, but "
                    "static linking or modifying the component can trigger reciprocity."
                )
                + f" Affected: {listing}."
            ),
            remediation=(
                "Confirm the obligation applies to how you ship (distribute vs. "
                "internal use), and either comply (publish source / preserve notices) "
                "or replace the component with a permissively-licensed equivalent. "
                "If a dependency is dual-licensed, record which license you elect."
            ),
        ))

    if unknown:
        comps_sorted = sorted(set(unknown))
        shown = comps_sorted[:_CAP]
        more = len(comps_sorted) - len(shown)
        listing = ", ".join(shown) + (f", +{more} more" if more > 0 else "")
        findings.append(Finding(
            title=f"Undeclared license: {len(comps_sorted)} component(s)",
            target=target, source_tool="sbom-license",
            evidence={
                "type": "sbom-license", "risk": "unknown", "project": project,
                "component_count": len(comps_sorted), "components": shown,
                "components_truncated": more if more > 0 else 0,
            },
            cwe=None, severity="informational", confidence=_RISK_CONF["unknown"],
            status="candidate",
            description=(
                f"{len(comps_sorted)} dependency(ies) declare no license in the SBOM. "
                f"A component with no declared license grants no rights to use, copy, "
                f"or redistribute it by default — a compliance gray zone, not a security "
                f"flaw. Affected: {listing}."
            ),
            remediation=(
                "Determine each component's actual license (upstream repo / package "
                "metadata) and record it; treat anything that cannot be cleared as "
                "do-not-distribute until resolved."
            ),
        ))

    return findings
