"""Remediation plan — turn a pile of findings into an ordered "fix this first" list.

A report can carry hundreds of findings; an operator still has to decide what to
do Monday morning. This builds that decision for them: it selects the findings
that are actually actionable, groups them by the FIX (so one "upgrade Tomcat"
covers all 79 of its CVEs instead of 79 separate to-dos), and ranks the groups by
what matters — a drag0n-confirmed (validated) issue first, then CISA KEV
(actively exploited), then severity, then EPSS, then how much it covers.

It invents nothing: every action text comes from a finding's own remediation (or,
for a version rollup, its upgrade line), and the priority order is a transparent
function of flags the findings already carry. Pure over the Finding list — no
scanning, no network.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .ledger import _host_of

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}


def _rank(sev: Optional[str]) -> int:
    return _SEV_RANK.get((sev or "informational").lower(), 0)


def _kev(ev: dict) -> bool:
    return bool(ev.get("kev")) or bool(ev.get("kev_cves"))


def _epss(ev: dict) -> float:
    try:
        return float(ev.get("epss") or 0.0)
    except (TypeError, ValueError):
        return 0.0


@dataclass
class PlanItem:
    priority: int
    action: str
    severity: str
    count: int                       # findings this action clears
    hosts: list = field(default_factory=list)
    kev: bool = False
    validated: bool = False
    epss_max: float = 0.0
    examples: list = field(default_factory=list)   # a few CVE ids / titles for context


def _action(f) -> Optional[str]:
    """The fix text for a finding, or None if it isn't actionable as a concrete
    step (then it's left out of the plan)."""
    rem = getattr(f, "remediation", None)
    if rem and rem.strip():
        return rem.strip()
    ev = f.evidence or {}
    if ev.get("type") == "version-cve-rollup":
        p, v = ev.get("product"), ev.get("version")
        return f"Upgrade {p} beyond {v} to a fixed release." if p else None
    # Passive detectors (error-disclosure, origin-exposure, email-dns, ...) carry
    # no per-finding remediation string and rely on the same i18n fallback the
    # report shows by source_tool. Use it here so the plan includes those findings
    # too, instead of silently dropping them and leading with a lesser issue.
    src = getattr(f, "source_tool", None)
    if src:
        try:
            from .report.i18n import remediation as _i18n_rem
            txt = _i18n_rem("en", src, getattr(f, "severity", "") or "")
            if txt and txt.strip():
                return txt.strip()
        except Exception:
            pass
    return None


def _actionable(f) -> bool:
    ev = f.evidence or {}
    if f.status == "validated":
        return True
    if ev.get("type") == "version-cve-rollup":
        return True
    if _kev(ev):
        return True
    return _rank(f.severity) >= _rank("low")   # low and above; drop pure info noise


def _hosts_of(f) -> list:
    ev = f.evidence or {}
    hs = ev.get("hosts")
    if isinstance(hs, list) and hs:
        return list(hs)
    h = _host_of(getattr(f, "target", "") or "")
    return [h] if h else []


def _example(f) -> str:
    ev = f.evidence or {}
    return ev.get("cve") or f.title


def build_plan(findings: list, *, limit: int = 12, max_hosts: int = 6,
               max_examples: int = 4) -> list:
    """Return an ordered remediation plan (highest priority first) built from the
    findings. Groups by fix text; ranks validated > KEV > severity > EPSS > count."""
    groups: dict = {}
    for f in findings:
        if not _actionable(f):
            continue
        action = _action(f)
        if not action:
            continue
        g = groups.setdefault(action, {
            "severity": "informational", "count": 0, "hosts": [],
            "kev": False, "validated": False, "epss_max": 0.0, "examples": [],
        })
        ev = f.evidence or {}
        # a rollup clears all of its CVEs, not just one finding
        n = ev.get("count") if ev.get("type") == "version-cve-rollup" else 1
        g["count"] += int(n or 1)
        if _rank(f.severity) > _rank(g["severity"]):
            g["severity"] = f.severity
        g["kev"] = g["kev"] or _kev(ev)
        g["validated"] = g["validated"] or (f.status == "validated")
        g["epss_max"] = max(g["epss_max"], _epss(ev))
        for h in _hosts_of(f):
            if h and h not in g["hosts"]:
                g["hosts"].append(h)
        ex = _example(f)
        if ex and ex not in g["examples"]:
            g["examples"].append(ex)

    ordered = sorted(
        groups.items(),
        key=lambda kv: (
            1 if kv[1]["validated"] else 0,
            1 if kv[1]["kev"] else 0,
            _rank(kv[1]["severity"]),
            kv[1]["epss_max"],
            kv[1]["count"],
        ),
        reverse=True,
    )
    plan = []
    for i, (action, g) in enumerate(ordered[:limit], start=1):
        plan.append(PlanItem(
            priority=i, action=action, severity=g["severity"], count=g["count"],
            hosts=g["hosts"][:max_hosts], kev=g["kev"], validated=g["validated"],
            epss_max=g["epss_max"], examples=g["examples"][:max_examples],
        ))
    return plan
