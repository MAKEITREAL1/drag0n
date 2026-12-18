"""Targeted validation — promote version/CVE candidates to ``validated`` with
reproducible proof.

Everything a scanner reports starts as ``candidate``. A version->CVE match
(cve_match/grype) proves only that a known-vulnerable *version* is running — NOT
that THIS target is exploitable; applicability almost always depends on
configuration. This module closes that gap honestly, for the candidates that
carry real weight:

  * It takes the version-CVE candidates ranked by CISA KEV first, then EPSS,
    then CVSS, and caps how many it will act on (one targeted template each).
  * For each, it finds the in-scope host that actually disclosed that version
    (by re-reading the scan findings' own fingerprints) and runs the CVE's OWN
    nuclei template against just that host, through the scope-enforcing proxy.
  * A template MATCH is a real request/response on real, scoped traffic → the
    candidate is promoted to a NEW ``validated`` finding whose ``poc`` is the
    matched template and whose ``evidence_ids`` are the scope proxy's audit IDs
    for that host. The Finding invariant refuses to even construct a
    ``validated`` object without both, so a match we cannot anchor to real
    audit evidence stays ``candidate`` — never a fabricated proof.
  * No match → the candidate is left untouched and is NOT called clean:
    validation was attempted and did not confirm (an abstain).
  * The template errors / cannot run / the proxy is down → abstain, recorded as
    an error. A failure never reads as "clean".

It never runs a template other than the specific CVE's, never contacts an
out-of-scope host (the nuclei adapter checks scope before spawning), and never
invents an evidence ID. Read-only promotion: it adds findings, it never mutates
or deletes the candidates it was given. A one-line informational summary records
what was attempted and how it came out, so the report stays honest about
coverage even when nothing confirmed.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable, Optional

from .findings import Finding
from .ledger import _host_of, evidence_ids_for_host

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

# A runner takes (target, cve_id, scope) and returns the nuclei matches (Finding
# objects) for that CVE's template against that target — [] for "ran, no match".
Runner = Callable[[str, str, object], list]


def cve_of(f: Finding) -> Optional[str]:
    """The CVE id a finding is about (from evidence['cve'] or its title), or None."""
    ev = f.evidence or {}
    cve = ev.get("cve")
    if isinstance(cve, str) and _CVE_RE.fullmatch(cve.strip()):
        return cve.strip().upper()
    m = _CVE_RE.search(f.title or "")
    return m.group(0).upper() if m else None


def _cvss_score(ev: dict) -> float:
    """Best-effort numeric CVSS base score from a version-cve evidence dict."""
    c = (ev or {}).get("cvss")
    if isinstance(c, dict):
        for k in ("base_score", "baseScore", "score"):
            try:
                return float(c.get(k))
            except (TypeError, ValueError):
                continue
    try:
        return float(c)
    except (TypeError, ValueError):
        return 0.0


def _weight(f: Finding) -> tuple:
    """Priority key: KEV first, then EPSS, then CVSS. Higher sorts first."""
    ev = f.evidence or {}
    kev = 1 if ev.get("kev") else 0
    try:
        epss = float(ev.get("epss") or 0.0)
    except (TypeError, ValueError):
        epss = 0.0
    return (kev, epss, _cvss_score(ev))


def select_candidates(findings: list, *, max_templates: int = 15) -> list:
    """The version-CVE candidates worth a targeted template, highest-weight first.

    Only ``status == 'candidate'`` version-CVE findings that carry a real CVE id
    are eligible; the strongest ``max_templates`` of them are returned so one
    scan can't fan out into an unbounded number of live template runs.
    """
    cands = [
        f for f in findings
        if (f.evidence or {}).get("type") == "version-cve"
        and f.status == "candidate"
        and cve_of(f)
    ]
    cands.sort(key=_weight, reverse=True)
    return cands[:max_templates]


def _version_target_map(findings: list) -> dict:
    """Map (product, version) -> the real scan targets that disclosed it.

    Re-reads each scan finding's own evidence with the fingerprint extractor, so
    a CVE candidate (whose target is only "<product> <version>") can be traced
    back to the host/URL a template should actually be run against. version-cve
    findings are skipped as sources (their target is not a host)."""
    from .adapters import fingerprint as _fp
    out: dict = {}
    for f in findings:
        tgt = (f.target or "").strip()
        if not tgt or (f.evidence or {}).get("type") == "version-cve":
            continue
        for fpr in _fp.extract_from_evidence(f.evidence or {}):
            out.setdefault((fpr.product, fpr.version), [])
            if tgt not in out[(fpr.product, fpr.version)]:
                out[(fpr.product, fpr.version)].append(tgt)
    return out


def _has_templates(path) -> bool:
    """True if ``path`` is a directory holding at least one nuclei template."""
    try:
        p = Path(path)
        return p.is_dir() and (any(p.rglob("*.yaml")) or any(p.rglob("*.yml")))
    except Exception:
        return False


def _resolve_templates_dir(explicit: Optional[str] = None) -> Optional[str]:
    """Locate drag0n's curated SAFE detection-template directory, or None.

    Order: an explicit path, then $DRAG0N_NUCLEI_TEMPLATES, then the repo's
    ``nuclei-templates/``. Returns a path only if it actually contains templates,
    so an empty dir is treated as "no custom templates" (never passed to nuclei)."""
    import os
    cand = explicit or os.getenv("DRAG0N_NUCLEI_TEMPLATES")
    if not cand:
        cand = str(Path(__file__).resolve().parent.parent / "nuclei-templates")
    return cand if _has_templates(cand) else None


def _default_runner(timeout: int, artifacts_dir: Optional[str],
                    templates_dir: Optional[str] = None) -> Runner:
    """A runner that drives the real nuclei adapter with ONLY the CVE's template.

    ``-id <cve>`` runs the single template whose id is that CVE; the adapter
    checks scope and requires the scope proxy before spawning, so this cannot
    reach an out-of-scope host or bypass enforcement.

    If the public template store has no template for the CVE (NoTemplateError)
    and drag0n ships a curated SAFE detection template for it in ``templates_dir``,
    retry against that dir. The custom templates are detection-only and
    non-destructive by policy (see nuclei-templates/README); this only widens
    *what can be checked*, never how — scope and proxy enforcement are unchanged."""
    def run(target: str, cve_id: str, scope) -> list:
        from .adapters import nuclei
        try:
            return nuclei.run(
                target, scope,
                extra_args=["-id", cve_id],
                timeout=timeout, artifacts_dir=artifacts_dir,
            )
        except nuclei.NoTemplateError:
            if templates_dir and _has_templates(templates_dir):
                return nuclei.run(
                    target, scope,
                    extra_args=["-id", cve_id],
                    templates_dir=templates_dir,
                    timeout=timeout, artifacts_dir=artifacts_dir,
                )
            raise  # no custom template either → honest no-template abstain
    return run


def _evidence_ids(target: str, match: Finding, run_dir) -> list:
    """Real audit evidence IDs anchoring this proof: the scope proxy's allow-IDs
    for the target host (from run_dir/audit.jsonl), plus any the match already
    carries. Never fabricated — an empty result means we cannot honestly call it
    validated."""
    ids: list = []
    host = _host_of(target)
    if run_dir and host:
        try:
            ids = list(evidence_ids_for_host(run_dir, host, decision="allow"))
        except Exception:
            ids = []
    for i in ((match.evidence or {}).get("evidence_ids") or []):
        if isinstance(i, str) and i.strip() and i not in ids:
            ids.append(i)
    return ids


def _promote(candidate: Finding, cve: str, target: str, matches: list,
             run_dir) -> Optional[Finding]:
    """Build a ``validated`` finding from a confirmed match, or None if the proof
    cannot be anchored to a real audit evidence id (then the caller abstains)."""
    match = matches[0]
    mev = match.evidence or {}
    eids = _evidence_ids(target, match, run_dir)
    if not eids:
        return None  # honest: a match we cannot anchor is not a validated verdict
    cev = candidate.evidence or {}
    tid = mev.get("template_id") or cve
    matched_at = mev.get("matched_at") or target
    host = _host_of(target) or target
    poc = (
        f"nuclei template {tid} (CVE {cve}) matched at {matched_at} on real, "
        f"scope-enforced, proxied traffic; request/response retained in run artifacts."
    )
    sev = candidate.severity if candidate.severity != "informational" else (
        match.severity or candidate.severity)
    evidence = {
        "type": "targeted-validation",
        "cve": cve,
        "product": cev.get("product"),
        "version": cev.get("version"),
        "template_id": tid,
        "matched_at": matched_at,
        "response_excerpt": mev.get("response_excerpt"),
        "request": mev.get("request"),
        "cvss": cev.get("cvss"),
        "epss": cev.get("epss"),
        "kev": cev.get("kev"),
        "cwes": cev.get("cwes"),
        "validated_candidate_id": candidate.id,
        "poc": poc,
        "evidence_ids": eids,
        "sources": [
            {"tool": "nuclei", "severity": match.severity},
            {"tool": "grype", "severity": candidate.severity},
        ],
    }
    return Finding(
        title=f"{cve} confirmed on {host} — validated by targeted template",
        target=target,
        source_tool="targeted-validation",
        evidence=evidence,
        cwe=candidate.cwe or match.cwe,
        severity=sev,
        confidence=0.95,
        status="validated",
        remediation=candidate.remediation,
        description=(
            f"drag0n ran the nuclei template for {cve} against {target} through the "
            f"scope-enforcing proxy and it matched on real traffic. This promotes the "
            f"version-based candidate (id {candidate.id}) from 'known-vulnerable version' "
            f"to a reproducible, drag0n-confirmed finding. The exact request/response is "
            f"retained in the run artifacts."
        ),
    )


def _summary_finding(attempted: list, target_hint: str) -> Optional[Finding]:
    """One informational candidate finding recording what targeted validation
    tried and how each attempt came out, so 'no confirmations' is disclosed as an
    honest abstain rather than silence."""
    if not attempted:
        return None
    confirmed = [a for a in attempted if a[2] == "validated"]
    no_match = [a for a in attempted if a[2] == "no-match"]
    no_template = [a for a in attempted if a[2] == "no-template"]
    could_not = [a for a in attempted
                 if a[2] not in ("validated", "no-match", "no-template")]
    parts = [f"{len(attempted)} candidate(s) attempted"]
    if confirmed:
        parts.append(f"{len(confirmed)} confirmed (validated)")
    if no_match:
        parts.append(f"{len(no_match)} ran but did not match (left candidate)")
    if no_template:
        parts.append(f"{len(no_template)} had no nuclei template available to test "
                     f"(coverage limit, left candidate — not a failure)")
    if could_not:
        parts.append(f"{len(could_not)} could not be validated — host unknown, "
                     f"proxy/tool error, or proof unanchorable "
                     f"(left candidate, NOT cleared)")
    desc = (
        "drag0n ran each known-vulnerable version's own nuclei template against the "
        "host that disclosed it, through the scope-enforcing proxy, to see which "
        "version-based candidates are actually present/exploitable here. Outcome: "
        + "; ".join(parts) + ". A candidate that was not confirmed is NOT cleared — "
        "it stays a candidate; validation simply did not (or could not) confirm it."
    )
    return Finding(
        title="Targeted validation summary",
        target=target_hint or "targeted-validation",
        source_tool="targeted-validation",
        evidence={
            "type": "targeted-validation-summary",
            "attempted": [{"cve": a[0], "target": a[1], "outcome": a[2]}
                          for a in attempted],
            "confirmed": len(confirmed),
            "unconfirmed": len(no_match),
            "no_template": len(no_template),
            "inconclusive": len(could_not),
        },
        severity="informational",
        confidence=0.9,
        status="candidate",
        description=desc,
        remediation=None,
    )


def validate(
    findings: list,
    scope,
    *,
    run_dir=None,
    runner: Optional[Runner] = None,
    max_templates: int = 15,
    timeout: int = 300,
    artifacts_dir: Optional[str] = None,
    templates_dir: Optional[str] = None,
    on_event: Optional[Callable[[str], None]] = None,
) -> list:
    """Run targeted validation and return the NEW findings it produced.

    Returns the validated findings (one per confirmed CVE+target) plus a single
    informational summary. Never mutates or drops the inputs; never raises for an
    individual template failure (each abstains). Call this with the scope proxy
    UP (the nuclei adapter requires it), after version->CVE correlation has added
    its candidates to ``findings``.
    """
    log = on_event or (lambda _m: None)
    run = runner or _default_runner(
        timeout, artifacts_dir, templates_dir=_resolve_templates_dir(templates_dir))
    cands = select_candidates(findings, max_templates=max_templates)
    if not cands:
        return []

    tmap = _version_target_map(findings)
    out: list = []
    attempted: list = []  # (cve, target, outcome)
    target_hint = ""

    for cand in cands:
        cve = cve_of(cand)
        cev = cand.evidence or {}
        key = (cev.get("product"), cev.get("version"))
        targets = tmap.get(key, [])
        if not targets:
            attempted.append((cve, None, "no-host"))
            log(f"targeted-validation: {cve} — could not locate the in-scope host "
                f"that disclosed {key[0]} {key[1]}; leaving candidate")
            continue
        for tgt in targets:
            target_hint = target_hint or tgt
            try:
                matches = run(tgt, cve, scope)
            except Exception as exc:  # proxy down, tool missing, run crashed
                # "No local nuclei template for this CVE" is a coverage limit, not a
                # tool failure — label it distinctly so 13 untestable CVEs don't read
                # as 13 broken runs. Verdict is unchanged: still left candidate.
                if type(exc).__name__ == "NoTemplateError" or \
                        "no template" in str(exc).lower():
                    attempted.append((cve, tgt, "no-template"))
                    log(f"targeted-validation: {cve} on {tgt} — no nuclei template "
                        f"available to test this CVE; leaving candidate "
                        f"(coverage limit, not a tool error)")
                    continue
                attempted.append((cve, tgt, f"error: {exc}"))
                log(f"targeted-validation: {cve} on {tgt} — could not run ({exc}); "
                    f"leaving candidate (NOT cleared)")
                continue
            if not matches:
                attempted.append((cve, tgt, "no-match"))
                log(f"targeted-validation: {cve} on {tgt} — template ran, no match; "
                    f"leaving candidate")
                continue
            vfind = _promote(cand, cve, tgt, matches, run_dir)
            if vfind is None:
                attempted.append((cve, tgt, "matched-no-anchor"))
                log(f"targeted-validation: {cve} on {tgt} — matched but proof could "
                    f"not be anchored to a real evidence id; leaving candidate")
                continue
            out.append(vfind)
            attempted.append((cve, tgt, "validated"))
            log(f"targeted-validation: {cve} on {tgt} — CONFIRMED, promoted to validated")

    summary = _summary_finding(attempted, target_hint)
    if summary is not None:
        out.append(summary)
    return out
