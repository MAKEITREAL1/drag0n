"""U4: language-neutral report facts.

The report is split into three layers so an English and an Arabic report come
from ONE set of facts (no drift, no re-extraction):

  * this module extracts a ``ReportModel`` from a run -- pure, language-neutral
    facts: identifiers, numbers, and closed-enum keys (severity/status/verdict/
    mode). It contains NO human-facing prose;
  * ``i18n.py`` holds the per-language label/catalog strings;
  * ``report.py`` renders ``ReportModel`` + a language into Markdown.

What stays verbatim in EVERY language (these are facts, not ours to translate):
finding ids, titles (tool-derived), CWE/CVE and rule ids, tool names, URLs/
locations, evidence excerpts, redaction markers, numbers, and any
tool-provided remediation. What gets localized: section headings, field labels,
the severity/status/verdict/mode words, generated fallback remediation, and
boilerplate notices.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from ..findings import Finding, FindingStore
from ..remediation import build_plan as _build_plan
from ..scope import Scope
from ..exploit.audit import AUDIT_FILENAME

logger = logging.getLogger("drag0n.report.model")

# Severity ordering (also the canonical severity key set). Keys are
# language-neutral; i18n maps them to display words.
_SEV_ORDER: dict[str, int] = {
    "critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0,
}
SEVERITY_KEYS = ("critical", "high", "medium", "low", "informational")


# ---- fact helpers (moved here from report.py; pure extraction) --------------

def cwe_cve(ev: dict[str, Any], f: Finding) -> str:
    """Real CWE/CVE identifiers only (never the tool's native rule id)."""
    cwe = f.cwe or ev.get("cwe")
    cve = ev.get("cve")
    parts = [p for p in (cwe, cve) if p]
    return ", ".join(parts) or "—"


def rule_id(ev: dict[str, Any], f: Finding) -> str:
    return ev.get("rule") or "—"


def verification_info(ev: dict[str, Any]) -> Optional[dict]:
    v = ev.get("verification")
    return v if isinstance(v, dict) else None


def exploitation_info(ev: dict[str, Any]) -> Optional[dict]:
    return ev.get("exploitation") if isinstance(ev.get("exploitation"), dict) else None


def evidence_excerpt(ev: dict[str, Any]) -> str:
    """Short, already-redacted evidence excerpt. Never returns the PoC body."""
    etype = ev.get("type")
    if etype == "http":
        return str(ev.get("response_excerpt") or "")
    if etype == "code":
        return str(ev.get("snippet") or "")
    if etype == "container":
        cve = ev.get("cve") or ev.get("rule") or ""
        pkg = ev.get("package") or ""
        version = ev.get("installed_version") or ""
        if cve and pkg and version:
            return f"{cve} in {pkg} {version}"
        if cve and pkg:
            return f"{cve} in {pkg}"
        if cve:
            return cve
        return f"{pkg} {version}".strip() or "—"
    if etype == "port":
        host = ev.get("host") or ev.get("ip") or ""
        port = ev.get("port")
        proto = ev.get("protocol", "tcp")
        return f"{host}:{port}/{proto}" if host and port else "—"
    return ""


def findings_for_run(store: FindingStore, run_id: str) -> list[Finding]:
    return [f for f in store.all() if f.run_id == run_id]


def finding_kind(ev: dict[str, Any]) -> str:
    """Classify a finding for impact wording: 'hardening' for configuration/IaC
    posture (trivy misconfig, evidence type 'config'), else 'vuln' — the directly
    exploitable classes (web/code/dependency-CVE/port). A dependency CVE stays a
    vuln; only config/IaC posture is hardening."""
    return "hardening" if ev.get("type") == "config" else "vuln"


def evidence_location(ev: dict[str, Any], f: Finding) -> str:
    """Human-readable location for a finding, by evidence type (verbatim fact)."""
    etype = ev.get("type")
    if etype in ("code", "config"):
        # "code" = SAST (semgrep/vulnhuntr); "config" = trivy misconfig/IaC.
        # Both carry the real file (and line) in evidence; without this the
        # location falls through to f.target (the scan root), losing the path.
        file_ = ev.get("file")
        if not file_:
            return str(f.target)   # no file -> scan root, never "<dir>:<line>"
        line = ev.get("line")
        return f"{file_}:{line}" if line is not None else str(file_)
    if etype == "http":
        req = ev.get("request")
        if isinstance(req, dict):
            method = req.get("method") or ""
            url = req.get("url") or f.target
            return f"{method} {url}".strip() or str(f.target)
        if isinstance(req, str):
            return req
        return ev.get("matched_at") or ev.get("url") or str(f.target)
    if etype == "container":
        pkg = ev.get("package") or ev.get("rule") or "?"
        version = ev.get("installed_version") or ev.get("version") or "?"
        return f"{pkg} {version}"
    if etype == "port":
        host = ev.get("host") or ev.get("ip") or f.target
        port = ev.get("port")
        proto = ev.get("protocol", "tcp")
        return f"{host}:{port}/{proto}"
    return str(f.target)


def references(ev: dict[str, Any], f: Finding) -> list:
    """Canonical reference links for a finding, built deterministically from its
    own CWE/CVE/rule identifiers (never invented): CWE -> MITRE, CVE -> NVD,
    rule -> the tool's id (no URL)."""
    refs: list = []
    cwe = f.cwe or ev.get("cwe")
    if cwe:
        for c in str(cwe).replace(" ", "").split(","):
            c = c.upper()
            num = c.replace("CWE-", "")
            if num.isdigit():
                refs.append({"label": c, "url": f"https://cwe.mitre.org/data/definitions/{num}.html"})
    cve = ev.get("cve")
    if cve:
        cid = str(cve).upper()
        refs.append({"label": cid, "url": f"https://nvd.nist.gov/vuln/detail/{cid}"})
    rule = ev.get("rule")
    if rule:
        refs.append({"label": str(rule), "url": None})
    # Tool-provided free-form references (verbatim facts; no canonical URL).
    extra = ev.get("references")
    if isinstance(extra, list):
        for r in extra:
            if r:
                refs.append({"label": str(r), "url": None})
    elif isinstance(extra, str) and extra:
        refs.append({"label": extra, "url": None})
    return refs


def cvss_info(ev: dict[str, Any]) -> Optional[dict]:
    """CVSS score/vector ONLY if the tool provided it. Never computed/invented.
    Accepts either a nested ``cvss`` dict or flat ``cvss_score``/``cvss_vector``/
    ``cvss_version`` keys. Returns {score, vector, version} or None."""
    c = ev.get("cvss")
    if isinstance(c, dict):
        score = c.get("score", c.get("base_score"))
        vector, version = c.get("vector"), c.get("version")
        if score is not None or vector:
            return {"score": score, "vector": vector, "version": version}
    score = ev.get("cvss_score")
    vector = ev.get("cvss_vector")
    version = ev.get("cvss_version")
    if score is not None or vector:
        return {"score": score, "vector": vector, "version": version}
    return None


def remediation_fact(f: Finding) -> Optional[str]:
    """Tool-provided remediation (priorities 1-2 of the old _remediation_for).

    This is the TOOL's text, so it is a fact and stays verbatim in every
    language. Returns None when the finding carries no tool remediation, in
    which case the renderer falls back to the localized catalog by
    (source_tool, severity)."""
    if f.remediation:
        return f.remediation
    ev = f.evidence or {}
    for k in ("remediation", "fix", "recommendation"):
        if k in ev and ev[k]:
            return ev[k]
    return None


def _audit_log_path(artifacts_dir: str) -> str:
    return os.path.join(artifacts_dir, AUDIT_FILENAME)


def exploitation_summary(audit_path: str) -> Optional[dict]:
    """Aggregate the exploit audit log into language-neutral counts, or None.

    Takes the already-joined audit-log path (same signature as the original
    report._exploitation_summary, which html.py still calls). Mirrors the
    original counting EXACTLY (broker_decision based; executed counted only
    within ALLOW; the U2 (method,url) duplicate detection; stopped_reason
    defaults to "") so the English report is unchanged.
    """
    if not audit_path or not os.path.exists(audit_path):
        return None
    with open(audit_path, encoding="utf-8") as f:
        records = [json.loads(line) for line in f if line.strip()]
    if not records:
        return None
    allow = sum(1 for r in records if r.get("broker_decision") == "ALLOW")
    block = sum(1 for r in records if r.get("broker_decision") == "BLOCK")
    executed = sum(1 for r in records
                   if r.get("broker_decision") == "ALLOW" and r.get("executed"))
    duplicates = 0
    _seen_allow: set = set()
    for r in records:
        if r.get("broker_decision") != "ALLOW":
            continue
        key = (r.get("method"), r.get("url"))
        if r.get("duplicate") or key in _seen_allow:
            duplicates += 1
        else:
            _seen_allow.add(key)
    stopped_reason = ""
    for r in records:
        if r.get("stopped_reason"):
            stopped_reason = r.get("stopped_reason", "")
            break
    return {
        "attempted": len(records), "allowed": allow, "blocked": block,
        "executed": executed, "duplicates": duplicates,
        "stopped_reason": stopped_reason,
    }


# ---- the model --------------------------------------------------------------

@dataclass
class FindingRow:
    id: str
    severity: str                      # enum key in SEVERITY_KEYS
    confidence: float
    status: str                        # enum key (candidate/validated/...)
    source_tool: str                   # verbatim identifier
    title: str                         # verbatim (tool-derived)
    rule_id: str                       # verbatim or "—"
    cwe_cve: str                       # verbatim or "—"
    location: str                      # verbatim
    response_excerpt: Optional[str]    # verbatim (already redacted upstream)
    has_poc: bool
    remediation_fact: Optional[str]    # tool-provided remediation (verbatim) or None
    verification: Optional[dict]       # {verdict(enum), confidence(num), model(id), needs_human_review}
    exploitation: Optional[dict]       # {verdict(enum), mode(enum), proof_summary(verbatim)}
    description: str = ""              # finding/tool-provided description (verbatim)
    references: list = field(default_factory=list)  # [{label, url|None}] verbatim ids
    cvss: Optional[dict] = None        # {score, vector, version} only if tool-provided
    kind: str = "vuln"                 # "vuln" | "hardening" — selects impact wording
    evidence_type: str = ""            # verbatim ev["type"] (e.g. "version-cve", "subdomain")
    kev: bool = False                  # CISA Known-Exploited (from the vuln DB)
    epss: Optional[float] = None       # EPSS exploitation probability 0.0-1.0, if supplied
    rollup_cves: list = field(default_factory=list)  # [{id,severity,kev,epss}] for a CVE rollup


@dataclass
class ReportModel:
    engagement: str
    domains: list
    repo_paths: list
    images: list
    run_id: str
    timestamp: str
    tools: list
    total: int
    sev_counts: dict
    verified: int
    verdicts: dict
    needs_human_review: int
    findings: list = field(default_factory=list)
    exploitation: Optional[dict] = None
    artifacts_dir: str = ""
    scan_status: Optional[dict] = None   # coverage: {target, planned, ran, skipped, errors}
    kev_count: int = 0                   # # findings flagged CISA Known-Exploited
    high_epss_count: int = 0             # # findings with EPSS >= 0.5
    kev_cves: list = field(default_factory=list)   # KEV CVE ids, priority order
    remediation_plan: list = field(default_factory=list)  # ordered PlanItem list


def write_scan_status(run_dir, *, target: str, scan_status: dict) -> None:
    """Persist which scanners ran/errored to ``<run_dir>/scan_status.json`` so a
    later run-dir report can disclose incomplete coverage (e.g. semgrep missing)
    instead of letting a partial scan read as complete. Best-effort: a write
    failure never aborts the scan."""
    import json as _json
    from pathlib import Path as _Path
    errors = list(scan_status.get("errors") or [])
    corr = list(scan_status.get("correlation_errors") or [])
    doc = {
        "target": target,
        "kind": scan_status.get("kind"),
        "planned": list(scan_status.get("planned") or []),
        "ran": list(scan_status.get("ran") or []),
        "skipped": list(scan_status.get("skipped") or []),
        "errors": errors,
        "correlation_errors": corr,
        "blocked_hosts": dict(scan_status.get("blocked_hosts") or {}),
        "status": "partial_failure" if (errors or corr) else "ok",
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    try:
        rd = _Path(run_dir)
        rd.mkdir(parents=True, exist_ok=True)
        (rd / "scan_status.json").write_text(
            _json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError as exc:
        logger.warning("could not write scan_status.json: %s", exc)


def read_scan_status(run_dir) -> Optional[dict]:
    """Load ``<run_dir>/scan_status.json`` if present, else None. Tolerates a
    missing or malformed file (returns None) so the report still renders."""
    import json as _json
    from pathlib import Path as _Path
    if not run_dir:
        return None
    p = _Path(run_dir) / "scan_status.json"
    if not p.is_file():
        return None
    try:
        data = _json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (ValueError, OSError):
        return None


def group_findings(rows: list) -> list:
    """Collapse FindingRows that are the SAME issue appearing in different places
    (e.g. one trivy rule across 40 Dockerfiles) into one group, so the report
    shows the rule once with an affected-locations list instead of N near-identical
    blocks. A row with no real rule_id is always its own singleton. Input order
    (already severity-sorted) is preserved.

    STRICT INVARIANT (no false merge / no fact loss): every field is rendered
    from the group's primary (members[0]), so two rows may merge ONLY when every
    rendered field except ``location`` and ``id`` is identical. Two guards enforce
    this:
      1. A row carrying any per-instance proof/verdict — verification,
         exploitation, response_excerpt, or a PoC — is NEVER merged (always its
         own singleton); those are unique to one occurrence and must not be
         dropped or misattributed (e.g. an LLM 'needs human review' verdict on
         one of two same-rule hits).
      2. The merge key includes every remaining rendered issue-level field
         (source_tool, status, severity, confidence, title, description,
         remediation, kind, cwe_cve, cvss, references), so any difference splits
         the group.

    Returns a list of dicts: {primary: FindingRow, count: int,
    locations: [(location, id), ...]}. A count==1 group renders byte-identically
    to the pre-grouping per-finding block."""
    import json
    from collections import OrderedDict

    def _norm(v):
        # Stable, hashable form of cvss (dict) / references (list of dicts).
        return json.dumps(v, sort_keys=True, default=str) if v is not None else None

    groups: "OrderedDict[tuple, list]" = OrderedDict()
    for r in rows:
        has_proof = bool(r.verification or r.exploitation
                         or r.response_excerpt or r.has_poc)
        if r.rule_id and r.rule_id != "—" and not has_proof:
            key = ("rule", r.rule_id, r.severity, r.title, r.description,
                   r.remediation_fact, r.kind, r.source_tool, r.status,
                   r.confidence, r.cwe_cve, _norm(r.cvss), _norm(r.references))
        else:
            key = ("uniq", r.id)   # no shared rule, or per-instance proof -> never merge
        groups.setdefault(key, []).append(r)
    return [
        {"primary": members[0], "count": len(members),
         "locations": [(m.location, m.id) for m in members]}
        for members in groups.values()
    ]


_EPSS_HIGH = 0.5   # EPSS >= this => flagged as high real-world exploitation probability


def _kev(ev: dict) -> bool:
    """True if the vuln DB marks this CVE as known-exploited (CISA KEV)."""
    return bool((ev or {}).get("kev"))


def _epss(ev: dict):
    """EPSS probability (0.0-1.0) if present, else None."""
    v = (ev or {}).get("epss")
    try:
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def _model_from_findings(run_id: str, findings: list, *, engagement: str,
                         domains: list, repo_paths: list, images: list,
                         artifacts_dir: str,
                         scan_status: Optional[dict] = None) -> ReportModel:
    """Shared core: build a ReportModel from a list of Finding + scope metadata.
    Both the FindingStore path and the run-dir path funnel through here, so the
    facts are extracted ONE way regardless of source."""
    # Severity stays the primary order; within a band, KEV (known-exploited)
    # findings lead, then higher EPSS, so the operator sees what to patch first.
    findings_sorted = sorted(
        findings,
        key=lambda f: (
            -_SEV_ORDER.get(f.severity, -1),
            0 if _kev(f.evidence or {}) else 1,
            -(_epss(f.evidence or {}) or 0.0),
            f.title,
        ),
    )
    total = len(findings_sorted)

    sev_counts = {s: 0 for s in _SEV_ORDER}
    for f in findings_sorted:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    verified = 0
    verdicts = {"true_positive": 0, "false_positive": 0, "uncertain": 0, "invalid": 0}
    needs_human_review = 0
    kev_cves: list[str] = []      # CVE ids flagged known-exploited, in priority order
    high_epss_count = 0
    rows: list[FindingRow] = []
    for f in findings_sorted:
        ev = f.evidence or {}
        if _kev(ev):
            kev_cves.append(ev.get("cve") or f.title)
        if (_epss(ev) or 0.0) >= _EPSS_HIGH:
            high_epss_count += 1
        v = verification_info(ev)
        if v:
            verified += 1
            vd = v.get("verdict")
            if vd in verdicts:
                verdicts[vd] += 1
            if v.get("needs_human_review"):
                needs_human_review += 1
        rows.append(FindingRow(
            id=f.id,
            severity=f.severity,
            confidence=float(f.confidence or 0.0),
            status=f.status,
            source_tool=f.source_tool,
            title=f.title,
            rule_id=rule_id(ev, f),
            cwe_cve=cwe_cve(ev, f),
            location=evidence_location(ev, f),
            response_excerpt=ev.get("response_excerpt") or None,
            has_poc=bool(ev.get("poc")),
            remediation_fact=remediation_fact(f),
            verification=v,
            exploitation=exploitation_info(ev),
            description=(f.description or "").strip(),
            references=references(ev, f),
            cvss=cvss_info(ev),
            kind=finding_kind(ev),
            evidence_type=(ev.get("type") or ""),
            kev=_kev(ev),
            epss=_epss(ev),
            rollup_cves=list(ev.get("cves") or []) if ev.get("type") in ("version-cve-rollup", "dep-cve-rollup") else [],
        ))

    return ReportModel(
        engagement=engagement,
        domains=list(domains or []),
        repo_paths=list(repo_paths or []),
        images=list(images or []),
        run_id=run_id,
        timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        tools=sorted({f.source_tool for f in findings_sorted}),
        total=total,
        sev_counts=sev_counts,
        verified=verified,
        verdicts=verdicts,
        needs_human_review=needs_human_review,
        findings=rows,
        exploitation=exploitation_summary(_audit_log_path(artifacts_dir) if artifacts_dir else ""),
        artifacts_dir=artifacts_dir,
        scan_status=scan_status,
        kev_count=len(kev_cves),
        high_epss_count=high_epss_count,
        kev_cves=kev_cves,
        remediation_plan=_build_plan(findings_sorted),
    )


def extract_model(run_id: str, store: FindingStore, scope: Scope,
                  artifacts_dir: str) -> ReportModel:
    """Build the language-neutral ReportModel for a run from a FindingStore
    (the rich source: full adapter evidence, CVSS, exploitation verdicts)."""
    return _model_from_findings(
        run_id, findings_for_run(store, run_id),
        engagement=scope.engagement, domains=scope.domains,
        repo_paths=scope.repo_paths, images=scope.images,
        artifacts_dir=artifacts_dir,
        scan_status=read_scan_status(getattr(store, "run_dir", None)),
    )


def findings_from_run_dir(run_dir) -> list[Finding]:
    """Load findings from a runner run directory's ``findings/*.json`` (the
    runner's own store), reconstructing Finding objects via from_runner_dict.

    NOTE: since B8, findings/*.json carry the adapter's full evidence in the
    ``report_evidence`` field, so a report built from here preserves file:line,
    rule ids, and the config/hardening class. Findings written before B8 (no
    report_evidence) still load, but degrade to the proof-gated essentials (id,
    title, severity, status, poc-presence, evidence ids, cwe, remediation)."""
    import json as _json
    from pathlib import Path as _Path
    fdir = _Path(run_dir) / "findings"
    out: list[Finding] = []
    if not fdir.is_dir():
        return out
    for fp in sorted(fdir.glob("*.json")):
        try:
            data = _json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("id"):
                # from_runner_dict runs the Finding invariant; a malformed or
                # unproven-"validated" finding must be SKIPPED (with a warning),
                # never crash the report for the whole run.
                out.append(Finding.from_runner_dict(data))
        except (ValueError, OSError, TypeError, AttributeError) as exc:
            # AttributeError guards a non-string id (e.g. {"id": 12345}) whose
            # .lower() blows up inside from_runner_dict.
            logger.warning("skipping unreadable finding %s: %s", fp.name, exc)
            continue
    return out


def extract_model_from_run_dir(run_dir, *, engagement: Optional[str] = None,
                               run_id: Optional[str] = None) -> ReportModel:
    """Build a ReportModel directly from a runner run directory — findings from
    ``findings/*.json``, scope metadata from ``scope.json`` if present, exploit
    audit from the run dir. Lets the console/CLI render a bilingual report for a
    run produced by the runner, not only by ``drag0n scan``."""
    from pathlib import Path as _Path
    rd = _Path(run_dir)
    findings = findings_from_run_dir(rd)

    # Runner scope.json (cyber-ops shape): {target, in_scope:[...], engagement?}.
    eng = engagement or ""
    domains: list = []
    repo_paths: list = []
    images: list = []
    scope_path = rd / "scope.json"
    if scope_path.is_file():
        try:
            sj = json.loads(scope_path.read_text(encoding="utf-8"))
            eng = engagement or sj.get("engagement") or sj.get("target") or ""
            dom = sj.get("in_scope") or sj.get("domains") or []
            domains = list(dom) if isinstance(dom, list) else []
            rp = sj.get("repo_paths") or []
            repo_paths = list(rp) if isinstance(rp, list) else []
            im = sj.get("images") or []
            images = list(im) if isinstance(im, list) else []
        except (ValueError, OSError):
            pass
    if not eng:
        eng = run_id or rd.name

    return _model_from_findings(
        run_id or rd.name, findings,
        engagement=eng, domains=domains, repo_paths=repo_paths, images=images,
        artifacts_dir=str(rd),
        scan_status=read_scan_status(rd),
    )
