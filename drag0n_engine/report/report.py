#!/usr/bin/env python3
"""drag0n — Markdown report generator (Phase 6; U4: English + Arabic).

Consumes a FindingStore, a Scope, and the artifacts directory, then produces a
human-readable Markdown report in the requested language. ONE language-neutral
fact model (``model.extract_model``) feeds every language's rendering, so the
English and Arabic reports describe exactly the same facts — identifiers, URLs,
CVE/CWE ids, tool names, numbers, and tool-provided remediation are verbatim in
both; only headings, labels, severity/status/verdict words, our generated
fallback remediation, and boilerplate are translated (see i18n.py).

* engagement header (name, targets, timestamp, tools)
* executive summary with severity counts + LLM verification split
* findings sorted critical → informational with location, evidence, remediation
* exploitation summary from the audit log
* footer noting full PoC and raw output live in drag0n_run_artifacts/<run_id>/
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Optional

from ..findings import FindingStore
from ..scope import Scope
from .. import __version__
from . import i18n
from . import model as _model
from .model import ReportModel, extract_model, group_findings

_SEV_DISPLAY_ORDER = ("critical", "high", "medium", "low", "informational")

# ─── Backward-compatible helper aliases ──────────────────────────────────────
# Fact helpers moved to model.py (U4). html.py (English HTML renderer) still
# imports these underscore names from here; keep them resolvable. The HTML
# renderer gains Arabic in U4b, at which point it will consume the model too.
_SEV_ORDER = _model._SEV_ORDER
_audit_log_path = _model._audit_log_path
_cwe_cve = _model.cwe_cve
_rule_id = _model.rule_id
_evidence_excerpt = _model.evidence_excerpt
_evidence_location = _model.evidence_location
_verification_info = _model.verification_info
_exploitation_info = _model.exploitation_info
_exploitation_summary = _model.exploitation_summary
_findings_for_run = _model.findings_for_run


def _remediation_for(f) -> str:
    """English remediation (tool-provided fact, else English fallback catalog).
    Kept for the English HTML renderer; the Markdown path localizes via i18n."""
    return _model.remediation_fact(f) or i18n.remediation("en", f.source_tool, f.severity)


def _sev_table(key: str, lang: str) -> str:
    """Severity word for the summary table. EN keeps the capitalized key
    (byte-identity); AR uses the Arabic word."""
    return key.capitalize() if lang == "en" else i18n.SEVERITY_AR.get(key, key)


def _coverage_md(model: ReportModel, lx: dict) -> list[str]:
    """Markdown for the scan-coverage block, or [] when no scan_status is present.
    Shared by the main report body AND the no-findings path, so a scan where every
    scanner errored (0 findings) can never read as 'clean'. (honest-verification.)"""
    ss = model.scan_status or {}
    if not ss:
        return []
    ran = ss.get("ran") or []
    errors = ss.get("errors") or []
    corr = ss.get("correlation_errors") or []
    cov = f"\n**{lx['scan_coverage']}:** "
    if ran:
        cov += f"{lx['coverage_ran']}: {', '.join(ran)}. "
    if not errors:
        cov += (lx["coverage_complete_reduced"]
                if ((ss.get("blocked_hosts") or {}) or corr) else lx["coverage_complete"])
    out = [cov + "\n"]
    if errors:
        out.append(f"\n> ⚠ **{lx['coverage_incomplete']}**\n>\n")
        for e in errors:
            out.append(f"> - `{e}`\n")   # code span: literal, no MD injection
    blocked = ss.get("blocked_hosts") or {}
    if blocked:
        out.append(f"\n> ⚠ **{lx['access_interference']}**\n>\n")
        for host, reason in blocked.items():
            out.append(f"> - `{host}` — {reason}\n")
        out.append(f">\n> {lx['access_interference_note']}\n")
    if corr:
        out.append(f"\n> ⚠ **{lx['correlation_gap']}**\n>\n")
        for c in corr:
            label = f"{c.get('product','')} {c.get('version','')}".strip() or "?"
            reason = str(c.get("reason") or "").strip()
            out.append(f"> - `{label}`" + (f" — {reason}" if reason else "") + "\n")
        out.append(f">\n> {lx['correlation_gap_note']}\n")
    return out


def _render(model: ReportModel, lang: str = "en") -> str:
    """Render ``model`` to Markdown in ``lang`` (en|ar). English output is
    byte-identical to the historical report."""
    lx = i18n.L.get(lang, i18n.L["en"])

    if not model.findings:
        head = [
            f"# {lx['report_title']}\n\n",
            f"- **{lx['engagement']}:** {model.engagement}\n",
            f"- **{lx['run_id']}:** {model.run_id}\n",
            f"- **{lx['timestamp']}:** {model.timestamp}\n\n",
        ]
        # A partial/failed scan with 0 findings must disclose that the absence of
        # findings is UNTESTED, not clean — show coverage before "no findings".
        cov = _coverage_md(model, lx)
        if cov:
            head += cov + ["\n"]
        head.append(f"{lx['no_findings']}")
        return "".join(head)

    ss = model.scan_status or {}
    _targets = ", ".join(model.domains) if model.domains else (ss.get("target") or lx["na"])
    lines = []
    lines.append(f"# {lx['report_title']}\n\n")
    lines.append(f"- **{lx['engagement']}:** {model.engagement}\n")
    lines.append(f"- **{lx['targets']}:** {_targets}\n")
    if model.repo_paths:
        lines.append(f"- **{lx['repo_paths']}:** {', '.join(model.repo_paths)}\n")
    if model.images:
        lines.append(f"- **{lx['images']}:** {', '.join(model.images)}\n")
    lines.append(f"- **{lx['run_id']}:** {model.run_id}\n")
    lines.append(f"- **{lx['timestamp']}:** {model.timestamp}\n")
    lines.append(f"- **{lx['scan_tools']}:** drag0n_engine.operator, {', '.join(model.tools)}\n")
    lines.append("\n---\n\n")

    # Executive summary
    lines.append(f"## {lx['exec_summary']}\n\n")
    lines.append(f"- **{lx['total_findings']}:** {model.total}\n\n")
    lines.append(f"| {lx['th_severity']} | {lx['th_count']} |\n")
    lines.append("|----------|-------|\n")
    for s in _SEV_DISPLAY_ORDER:
        lines.append(f"| {_sev_table(s, lang)} | {model.sev_counts.get(s, 0)} |\n")
    lines.append(f"| **{lx['total']}** | **{model.total}** |\n")
    lines.append("\n")
    lines.append(f"> {lx['severity_note']}\n\n")

    # Priority callout — known-exploited (CISA KEV) and high-EPSS lead the triage,
    # so the operator patches what's actually being exploited first.
    if model.kev_count or model.high_epss_count:
        bits = []
        if model.kev_count:
            lead = ", ".join(str(c) for c in model.kev_cves[:10])
            more = "" if len(model.kev_cves) <= 10 else f" (+{len(model.kev_cves) - 10})"
            bits.append(f"**{model.kev_count}** {lx['kev_summary']}: {lead}{more}")
        if model.high_epss_count:
            bits.append(f"**{model.high_epss_count}** {lx['epss_summary']}")
        lines.append(f"> ⚠ **{lx['priority']}:** " + "; ".join(bits) + "\n\n")

    lines.append(f"- **{lx['llm_verified']}:** {model.verified}\n")
    if model.verified:
        lines.append("  - " + ", ".join(
            f"{i18n.enum(v, lang, i18n.VERDICT_AR)}: {model.verdicts[v]}"
            for v in ("true_positive", "false_positive", "uncertain", "invalid")
            if model.verdicts[v]
        ) + "\n")
    if model.needs_human_review:
        lines.append(f"- **{lx['needs_human_review']}:** {model.needs_human_review}\n")
    lines.append("\n---\n\n")

    # Remediation plan — the ordered "fix this first" list, grouped by fix.
    if model.remediation_plan:
        lines.append(f"## {lx['remediation_plan']}\n\n")
        lines.append(f"> {lx['remediation_plan_note']}\n\n")
        for item in model.remediation_plan:
            tags = [f"{i18n.sev(item.severity, lang)}"]
            if item.validated:
                tags.append(lx["rem_validated"])
            if item.kev:
                tags.append(lx["kev_flag"])
            if item.epss_max >= 0.5:
                tags.append(f"EPSS {item.epss_max:.2f}")
            covers = f" — {lx['rem_clears']} {item.count}" if item.count > 1 else ""
            where = f" ({lx['rem_affects']}: {', '.join(item.hosts)})" if item.hosts else ""
            lines.append(f"{item.priority}. **[{' · '.join(tags)}]** {item.action}{covers}{where}\n")
        lines.append("\n---\n\n")

    # Scope & Methodology (PTES)
    lang_key = lang if lang in i18n.METHODOLOGY else "en"
    lines.append(f"## {lx['scope_methodology']}\n\n")
    # Target(s): fall back to the scanned target recorded in scan_status when no
    # scope domains were present (e.g. a run-dir report with no scope.json).
    lines.append(f"- **{lx['targets']}:** {_targets}\n")
    if model.repo_paths:
        lines.append(f"- **{lx['repo_paths']}:** {', '.join(model.repo_paths)}\n")
    if model.images:
        lines.append(f"- **{lx['images']}:** {', '.join(model.images)}\n")
    lines.append("\n")
    lines.append(i18n.METHODOLOGY[lang_key].format(
        tools="drag0n_engine.operator, " + ", ".join(model.tools)) + "\n")
    lines.append(f"\n{lx['confidence_note']}\n")
    # Per-technique "how these were found" notes — only for kinds present, so a
    # reader understands version-CVE and subdomain findings are leads, not
    # confirmed exploitable vulns. (honest-verification invariant.)
    _present = {getattr(f, "evidence_type", "") for f in model.findings}
    for _et in ("version-cve", "subdomain"):
        if _et in _present:
            _note = i18n.HOW_FOUND[_et].get(lang_key, i18n.HOW_FOUND[_et]["en"])
            lines.append(f"\n{_note}\n")
    # Scan coverage — disclose any scanner that errored, so an incomplete scan is
    # never presented as complete. (honest-verification invariant.)
    lines += _coverage_md(model, lx)
    lines.append("\n---\n\n")

    # Findings — each in the HackerOne/OSCP per-vulnerability shape.
    lines.append(f"## {lx['findings']}\n\n")
    lines.append(f"{lx['findings_preamble']}\n\n")
    groups = group_findings(model.findings)
    # Overview-by-rule table: one row per group (rule or title), severity, count.
    if groups:
        lines.append(f"### {lx['findings_overview']}\n\n")
        lines.append(f"| {lx['th_rule']} | {lx['th_severity']} | {lx['th_count']} |\n")
        lines.append("|------|----------|-------|\n")
        for g in groups:
            r = g["primary"]
            label = r.rule_id if r.rule_id and r.rule_id != "—" else r.title
            label = label.replace("|", "\\|").replace("\n", " ")   # keep table cell intact
            lines.append(f"| {label} | {_sev_table(r.severity, lang)} | {g['count']} |\n")
        lines.append("\n")
    for g in groups:
        r = g["primary"]
        lines.append(f"### [{i18n.sev(r.severity, lang)}] {r.title}\n\n")
        if g["count"] == 1:
            lines.append(f"- **{lx['f_id']}:** {r.id}\n")
        sev_line = f"- **{lx['f_severity']}:** {i18n.sev(r.severity, lang)}"
        if r.cvss:
            parts = []
            if r.cvss.get("score") is not None:
                parts.append(str(r.cvss["score"]))
            if r.cvss.get("vector"):
                parts.append(str(r.cvss["vector"]))
            ver = f" (v{r.cvss['version']})" if r.cvss.get("version") else ""
            if parts:
                sev_line += f" — **{lx['f_cvss']}:** {' '.join(parts)}{ver}"
        lines.append(sev_line + "\n")
        lines.append(f"- **{lx['f_confidence']}:** {r.confidence:.2f}\n")
        if r.kev:
            lines.append(f"- ⚠ **{lx['kev_flag']}**\n")
        if r.epss is not None:
            lines.append(f"- **{lx['epss_label']}:** {r.epss:.2f} ({r.epss * 100:.0f}%)\n")
        lines.append(f"- **{lx['f_status']}:** {i18n.enum(r.status, lang, i18n.STATUS_AR)}\n")
        lines.append(f"- **{lx['f_source']}:** {r.source_tool}\n")
        if g["count"] == 1:
            lines.append(f"- **{lx['f_location']}:** {r.location}\n")
        else:
            lines.append(f"- **{lx['f_affected']}** ({g['count']}):\n")
            for loc, fid in g["locations"]:
                lines.append(f"  - {loc} ({fid})\n")
        if r.description:
            lines.append(f"- **{lx['f_description']}:** {r.description}\n")
        if r.rollup_cves:
            lines.append(f"- **{lx['rollup_cves_label']}** ({len(r.rollup_cves)}):\n")
            for c in r.rollup_cves:
                flags = []
                if c.get("kev"):
                    flags.append(lx["kev_flag"])
                if c.get("epss") is not None:
                    try:
                        flags.append(f"EPSS {float(c['epss']):.2f}")
                    except (TypeError, ValueError):
                        pass
                suffix = f" — {', '.join(flags)}" if flags else ""
                lines.append(f"  - {c.get('id', '?')} [{i18n.sev(c.get('severity', 'informational'), lang)}]{suffix}\n")
        lines.append(f"- **{lx['f_impact']}:** {i18n.impact(r.kind, r.severity, lang)}\n")
        if r.response_excerpt:
            lines.append(f"- **{lx['f_response']}:** {r.response_excerpt}\n")
        # Steps to Reproduce: the redacted proof line if we have one, else a
        # pointer to the artifacts (the raw PoC is never inlined).
        steps = None
        if r.exploitation and r.exploitation.get("proof_summary"):
            steps = r.exploitation["proof_summary"]
        elif r.has_poc:
            steps = lx["steps_artifacts"].format(run_id=model.run_id)
        if steps:
            lines.append(f"- **{lx['f_steps']}:** {steps}\n")
        rem = r.remediation_fact or i18n.remediation(lang, r.source_tool, r.severity)
        lines.append(f"- **{lx['f_remediation']}:** {rem}\n")
        if r.references:
            refs = ", ".join(
                f"[{ref['label']}]({ref['url']})" if ref.get("url") else ref["label"]
                for ref in r.references
            )
            lines.append(f"- **{lx['f_references']}:** {refs}\n")
        v = r.verification
        if v:
            vc = v.get("confidence", 0)
            try:
                vc = float(vc)
            except (TypeError, ValueError):
                vc = 0.0
            detail = lx["verification_detail"].format(c=f"{vc:.2f}", m=v.get("model", "?"))
            lines.append(f"- **{lx['f_verification']}:** {i18n.enum(v.get('verdict', '?'), lang, i18n.VERDICT_AR)} ({detail})\n")
            if v.get("needs_human_review"):
                lines.append(f"- **{lx['needs_human_review_inline']}**\n")
        expl = r.exploitation
        if expl:
            verdict = i18n.enum(expl.get("verdict", "?"), lang, i18n.VERDICT_AR)
            mode = i18n.enum(expl.get("mode", "?"), lang, i18n.MODE_AR)
            proof = expl.get("proof_summary", "")
            lines.append(f"- **{lx['f_exploitation']}:** {verdict} ({lx['mode']}: {mode})")
            if proof:
                lines.append(f"  - **{lx['f_proof']}:** {proof}\n")
            else:
                lines.append("\n")
        lines.append("\n")

    # Exploitation summary
    expl = model.exploitation
    if expl:
        lines.append(f"## {lx['expl_summary']}\n\n")
        lines.append(f"- **{lx['total_actions']}:** {expl['attempted']}\n")
        lines.append(f"- **{lx['allowed']}:** {expl['allowed']}\n")
        lines.append(f"- **{lx['blocked']}:** {expl['blocked']}\n")
        lines.append(f"- **{lx['executed']}:** {expl['executed']}\n")
        lines.append(f"- **{lx['duplicates']}:** {expl['duplicates']}\n")
        if expl.get("stopped_reason"):
            lines.append(f"- **{lx['stopped']}:** {expl['stopped_reason']}\n")
        lines.append("\n")

    # Artifacts footer
    lines.append(f"## {lx['artifacts_heading']}\n\n")
    lines.append(f"{lx['artifacts_body']}\n\n")
    lines.append(f"{lx['artifacts_dir']}: ``{model.artifacts_dir}``\n\n")
    lines.append(lx["generated_by"].format(version=__version__) + "\n")

    return "\n".join(lines)


def build_report(
    run_id: str,
    store: FindingStore,
    scope: Scope,
    artifacts_dir: str,
    lang: str = "en",
) -> str:
    """Build the Markdown report for a run in ``lang`` (en|ar). Facts come from
    one language-neutral extraction, so EN and AR describe the same findings."""
    model = extract_model(run_id, store, scope, artifacts_dir)
    return _render(model, lang)


def render_markdown(model: ReportModel, lang: str = "en") -> str:
    """Render an already-extracted ReportModel to Markdown (lets callers render
    a run-dir model via extract_model_from_run_dir)."""
    return _render(model, lang)


def write_report(md: str, path: str) -> str:
    """Write ``md`` to ``path`` and return the path actually written.

    If ``path`` ends with ``.pdf`` and a renderer (pandoc/weasyprint/typst) is
    available, a PDF is emitted. Otherwise the Markdown is written as-is and a
    note is printed.
    """
    out_path = Path(path)
    if path.endswith(".pdf"):
        if shutil.which("pandoc"):
            try:
                subprocess.run(
                    ["pandoc", "-f", "markdown", "-o", str(out_path), "-"],
                    input=md.encode("utf-8"),
                    check=True,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                return str(out_path)
            except subprocess.CalledProcessError:
                pass
        try:
            from weasyprint import HTML
            HTML(string=md).write_pdf(str(out_path))
            return str(out_path)
        except ImportError:
            pass
        if shutil.which("typst"):
            try:
                subprocess.run(
                    ["typst", "compile", "-", str(out_path)],
                    input=md.encode("utf-8"),
                    check=True,
                )
                return str(out_path)
            except subprocess.CalledProcessError:
                pass
        md_path = out_path.with_suffix(".md")
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md, encoding="utf-8")
        print(f"[warn] No PDF renderer available; wrote Markdown to {md_path}")
        return str(md_path)
    else:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
        return str(out_path)


# ─── CLI convenience ────────────────────────────────────────────────────────


def cli_report(
    run_id: str,
    db_path: str,
    scope_path: str,
    artifacts_dir: str,
    out_path: str,
    lang: str = "en",
) -> int:
    """CLI entry point for ``drag0n report``."""
    try:
        store = FindingStore(db_path)
        scope = Scope.load(scope_path)
        md = build_report(run_id, store, scope, artifacts_dir, lang=lang)
        write_report(md, out_path)
        return 0
    except Exception as e:
        print(f"[error] {e}")
        return 1


def _find_renderer() -> Optional[str]:
    """Return the name of an available PDF renderer, or None."""
    import shutil

    if shutil.which("pandoc"):
        return "pandoc"
    try:
        import weasyprint  # noqa: F401
        return "weasyprint"
    except ImportError:
        pass
    try:
        import typst  # noqa: F401
        return "typst"
    except ImportError:
        pass
    return None
