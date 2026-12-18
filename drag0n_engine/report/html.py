"""Self-contained HTML run report (Phase 3; U4b: English + Arabic, RTL-aware).

``build_html`` renders the same facts as ``report.build_report`` — from the one
language-neutral ``extract_model`` — to a single standalone .html file, in the
requested language. It is fully offline: all CSS is inline, no external
resources are referenced, and it opens in a browser with no network. For Arabic
the document is emitted with ``lang="ar" dir="rtl"`` so it lays out
right-to-left; Latin identifiers (CVE/CWE ids, URLs, tool names) sit correctly
inside RTL text via the browser's bidi handling.

All finding-derived text is UNTRUSTED and HTML-escaped everywhere it is
inserted, so the report can never become an XSS vector. ``evidence["poc"]``
bodies are NEVER embedded (sensitivity rule).
"""

from __future__ import annotations

import html
from pathlib import Path
from typing import Optional

from ..findings import FindingStore
from ..scope import Scope
from .. import __version__
from . import i18n
from .model import ReportModel, FindingRow, extract_model, group_findings

_SEV_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#d97706",
    "low": "#65a30d",
    "informational": "#2563eb",
}

# text-align:start (not left) so tables flip correctly under dir="rtl".
_CSS = """
:root { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
body { margin: 0; padding: 24px; color: #1f2937; line-height: 1.6; }
h1 { font-size: 1.5rem; margin: 0 0 8px; }
h2 { font-size: 1.125rem; margin: 24px 0 12px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
h3 { font-size: 1rem; margin: 16px 0 8px; }
p { margin: 4px 0; }
ul { margin: 4px 0 4px 20px; }
table { border-collapse: collapse; width: 100%; margin: 8px 0; font-size: 0.875rem; }
th, td { border: 1px solid #e5e7eb; padding: 6px 8px; text-align: start; }
th { background: #f9fafb; font-weight: 600; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.8125rem; direction: ltr; unicode-bidi: embed; }
code { background: #f3f4f6; padding: 1px 4px; border-radius: 3px; }
a { color: #2563eb; }
.meta { list-style: none; padding: 0; margin: 0 0 16px; }
.meta li { margin: 4px 0; }
hr { border: none; border-top: 1px solid #e5e7eb; margin: 24px 0; }
.sev-badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; color: #fff; }
.finding { border: 1px solid #e5e7eb; border-radius: 6px; margin: 12px 0; overflow: hidden; }
.finding .body { padding: 12px 14px; background: #fafafa; }
.finding .meta-row { margin: 4px 0; font-size: 0.875rem; }
.finding .meta-row b { color: #374151; }
.sensitive { background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 12px 14px; margin: 16px 0; font-size: 0.875rem; }
.sensitive b { color: #92400e; }
footer { margin-top: 32px; font-size: 0.8125rem; color: #6b7280; border-top: 1px solid #e5e7eb; padding-top: 12px; }
"""


def _escape(text: Optional[str]) -> str:
    if text is None:
        return ""
    return html.escape(str(text), quote=True)


def _sev_badge(severity: str, lang: str) -> str:
    color = _SEV_COLOR.get(severity, "#6b7280")
    return (f'<span class="sev-badge" style="background:{color}">'
            f"{_escape(i18n.sev(severity, lang))}</span>")


def _refs_html(refs: list) -> str:
    out = []
    for r in refs:
        label = _escape(r.get("label"))
        url = r.get("url")
        out.append(f'<a href="{_escape(url)}">{label}</a>' if url else label)
    return ", ".join(out)


def _finding_html(r: FindingRow, lang: str, lx: dict, run_id: str,
                  count: int = 1, locations: list | None = None) -> str:
    badge = _sev_badge(r.severity, lang)
    open_attr = " open" if r.severity in ("critical", "high") else ""
    rows = []

    sev_txt = _escape(i18n.sev(r.severity, lang))
    if r.cvss:
        bits = []
        if r.cvss.get("score") is not None:
            bits.append(_escape(r.cvss["score"]))
        if r.cvss.get("vector"):
            bits.append(f"<code>{_escape(r.cvss['vector'])}</code>")
        ver = f" (v{_escape(r.cvss['version'])})" if r.cvss.get("version") else ""
        if bits:
            sev_txt += f' — <b>{_escape(lx["f_cvss"])}:</b> {" ".join(bits)}{ver}'

    if count == 1:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_id"])}:</b> <code>{_escape(r.id)}</code></p>')
    _prio = ""
    if getattr(r, "kev", False):
        _prio += f'  <b>⚠ {_escape(lx["kev_flag"])}</b>'
    if getattr(r, "epss", None) is not None:
        _prio += f'  <b>{_escape(lx["epss_label"])}:</b> {r.epss:.2f} ({r.epss * 100:.0f}%)'
    rows.append(f'<p class="meta-row"><b>{_escape(lx["f_severity"])}:</b> {sev_txt}  '
                f'<b>{_escape(lx["f_confidence"])}:</b> {r.confidence:.2f}  '
                f'<b>{_escape(lx["f_status"])}:</b> {_escape(i18n.enum(r.status, lang, i18n.STATUS_AR))}  '
                f'<b>{_escape(lx["f_source"])}:</b> {_escape(r.source_tool)}{_prio}</p>')
    if count == 1:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_location"])}:</b> <code>{_escape(r.location)}</code></p>')
    else:
        items = "".join(
            f'<li><code>{_escape(loc)}</code> (<code>{_escape(fid)}</code>)</li>'
            for loc, fid in (locations or [])
        )
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_affected"])}</b> ({count}):</p><ul>{items}</ul>')
    if r.description:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_description"])}:</b> {_escape(r.description)}</p>')
    if r.rollup_cves:
        items = []
        for c in r.rollup_cves:
            flags = []
            if c.get("kev"):
                flags.append(_escape(lx["kev_flag"]))
            if c.get("epss") is not None:
                try:
                    flags.append(f"EPSS {float(c['epss']):.2f}")
                except (TypeError, ValueError):
                    pass
            suffix = f" — {', '.join(flags)}" if flags else ""
            sev_c = _escape(i18n.sev(c.get("severity", "informational"), lang))
            items.append(f"<li><code>{_escape(str(c.get('id', '?')))}</code> [{sev_c}]{suffix}</li>")
        rows.append(f'<p class="meta-row"><b>{_escape(lx["rollup_cves_label"])}</b> ({len(r.rollup_cves)}):</p><ul>{"".join(items)}</ul>')
    rows.append(f'<p class="meta-row"><b>{_escape(lx["f_impact"])}:</b> {_escape(i18n.impact(r.kind, r.severity, lang))}</p>')
    if r.response_excerpt:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_response"])}:</b> <code>{_escape(r.response_excerpt)}</code></p>')
    steps = None
    if r.exploitation and r.exploitation.get("proof_summary"):
        steps = r.exploitation["proof_summary"]
    elif r.has_poc:
        steps = lx["steps_artifacts"].format(run_id=run_id)
    if steps:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_steps"])}:</b> {_escape(steps)}</p>')
    rem = r.remediation_fact or i18n.remediation(lang, r.source_tool, r.severity)
    rows.append(f'<p class="meta-row"><b>{_escape(lx["f_remediation"])}:</b> {_escape(rem)}</p>')
    if r.references:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_references"])}:</b> {_refs_html(r.references)}</p>')

    v = r.verification
    if v:
        detail = lx["verification_detail"].format(c=_escape(v.get("confidence", "")), m=_escape(v.get("model", "")))
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_verification"])}:</b> '
                    f'{_escape(i18n.enum(v.get("verdict", ""), lang, i18n.VERDICT_AR))} ({detail})</p>')
        if v.get("needs_human_review"):
            rows.append(f'<p class="meta-row"><b>{_escape(lx["needs_human_review_inline"])}</b></p>')
    x = r.exploitation
    if x:
        rows.append(f'<p class="meta-row"><b>{_escape(lx["f_exploitation"])}:</b> '
                    f'{_escape(i18n.enum(x.get("verdict", ""), lang, i18n.VERDICT_AR))} '
                    f'({_escape(lx["mode"])}: {_escape(i18n.enum(x.get("mode", ""), lang, i18n.MODE_AR))})</p>')
        if x.get("proof_summary"):
            rows.append(f'<p class="meta-row">{_escape(x["proof_summary"])}</p>')

    return (f'<details{open_attr}><summary>{badge} {_escape(r.title)}</summary>'
            f'<div class="body">{"".join(rows)}</div></details>')


def _exploitation_summary_html(expl: Optional[dict], lx: dict) -> Optional[str]:
    if expl is None:
        return None
    parts = [
        f"<h2>{_escape(lx['expl_summary'])}</h2>", "<table>",
        f"<tr><th>{_escape(lx['total_actions'])}</th><td>{expl['attempted']}</td></tr>",
        f"<tr><th>{_escape(lx['allowed'])}</th><td>{expl['allowed']}</td></tr>",
        f"<tr><th>{_escape(lx['blocked'])}</th><td>{expl['blocked']}</td></tr>",
        f"<tr><th>{_escape(lx['executed'])}</th><td>{expl['executed']}</td></tr>",
        f"<tr><th>{_escape(lx['duplicates'])}</th><td>{expl['duplicates']}</td></tr>",
    ]
    if expl["stopped_reason"]:
        parts.append(f"<tr><th>{_escape(lx['stopped'])}</th><td>{_escape(expl['stopped_reason'])}</td></tr>")
    parts.append("</table>")
    return "\n".join(parts)


def build_html(
    run_id: str,
    store: FindingStore,
    scope: Scope,
    *,
    artifacts_dir: str = "drag0n_run_artifacts",
    lang: str = "en",
) -> str:
    """Build a self-contained HTML report for ``run_id`` in ``lang`` (en|ar).
    Arabic is emitted RTL. Facts come from the one shared ``extract_model``."""
    return render_html(extract_model(run_id, store, scope, artifacts_dir), lang)


def render_html(model: ReportModel, lang: str = "en") -> str:
    """Render an already-extracted ReportModel to a self-contained HTML document
    in ``lang`` (en|ar; Arabic is RTL). Used by build_html and by the run-dir
    report path (extract_model_from_run_dir)."""
    lx = i18n.L.get(lang, i18n.L["en"])
    lang_key = lang if lang in i18n.METHODOLOGY else "en"
    direction = i18n.DIRECTION.get(lang, "ltr")
    ss = model.scan_status or {}

    p: list[str] = []
    p.append("<!DOCTYPE html>")
    p.append(f'<html lang="{_escape(lang)}" dir="{direction}">')
    p.append("<head>")
    p.append('<meta charset="utf-8">')
    p.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    p.append(f"<title>{_escape(lx['report_title'])} — {_escape(model.engagement)}</title>")
    p.append(f"<style>{_CSS}</style>")
    p.append("</head>")
    p.append("<body>")

    # Header
    p.append(f"<h1>{_escape(lx['report_title'])}</h1>")
    p.append('<ul class="meta">')
    p.append(f"<li><b>{_escape(lx['engagement'])}:</b> {_escape(model.engagement)}</li>")
    tgt = (", ".join(_escape(t) for t in model.domains) if model.domains
           else _escape(ss.get("target") or lx["na"]))
    p.append(f"<li><b>{_escape(lx['targets'])}:</b> {tgt}</li>")
    p.append(f"<li><b>{_escape(lx['run_id'])}:</b> <code>{_escape(model.run_id)}</code></li>")
    p.append(f"<li><b>{_escape(lx['timestamp'])}:</b> <code>{_escape(model.timestamp)}</code></li>")
    p.append(f"<li><b>{_escape(lx['scan_tools'])}:</b> drag0n_engine.operator, {', '.join(_escape(t) for t in model.tools)}</li>")
    p.append("</ul>")
    p.append("<hr>")

    # Executive Summary
    p.append(f"<h2>{_escape(lx['exec_summary'])}</h2>")
    p.append(f"<p><b>{_escape(lx['total_findings'])}:</b> {model.total}</p>")
    p.append("<table>")
    p.append(f"<tr><th>{_escape(lx['th_severity'])}</th><th>{_escape(lx['th_count'])}</th></tr>")
    for s in ("critical", "high", "medium", "low", "informational"):
        label = s.capitalize() if lang == "en" else i18n.SEVERITY_AR.get(s, s)
        p.append(f"<tr><td>{_escape(label)}</td><td>{model.sev_counts.get(s, 0)}</td></tr>")
    p.append(f"<tr><td><b>{_escape(lx['total'])}</b></td><td><b>{model.total}</b></td></tr>")
    p.append("</table>")
    p.append(f'<p class="sensitive">{_escape(lx["severity_note"])}</p>')
    # Priority callout — KEV / high-EPSS lead the triage.
    if model.kev_count or model.high_epss_count:
        bits = []
        if model.kev_count:
            lead = ", ".join(_escape(str(c)) for c in model.kev_cves[:10])
            more = "" if len(model.kev_cves) <= 10 else f" (+{len(model.kev_cves) - 10})"
            bits.append(f"<b>{model.kev_count}</b> {_escape(lx['kev_summary'])}: {lead}{more}")
        if model.high_epss_count:
            bits.append(f"<b>{model.high_epss_count}</b> {_escape(lx['epss_summary'])}")
        p.append(f'<p class="sensitive">⚠ <b>{_escape(lx["priority"])}:</b> '
                 + "; ".join(bits) + "</p>")
    if model.verified:
        p.append(f"<p><b>{_escape(lx['llm_verified'])}:</b> {model.verified}</p>")
    if model.needs_human_review:
        p.append(f"<p><b>{_escape(lx['needs_human_review'])}:</b> {model.needs_human_review}</p>")
    p.append("<hr>")

    # Remediation plan — ordered "fix this first" list, grouped by fix.
    if model.remediation_plan:
        p.append(f"<h2>{_escape(lx['remediation_plan'])}</h2>")
        p.append(f'<p class="sensitive">{_escape(lx["remediation_plan_note"])}</p>')
        p.append("<ol>")
        for item in model.remediation_plan:
            tags = [_escape(i18n.sev(item.severity, lang))]
            if item.validated:
                tags.append(_escape(lx["rem_validated"]))
            if item.kev:
                tags.append(_escape(lx["kev_flag"]))
            if item.epss_max >= 0.5:
                tags.append(f"EPSS {item.epss_max:.2f}")
            covers = f" — {_escape(lx['rem_clears'])} {item.count}" if item.count > 1 else ""
            where = (f' ({_escape(lx["rem_affects"])}: '
                     f'{", ".join(_escape(h) for h in item.hosts)})' if item.hosts else "")
            p.append(f"<li><b>[{' · '.join(tags)}]</b> {_escape(item.action)}{covers}{where}</li>")
        p.append("</ol><hr>")

    # Scope & Methodology
    p.append(f"<h2>{_escape(lx['scope_methodology'])}</h2>")
    p.append(f"<p><b>{_escape(lx['targets'])}:</b> {tgt}</p>")
    if model.repo_paths:
        p.append(f"<p><b>{_escape(lx['repo_paths'])}:</b> {', '.join(_escape(x) for x in model.repo_paths)}</p>")
    if model.images:
        p.append(f"<p><b>{_escape(lx['images'])}:</b> {', '.join(_escape(x) for x in model.images)}</p>")
    p.append(f"<p>{_escape(i18n.METHODOLOGY[lang_key].format(tools='drag0n_engine.operator, ' + ', '.join(model.tools)))}</p>")
    p.append(f"<p>{_escape(lx['confidence_note'])}</p>")
    # Per-technique "how these were found" notes — only for kinds present.
    # Render **bold** markers as <strong>. (honest-verification invariant.)
    _present = {getattr(f, "evidence_type", "") for f in model.findings}
    for _et in ("version-cve", "subdomain"):
        if _et in _present:
            _note = i18n.HOW_FOUND[_et].get(lang_key, i18n.HOW_FOUND[_et]["en"])
            _segs = _escape(_note).split("**")
            _html = "".join(f"<strong>{s}</strong>" if i % 2 else s
                            for i, s in enumerate(_segs))
            p.append(f"<p>{_html}</p>")
    # Scan coverage — disclose any scanner that errored so an incomplete scan is
    # never presented as complete. (honest-verification invariant.)
    if ss:
        ran = ss.get("ran") or []
        errors = ss.get("errors") or []
        corr = ss.get("correlation_errors") or []
        cov = f"<b>{_escape(lx['scan_coverage'])}:</b> "
        if ran:
            cov += f"{_escape(lx['coverage_ran'])}: {', '.join(_escape(t) for t in ran)}. "
        if not errors:
            cov += _escape(lx["coverage_complete_reduced"]
                           if ((ss.get("blocked_hosts") or {}) or corr) else lx["coverage_complete"])
        p.append(f"<p>{cov}</p>")
        if errors:
            p.append(f'<p class="sensitive">⚠ <b>{_escape(lx["coverage_incomplete"])}</b></p>')
            p.append("<ul>")
            for e in errors:
                p.append(f"<li><code>{_escape(e)}</code></li>")
            p.append("</ul>")
        blocked = ss.get("blocked_hosts") or {}
        if blocked:
            p.append(f'<p class="sensitive">⚠ <b>{_escape(lx["access_interference"])}</b></p>')
            p.append("<ul>")
            for host, reason in blocked.items():
                p.append(f"<li><code>{_escape(str(host))}</code> — {_escape(str(reason))}</li>")
            p.append("</ul>")
            p.append(f'<p class="sensitive">{_escape(lx["access_interference_note"])}</p>')
        if corr:
            p.append(f'<p class="sensitive">⚠ <b>{_escape(lx["correlation_gap"])}</b></p>')
            p.append("<ul>")
            for c in corr:
                label = f"{c.get('product','')} {c.get('version','')}".strip() or "?"
                reason = str(c.get("reason") or "").strip()
                tail = f" — {_escape(reason)}" if reason else ""
                p.append(f"<li><code>{_escape(label)}</code>{tail}</li>")
            p.append("</ul>")
            p.append(f'<p class="sensitive">{_escape(lx["correlation_gap_note"])}</p>')
    p.append("<hr>")

    # Findings
    p.append(f"<h2>{_escape(lx['findings'])}</h2>")
    p.append(f"<p>{_escape(lx['findings_preamble'])}</p>")
    if not model.findings:
        # <em> already italicizes; strip the Markdown underscores so they don't
        # render literally inside the HTML.
        p.append(f"<p><em>{_escape(lx['no_findings'].strip('_'))}</em></p>")
    else:
        groups = group_findings(model.findings)
        # Overview-by-rule table: one row per group (rule or title), severity, count.
        p.append(f"<h3>{_escape(lx['findings_overview'])}</h3>")
        p.append("<table>")
        p.append(f"<tr><th>{_escape(lx['th_rule'])}</th><th>{_escape(lx['th_severity'])}</th><th>{_escape(lx['th_count'])}</th></tr>")
        for g in groups:
            r = g["primary"]
            label = r.rule_id if r.rule_id and r.rule_id != "—" else r.title
            sev_lbl = r.severity.capitalize() if lang == "en" else i18n.SEVERITY_AR.get(r.severity, r.severity)
            p.append(f"<tr><td>{_escape(label)}</td><td>{_escape(sev_lbl)}</td><td>{g['count']}</td></tr>")
        p.append("</table>")
        for g in groups:
            p.append(_finding_html(g["primary"], lang, lx, model.run_id,
                                   g["count"], g["locations"]))
    p.append("<hr>")

    # Exploitation Summary
    expl_html = _exploitation_summary_html(model.exploitation, lx)
    if expl_html:
        p.append(expl_html)
        p.append("<hr>")

    # Appendix / sensitivity notice
    p.append(f'<div class="sensitive"><b>{_escape(lx["artifacts_heading"])}.</b> '
             f'{_escape(lx["artifacts_body"])}</div>')
    p.append(f'<p><b>{_escape(lx["artifacts_dir"])}:</b> <code>{_escape(model.artifacts_dir)}</code></p>')
    p.append(f"<footer><em>{_escape(lx['generated_by'].format(version=__version__).strip('_'))}</em></footer>")
    p.append("</body>")
    p.append("</html>")
    return "\n".join(p)


def write_html(html_doc: str, path: str) -> str:
    """Write ``html_doc`` to ``path`` and return the path actually written."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(html_doc, encoding="utf-8")
    return path
