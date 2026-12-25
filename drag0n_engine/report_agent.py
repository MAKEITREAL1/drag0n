"""Bilingual reporting + triage agent (fail-closed).

Turns a finished ReportModel into an **executive summary** and per-finding
plain-language impact notes, in English or Arabic. A deterministic bilingual
template is the backbone and is ALWAYS produced; when an OFFLINE local model is
available it only ENRICHES the executive-summary prose. The agent obeys drag0n's
standing laws:

* It NEVER changes a verdict, severity, count, or status — those come from the
  deterministic model; the agent writes prose *around* them. The authoritative
  counts are always rendered deterministically, so an enriched summary cannot
  misstate them.
* It is fail-closed: any model problem (online mode, model unavailable, call
  error, empty/implausible output) falls back to the deterministic summary.
* Secrets and proof-of-concept bodies are never sent to the model — only
  aggregate counts and tool-derived finding titles are.

This mirrors brain.py's refiner discipline; the LLM is an assistant, never an
authority.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Optional

from . import report as _report_pkg  # noqa: F401  (package marker; kept for clarity)
from .report import i18n
from .report.model import ReportModel

try:  # Router is optional; the agent works fully offline/deterministically without it.
    from .router import Router, RouterConfig
except Exception:  # pragma: no cover - router import is best-effort
    Router = None  # type: ignore
    RouterConfig = None  # type: ignore

logger = logging.getLogger("drag0n.report_agent")

# Agent-specific bilingual labels (kept here so the agent does not mutate the
# shared i18n table). Per-finding wording reuses i18n.impact / i18n.remediation.
_LX = {
    "en": {
        "assessment": "Security Assessment",
        "exec": "Executive Summary",
        "summary_counts": "Findings",
        "validated": "validated (reproducible proof)",
        "candidate": "candidate (a lead, not yet confirmed)",
        "coverage": "coverage / abstain (could not be concluded — not evidence of safety)",
        "priorities": "Prioritised findings",
        "impact": "Impact",
        "remediation": "Remediation",
        "location": "Location",
        "none_validated": "No issues were validated with reproducible proof in this run.",
        "kev": "{n} finding(s) match CISA's Known-Exploited Vulnerabilities catalogue and are the top priority.",
    },
    "ar": {
        "assessment": "تقييم أمني",
        "exec": "الملخص التنفيذي",
        "summary_counts": "النتائج",
        "validated": "مؤكَّدة (بدليل قابل لإعادة الإنتاج)",
        "candidate": "مرشَّحة (مؤشِّر لم يُؤكَّد بعد)",
        "coverage": "تغطية / امتناع (تعذّر الحسم — وليست دليلاً على السلامة)",
        "priorities": "النتائج حسب الأولوية",
        "impact": "الأثر",
        "remediation": "المعالجة",
        "location": "الموضع",
        "none_validated": "لم تُؤكَّد أي مشكلة بدليل قابل لإعادة الإنتاج في هذه الجولة.",
        "kev": "تطابق {n} من النتائج قائمة الثغرات المستغَلّة المعروفة (CISA KEV) وهي الأولوية القصوى.",
    },
}

_EXEC_TMPL = {
    "en": ("This security assessment of {eng} covered {targets}. drag0n recorded "
           "{total} finding(s): {v} validated, {c} candidate, and {cov} coverage/abstain "
           "note(s). {kev}Validated issues are backed by reproducible proof and should be "
           "remediated first; candidates should be manually confirmed; abstentions mark "
           "where testing could not reach a conclusion and are not evidence of safety."),
    "ar": ("يغطي هذا التقييم الأمني لـ {eng} الأهداف: {targets}. سجّلت drag0n "
           "{total} نتيجة: {v} مؤكَّدة، و{c} مرشَّحة، و{cov} ملاحظة تغطية/امتناع. {kev}"
           "النتائج المؤكَّدة مدعومة بدليل قابل لإعادة الإنتاج وتُعالَج أولاً؛ وتُؤكَّد "
           "المرشَّحة يدوياً؛ وتدل حالات الامتناع على مواضع تعذّر فيها الحسم وليست دليلاً "
           "على السلامة."),
}

_MAX_TITLES = 20      # cap how many titles we hand the model
_SECRETISH = re.compile(r"[A-Za-z0-9+/_=-]{24,}")   # long token → scrub from titles


def _tier(row) -> str:
    if getattr(row, "status", "") == "validated":
        return "validated"
    if (getattr(row, "evidence_type", "") or "") == "coverage":
        return "coverage"
    return "candidate"


def _counts(model: ReportModel) -> dict:
    t = {"validated": 0, "candidate": 0, "coverage": 0}
    for r in model.findings:
        t[_tier(r)] += 1
    t["total"] = len(model.findings)
    return t


def _targets(model: ReportModel, lang: str) -> str:
    bits = list(model.domains or []) + list(model.images or []) + list(model.repo_paths or [])
    if not bits:
        return "—"
    return ", ".join(bits[:6]) + ("…" if len(bits) > 6 else "")


def _scrub_title(title: str) -> str:
    return _SECRETISH.sub("…", title or "")


@dataclass
class Assessment:
    lang: str
    exec_summary: str
    source: str                       # "deterministic" | "llm-enriched"
    counts: dict = field(default_factory=dict)
    order: list = field(default_factory=list)   # finding ids, validated first


def _deterministic_exec(model: ReportModel, lang: str, counts: dict) -> str:
    lx = _LX.get(lang, _LX["en"])
    kev = ""
    if getattr(model, "kev_count", 0):
        kev = lx["kev"].format(n=model.kev_count) + " "
    return _EXEC_TMPL.get(lang, _EXEC_TMPL["en"]).format(
        eng=model.engagement or "the target", targets=_targets(model, lang),
        total=counts["total"], v=counts["validated"], c=counts["candidate"],
        cov=counts["coverage"], kev=kev)


def _triage_order(model: ReportModel) -> list:
    rank = {"validated": 0, "candidate": 1, "coverage": 2}
    sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    return [r.id for r in sorted(
        model.findings,
        key=lambda r: (rank.get(_tier(r), 3), sev.get(r.severity, 4)))]


def _enrich_exec(model: ReportModel, lang: str, counts: dict, base: str,
                 router, timeout: int) -> Optional[str]:
    """Ask an OFFLINE local model to rewrite the executive summary more fluently.
    Returns enriched prose, or None to fall closed to the deterministic text."""
    if router is None or Router is None:
        return None
    if not getattr(getattr(router, "config", None), "offline", False):
        return None   # offline-only, like brain.py
    try:
        ok, _why = router.check_model("worker")
    except Exception:
        return None
    if not ok:
        return None
    titles = [f"- {_scrub_title(r.title)} [{_tier(r)}/{r.severity}]"
              for r in model.findings if _tier(r) == "validated"][:_MAX_TITLES]
    language = "Arabic" if lang == "ar" else "English"
    system = (
        "You are a professional penetration-test report writer. Write a concise, "
        f"factual executive summary in {language}, 3-6 sentences. Use ONLY the facts "
        "given below. Do NOT invent findings, numbers, severities, or claims of "
        "exploitation. Do not say anything is exploited beyond what is marked "
        "'validated'. Output only the summary prose, no headings or lists.")
    user = (f"Engagement: {model.engagement or 'target'}\n"
            f"Targets: {_targets(model, lang)}\n"
            f"Counts: validated={counts['validated']}, candidate={counts['candidate']}, "
            f"coverage/abstain={counts['coverage']}, total={counts['total']}, "
            f"KEV={getattr(model, 'kev_count', 0)}\n"
            f"Validated finding titles:\n" + ("\n".join(titles) or "(none)"))
    try:
        raw = router.complete("worker", [{"role": "system", "content": system},
                                         {"role": "user", "content": user}], timeout=timeout)
    except Exception as exc:  # noqa: BLE001 — any model failure falls closed
        logger.warning("exec-summary enrich failed, using deterministic: %s", exc)
        return None
    text = (raw or "").strip()
    # Plausibility gate: non-empty, bounded, and it must not fabricate a validated
    # count when there were none.
    if not (40 <= len(text) <= 3000):
        return None
    if counts["validated"] == 0 and re.search(r"\bvalidated\b|\bمؤكَّد", text):
        return None
    return text


def build_assessment(model: ReportModel, *, lang: str = "en",
                     router=None, timeout: int = 30) -> Assessment:
    """Build the executive summary + triage order. Deterministic by default;
    enriched by an offline local model when available (fail-closed)."""
    lang = lang if lang in _LX else "en"
    counts = _counts(model)
    base = _deterministic_exec(model, lang, counts)
    order = _triage_order(model)
    enriched = None
    try:
        enriched = _enrich_exec(model, lang, counts, base, router, timeout)
    except Exception:  # noqa: BLE001 — never let enrichment break the report
        enriched = None
    if enriched:
        return Assessment(lang, enriched, "llm-enriched", counts, order)
    return Assessment(lang, base, "deterministic", counts, order)


def _esc(x) -> str:
    return str(x if x is not None else "")


def render_assessment_markdown(model: ReportModel, assessment: Assessment,
                               lang: str = "en") -> str:
    """Render a standalone bilingual assessment: authoritative counts (always
    deterministic) + the executive summary + prioritised findings with impact and
    remediation. Verdicts/severities are taken verbatim from the model."""
    lang = lang if lang in _LX else "en"
    lx = _LX[lang]
    c = assessment.counts or _counts(model)
    by_id = {r.id: r for r in model.findings}
    out = [f"# {lx['assessment']} — {_esc(model.engagement)}", ""]
    # authoritative counts (deterministic, never from the LLM)
    out.append(f"**{lx['summary_counts']}:** {c['total']} — "
               f"{c['validated']} {lx['validated']}; "
               f"{c['candidate']} {lx['candidate']}; "
               f"{c['coverage']} {lx['coverage']}.")
    out.append("")
    out.append(f"## {lx['exec']}")
    out.append(assessment.exec_summary)
    out.append("")
    out.append(f"## {lx['priorities']}")
    any_shown = False
    for fid in assessment.order:
        r = by_id.get(fid)
        if r is None or _tier(r) == "coverage":
            continue
        any_shown = True
        tier = _tier(r)
        out.append(f"### [{i18n.enum(tier, lang, i18n.STATUS_AR)}] "
                   f"{_esc(r.title)}  ·  {i18n.sev(r.severity, lang)}")
        out.append(f"- **{lx['location']}:** `{_esc(r.location)}`")
        out.append(f"- **{lx['impact']}:** {i18n.impact(r.kind, r.severity, lang)}")
        rem = getattr(r, "remediation_fact", "") or i18n.remediation(lang, r.source_tool, r.severity)
        out.append(f"- **{lx['remediation']}:** {rem}")
        out.append("")
    if not any_shown:
        out.append(lx["none_validated"])
        out.append("")
    return "\n".join(out).rstrip() + "\n"
