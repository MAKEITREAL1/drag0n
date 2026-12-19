"""Scan diff — compare two drag0n runs and show what actually changed.

An engagement is iterative: you scan, the client fixes something, you scan again.
This module compares two run directories and answers the questions that matter
between runs — did the fix land, did something new appear, did a control come up
or go away — instead of making a human eyeball two 200-row reports side by side.

Findings are matched on a STABLE semantic key, not their ids (ids are random per
run), so "the same check on the same host" lines up across runs even though every
id is fresh:

  * version-CVE rollup  -> (rollup, product, host)   [version-agnostic: an upgrade
                                                       reads as CHANGED, not new+gone]
  * individual CVE      -> (cve, id, host)
  * validated finding   -> (validated, cve, host)
  * everything else     -> (source_tool, normalized-title, host)

Each matched pair is classified NEW / RESOLVED / CHANGED / UNCHANGED, and the
changes that matter most are lifted into highlights: a CVE newly confirmed
(candidate -> validated) or regressed, a component version upgraded (with its CVE
count falling), a host newly WAF-blocked or no longer blocked, and new KEV
exposure. Pure functions over already-collected run data — no scanning, no
network, nothing invented.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .findings import Finding
from .ledger import _host_of

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}


def _rank(sev: Optional[str]) -> int:
    return _SEV_RANK.get((sev or "informational").lower(), 0)


def _norm(s: Optional[str]) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


def _host(f) -> str:
    ev = getattr(f, "evidence", None) or {}
    if ev.get("type") == "version-cve-rollup":
        hs = ev.get("hosts") or []
        if hs:
            return hs[0]
    return _host_of(getattr(f, "target", "") or "") or (getattr(f, "target", "") or "")


def key_of(f) -> tuple:
    """Stable identity for a finding, independent of its random id."""
    ev = f.evidence or {}
    t = ev.get("type")
    h = _host(f)
    if t == "version-cve-rollup":
        # key on the DISCLOSING host (evidence), not the target string, which
        # embeds the version — so an upgrade reads as CHANGED, not new+resolved.
        hosts = ev.get("hosts") or []
        return ("rollup", ev.get("product"), hosts[0] if hosts else "")
    if t == "version-cve":
        return ("cve", ev.get("cve"), h)
    if t == "targeted-validation":
        return ("validated", ev.get("cve"), h)
    if t == "targeted-validation-summary":
        return ("tv-summary", h)
    return (f.source_tool, _norm(f.title), h)


def _version(f) -> Optional[str]:
    ev = f.evidence or {}
    if ev.get("type") in ("version-cve-rollup", "version-cve"):
        return ev.get("version")
    # banner version disclosure carries it in evidence or the title
    v = ev.get("version")
    if v:
        return v
    m = re.search(r"\b\d+(?:\.\d+){1,}\b", f.title or "")
    return m.group(0) if (ev.get("type") == "version-disclosure" and m) else None


@dataclass
class Change:
    before: object
    after: object
    reasons: list = field(default_factory=list)


@dataclass
class DiffResult:
    a_name: str
    b_name: str
    new: list = field(default_factory=list)
    resolved: list = field(default_factory=list)     # CONFIRMED gone under equal/better coverage
    unconfirmed: list = field(default_factory=list)  # list[(finding, reason)]: gone, but coverage dropped
    changed: list = field(default_factory=list)      # list[Change]
    unchanged: int = 0
    blocked_new: dict = field(default_factory=dict)   # host -> reason (blocked in B, not A)
    blocked_gone: list = field(default_factory=list)  # hosts blocked in A, not B
    highlights: list = field(default_factory=list)

    @property
    def changed_count(self) -> int:
        return len(self.changed)

    @property
    def unconfirmed_count(self) -> int:
        return len(self.unconfirmed)


def _index(findings: list) -> dict:
    out: dict = {}
    for f in findings:
        out.setdefault(key_of(f), []).append(f)
    return out


def _version_units(findings: list):
    """Collapse all version-vuln findings — individual version-CVE rows AND the
    rollup that may replace them — into one logical unit per product:
    {version, cves:set, sev, kev, hosts}. Returns (units, rest).

    This is what lets a diff compare a version's CVE SET as one thing regardless
    of representation, so a pre-rollup run (79 rows) and a post-rollup run (one
    rollup) for the same unchanged version read as UNCHANGED, not 79 resolved +
    1 new. The remaining (non-version) findings are returned untouched."""
    units: dict = {}
    rest: list = []

    def _u(p):
        return units.setdefault(p, {"version": None, "cves": set(),
                                    "sev": "informational", "kev": False,
                                    "hosts": set()})
    for f in findings:
        ev = f.evidence or {}
        t = ev.get("type")
        if t == "version-cve-rollup":
            u = _u(ev.get("product") or (f.title or ""))
            if ev.get("version"):
                u["version"] = ev.get("version")
            for c in ev.get("cves") or []:
                cid = c.get("id") if isinstance(c, dict) else c
                if cid:
                    u["cves"].add(cid)
                if isinstance(c, dict) and _rank(c.get("severity")) > _rank(u["sev"]):
                    u["sev"] = c.get("severity")
            if _rank(f.severity) > _rank(u["sev"]):
                u["sev"] = f.severity
            u["kev"] = u["kev"] or bool(ev.get("kev")) or bool(ev.get("kev_cves"))
            u["hosts"] |= set(ev.get("hosts") or [])
        elif t == "version-cve":
            u = _u(ev.get("product") or "")
            if ev.get("version"):
                u["version"] = ev.get("version")
            if ev.get("cve"):
                u["cves"].add(ev.get("cve"))
            if _rank(f.severity) > _rank(u["sev"]):
                u["sev"] = f.severity
            u["kev"] = u["kev"] or bool(ev.get("kev"))
        else:
            rest.append(f)
    return units, rest


def _synth_unit(product: str, u: dict):
    """A synthetic rollup-shaped Finding for a version unit, so the diff's
    new/resolved/changed lists and renderers treat it uniformly."""
    cves = sorted(u["cves"])
    hosts = sorted(u["hosts"])
    ver = u.get("version")
    title = (f"{product} {ver} — {len(cves)} known CVEs for this version"
             if ver else f"{product} — {len(cves)} known CVEs")
    return Finding(
        title=title,
        target=hosts[0] if hosts else (f"{product} {ver}".strip() if ver else product),
        source_tool="cve-rollup",
        evidence={"type": "version-cve-rollup", "product": product, "version": ver,
                  "hosts": hosts, "count": len(cves), "kev": u["kev"],
                  "kev_cves": (["(kev)"] if u["kev"] else []),
                  "cves": [{"id": c} for c in cves]},
        severity=u["sev"], confidence=0.6, status="candidate",
        description="version vulnerability set")


def _diff_version_units(ua: dict, ub: dict, res: "DiffResult") -> None:
    """Fold version-unit new/resolved/changed/unchanged into the result."""
    for p in set(ua) | set(ub):
        if p in ua and p not in ub:
            res.resolved.append(_synth_unit(p, ua[p]))
        elif p in ub and p not in ua:
            res.new.append(_synth_unit(p, ub[p]))
        else:
            a_u, b_u = ua[p], ub[p]
            reasons = []
            if a_u["version"] and b_u["version"] and a_u["version"] != b_u["version"]:
                reasons.append(f"version {a_u['version']} -> {b_u['version']}")
            na, nb = len(a_u["cves"]), len(b_u["cves"])
            if na != nb:
                reasons.append(f"CVE count {na} -> {nb}")
            elif a_u["cves"] != b_u["cves"]:
                reasons.append("CVE set changed")
            if reasons:
                res.changed.append(Change(before=_synth_unit(p, a_u),
                                          after=_synth_unit(p, b_u), reasons=reasons))
            else:
                res.unchanged += 1


def _pair_reasons(a, b) -> list:
    """Why a matched (key-equal) pair counts as CHANGED, if it does."""
    reasons = []
    if a.status != b.status:
        if a.status == "candidate" and b.status == "validated":
            reasons.append(f"CONFIRMED: now validated (was candidate)")
        elif a.status == "validated" and b.status == "candidate":
            reasons.append(f"REGRESSED: no longer validated (now candidate)")
        else:
            reasons.append(f"status {a.status} -> {b.status}")
    if a.severity != b.severity:
        reasons.append(f"severity {a.severity} -> {b.severity}")
    va, vb = _version(a), _version(b)
    if va and vb and va != vb:
        reasons.append(f"version {va} -> {vb}")
    ca = (a.evidence or {}).get("count")
    cb = (b.evidence or {}).get("count")
    if ca is not None and cb is not None and ca != cb:
        reasons.append(f"CVE count {ca} -> {cb}")
    return reasons


def _is_kev(f) -> bool:
    ev = f.evidence or {}
    return bool(ev.get("kev")) or bool(ev.get("kev_cves"))


def _disappearance_unconfirmed(f, a_status, b_status, a_name, b_name) -> Optional[str]:
    """Return a reason string if a finding's absence from run B is NOT confirmable
    as a fix, because coverage of its host/tool dropped between A and B; else None.

    drag0n's core rule: a scanner that was blocked, errored, or simply didn't run
    must NEVER read as "clean". So a finding that vanished only counts as RESOLVED
    when B actually re-covered the same ground with equal-or-better reach. If the
    host got WAF-blocked in B, or the tool that found it errored or didn't run in
    B (but did in A), the disappearance is "no longer observed", not "fixed".

    Conservative on purpose: any coverage regression on a responsible tool tips a
    disappearance into unconfirmed — we would rather under-claim a fix than
    wrongly tell a client something is remediated when we simply didn't look.
    """
    a_status = a_status or {}
    b_status = b_status or {}
    host = _host(f)

    a_blocked = dict(a_status.get("blocked_hosts") or {})
    b_blocked = dict(b_status.get("blocked_hosts") or {})
    if host and host in b_blocked and host not in a_blocked:
        return f"{host} is WAF-blocked in {b_name} (coverage reduced — not confirmed fixed)"

    # Which tool(s) are responsible for surfacing this finding. Version/CVE
    # disclosure rides on the web probe (httpx/banner), not the "cve-rollup"
    # post-step, so check the real probes for those.
    ev = f.evidence or {}
    if ev.get("type") in ("version-cve", "version-cve-rollup"):
        responsible = ("httpx", "banner")
    else:
        responsible = (getattr(f, "source_tool", None),)

    a_ran = set(a_status.get("ran") or [])
    b_ran = set(b_status.get("ran") or [])
    b_err = " ".join(b_status.get("errors") or [])
    for tool in responsible:
        if not tool:
            continue
        errored_in_b = tool in b_err
        if tool in a_ran and (tool not in b_ran or errored_in_b):
            why = "errored" if errored_in_b else "did not run"
            return (f"{tool} {why} in {b_name} (ran in {a_name}) — "
                    f"disappearance not confirmed as a fix")
    return None


def diff(a_findings: list, b_findings: list, *,
         a_name: str = "A", b_name: str = "B",
         a_status: Optional[dict] = None, b_status: Optional[dict] = None) -> DiffResult:
    """Compare run A (older/baseline) to run B (newer). Returns a DiffResult."""
    # Version-vuln findings (individual CVE rows + rollup) are compared as one
    # logical CVE-set per product, so a representation change (rows <-> rollup)
    # isn't mistaken for a real one; everything else diffs by semantic key.
    ua, a_rest = _version_units(a_findings)
    ub, b_rest = _version_units(b_findings)
    a_idx, b_idx = _index(a_rest), _index(b_rest)
    res = DiffResult(a_name=a_name, b_name=b_name)

    for k in set(a_idx) | set(b_idx):
        a_list, b_list = a_idx.get(k, []), b_idx.get(k, [])
        if a_list and not b_list:
            res.resolved.extend(a_list)
        elif b_list and not a_list:
            res.new.extend(b_list)
        else:
            a0, b0 = a_list[0], b_list[0]
            reasons = _pair_reasons(a0, b0)
            if len(a_list) != len(b_list):
                reasons.append(f"instances {len(a_list)} -> {len(b_list)}")
            if reasons:
                res.changed.append(Change(before=a0, after=b0, reasons=reasons))
            else:
                res.unchanged += len(b_list)

    _diff_version_units(ua, ub, res)

    # HONESTY SPLIT: a finding gone from B is only "resolved" if B actually
    # re-covered its host/tool. Where coverage dropped (host blocked, tool
    # errored or didn't run), the disappearance is "no longer observed", not a
    # confirmed fix. Partition the raw resolved list accordingly.
    confirmed: list = []
    for f in res.resolved:
        reason = _disappearance_unconfirmed(f, a_status, b_status, a_name, b_name)
        if reason:
            res.unconfirmed.append((f, reason))
        else:
            confirmed.append(f)
    res.resolved = confirmed

    res.new.sort(key=lambda f: _rank(f.severity), reverse=True)
    res.resolved.sort(key=lambda f: _rank(f.severity), reverse=True)
    res.unconfirmed.sort(key=lambda fr: _rank(fr[0].severity), reverse=True)

    # blocked-host delta from scan_status.json coverage
    ab = dict((a_status or {}).get("blocked_hosts") or {})
    bb = dict((b_status or {}).get("blocked_hosts") or {})
    res.blocked_new = {h: r for h, r in bb.items() if h not in ab}
    res.blocked_gone = [h for h in ab if h not in bb]

    res.highlights = _highlights(res)
    return res


def _highlights(res: DiffResult) -> list:
    hl = []
    # newly confirmed / regressed (the remediation-proof signal)
    for c in res.changed:
        for r in c.reasons:
            if r.startswith("CONFIRMED"):
                hl.append(f"✓ {_label(c.after)} — now CONFIRMED (validated) on {_host(c.after)}")
            elif r.startswith("REGRESSED"):
                hl.append(f"⚠ {_label(c.after)} — {r.split(':',1)[1].strip()} on {_host(c.after)}")
            elif r.startswith("version "):
                cnt = next((x for x in c.reasons if x.startswith("CVE count")), "")
                hl.append(f"↑ {_label(c.after)}: {r}" + (f" ({cnt})" if cnt else ""))
    # new KEV exposure
    for f in res.new:
        if _is_kev(f):
            hl.append(f"● NEW KEV exposure: {_label(f)} on {_host(f)}")
    # resolved criticals/highs (CONFIRMED — gone under equal/better coverage)
    res_crit = [f for f in res.resolved if _rank(f.severity) >= 4]
    if res_crit:
        hl.append(f"✓ Resolved {len(res_crit)} critical/high finding(s) since {res.a_name}")
    # criticals/highs that merely stopped being observed — NOT a confirmed fix
    unconf_crit = [f for f, _ in res.unconfirmed if _rank(f.severity) >= 4]
    if unconf_crit:
        hl.append(f"⚠ {len(unconf_crit)} critical/high finding(s) no longer observed but "
                  f"NOT confirmed fixed (coverage changed since {res.a_name})")
    # blocked-host changes
    for h, r in res.blocked_new.items():
        hl.append(f"⚠ Now WAF-blocked (coverage reduced): {h} — {r}")
    for h in res.blocked_gone:
        hl.append(f"✓ No longer blocked: {h}")
    return hl


def _label(f) -> str:
    ev = f.evidence or {}
    if ev.get("type") == "version-cve-rollup":
        return f"{ev.get('product')} {ev.get('version')}"
    return ev.get("cve") or f.title


# --- rendering -------------------------------------------------------------

_LABELS = {
    "en": {"title": "drag0n Scan Diff", "base": "Baseline", "new": "New findings",
           "resolved": "Resolved findings", "changed": "Changed findings",
           "unchanged": "Unchanged", "highlights": "Highlights", "none": "(none)",
           "summary": "Summary",
           "unobserved": "No longer observed (coverage changed — not confirmed fixed)"},
    "ar": {"title": "مقارنة فحوصات drag0n", "base": "الأساس", "new": "نتائج جديدة",
           "resolved": "نتائج عولِجت", "changed": "نتائج تغيّرت",
           "unchanged": "دون تغيير", "highlights": "أبرز التغيّرات", "none": "(لا شيء)",
           "summary": "الملخّص",
           "unobserved": "لم تَعُد تُرصَد (تغيّرت التغطية — لم يُؤكَّد إصلاحها)"},
}


def render_markdown(res: DiffResult, lang: str = "en") -> str:
    lx = _LABELS.get(lang, _LABELS["en"])
    L = [f"# {lx['title']}", "",
         f"**{lx['base']}:** `{res.a_name}` \u2192 `{res.b_name}`", "",
         f"**{lx['summary']}:** {len(res.new)} {lx['new'].lower()}, "
         f"{len(res.resolved)} {lx['resolved'].lower()}, "
         f"{res.changed_count} {lx['changed'].lower()}, {res.unchanged} {lx['unchanged'].lower()}"
         + (f", {res.unconfirmed_count} {lx['unobserved'].lower()}" if res.unconfirmed else ""), ""]
    if res.highlights:
        L += [f"## {lx['highlights']}", ""] + [f"- {h}" for h in res.highlights] + [""]
    L += [f"## {lx['new']} ({len(res.new)})", ""]
    L += ([f"- **[{f.severity}]** {f.title} — `{_host(f)}`" for f in res.new]
          or [lx["none"]]) + [""]
    L += [f"## {lx['resolved']} ({len(res.resolved)})", ""]
    L += ([f"- **[{f.severity}]** {f.title} — `{_host(f)}`" for f in res.resolved]
          or [lx["none"]]) + [""]
    if res.unconfirmed:
        L += [f"## {lx['unobserved']} ({res.unconfirmed_count})", ""]
        L += [f"- **[{f.severity}]** {f.title} — `{_host(f)}` — _{reason}_"
              for f, reason in res.unconfirmed] + [""]
    L += [f"## {lx['changed']} ({res.changed_count})", ""]
    L += ([f"- {c.after.title} — `{_host(c.after)}`: {'; '.join(c.reasons)}"
           for c in res.changed] or [lx["none"]]) + [""]
    return "\n".join(L)


def render_html(res: DiffResult, lang: str = "en") -> str:
    import html as _h
    lx = _LABELS.get(lang, _LABELS["en"])
    rtl = ' dir="rtl"' if lang == "ar" else ""

    def esc(s):
        return _h.escape(str(s))

    def li_f(f):
        return (f'<li><span class="sev {esc(f.severity)}">{esc(f.severity)}</span> '
                f'{esc(f.title)} <code>{esc(_host(f))}</code></li>')

    parts = [f'<!DOCTYPE html><html lang="{esc(lang)}"{rtl}><head><meta charset="utf-8">'
             f'<meta name="viewport" content="width=device-width, initial-scale=1">'
             f'<title>{esc(lx["title"])}</title><style>'
             'body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:0;'
             'padding:24px;color:#1f2937;line-height:1.6}h1{font-size:1.5rem}'
             'h2{font-size:1.1rem;border-bottom:1px solid #e5e7eb;padding-bottom:4px;margin-top:24px}'
             'code{background:#f3f4f6;padding:1px 4px;border-radius:3px;direction:ltr;unicode-bidi:embed}'
             'ul{margin:4px 0 4px 20px}.hl{background:#fffbeb;border:1px solid #fde68a;'
             'border-radius:6px;padding:10px 14px}'
             '.sev{display:inline-block;padding:1px 7px;border-radius:999px;color:#fff;'
             'font-size:.75rem;font-weight:600}.critical{background:#b91c1c}.high{background:#ea580c}'
             '.medium{background:#d97706}.low{background:#65a30d}.informational{background:#2563eb}'
             '</style></head><body>',
             f'<h1>{esc(lx["title"])}</h1>',
             f'<p><b>{esc(lx["base"])}:</b> <code>{esc(res.a_name)}</code> \u2192 '
             f'<code>{esc(res.b_name)}</code></p>',
             f'<p><b>{esc(lx["summary"])}:</b> {len(res.new)} / {len(res.resolved)} / '
             f'{res.changed_count} / {res.unchanged} / {res.unconfirmed_count} '
             f'({esc(lx["new"])} / {esc(lx["resolved"])} / {esc(lx["changed"])} / '
             f'{esc(lx["unchanged"])} / {esc(lx["unobserved"])})</p>']
    if res.highlights:
        parts.append(f'<h2>{esc(lx["highlights"])}</h2><div class="hl"><ul>'
                     + "".join(f"<li>{esc(h)}</li>" for h in res.highlights) + "</ul></div>")
    parts.append(f'<h2>{esc(lx["new"])} ({len(res.new)})</h2><ul>'
                 + ("".join(li_f(f) for f in res.new) or f"<li>{esc(lx['none'])}</li>") + "</ul>")
    parts.append(f'<h2>{esc(lx["resolved"])} ({len(res.resolved)})</h2><ul>'
                 + ("".join(li_f(f) for f in res.resolved) or f"<li>{esc(lx['none'])}</li>") + "</ul>")
    if res.unconfirmed:
        parts.append(f'<h2>{esc(lx["unobserved"])} ({res.unconfirmed_count})</h2><ul>'
                     + "".join(f'<li><span class="sev {esc(f.severity)}">{esc(f.severity)}</span> '
                               f'{esc(f.title)} <code>{esc(_host(f))}</code> '
                               f'<em>{esc(reason)}</em></li>'
                               for f, reason in res.unconfirmed) + "</ul>")
    parts.append(f'<h2>{esc(lx["changed"])} ({res.changed_count})</h2><ul>'
                 + ("".join(f'<li>{esc(c.after.title)} <code>{esc(_host(c.after))}</code>: '
                            f'{esc("; ".join(c.reasons))}</li>' for c in res.changed)
                    or f"<li>{esc(lx['none'])}</li>") + "</ul>")
    parts.append("</body></html>")
    return "".join(parts)
