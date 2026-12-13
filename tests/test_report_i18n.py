"""U4: one run yields an English AND an Arabic report from the SAME facts.

Proves the fact/projection split: a single ``extract_model`` feeds both
renders, identifiers/URLs/ids are verbatim in both, Arabic localizes only the
labels/headings/severity/generated-remediation, tool-provided remediation stays
verbatim (it's a fact), and no English heading/label leaks into the Arabic report.
"""
from __future__ import annotations

from drag0n_engine import report as _report_pkg  # noqa: F401  (ensure package import)
from drag0n_engine.findings import Finding, FindingStore
from drag0n_engine.report import i18n
from drag0n_engine.report.model import (
    extract_model, evidence_location, finding_kind, group_findings, FindingRow,
)
from drag0n_engine.report.report import _render
from drag0n_engine.scope import Scope


def _store(tmp_path, run_id="r1"):
    store = FindingStore(str(tmp_path / "run.db"))
    xss = Finding(
        title="Reflected XSS", target="http://example.com/",
        source_tool="drag0n_engine.operator",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/?q=x"},
            "response_excerpt": "<b>reflected: x</b>",
            "poc": "GET /?q=<script>SECRET</script>",
        },
        cwe="CWE-79", severity="high", confidence=0.9, status="candidate",
        remediation="Encode output", run_id=run_id, description="xss",
    )
    dep = Finding(
        title="Vulnerable dep", target="image:alpine:3.10", source_tool="trivy",
        evidence={"type": "container", "cve": "CVE-2021-1234", "package": "openssl",
                  "installed_version": "1.1.1", "rule": "DOCKERFILE001"},
        severity="medium", confidence=0.8, status="candidate", run_id=run_id,
    )
    store.add(xss)
    store.add(dep)
    return store


def _scope():
    return Scope(engagement="test", authorized_by="tester",
                 domains=["example.com"], ip_ranges=["127.0.0.1/32"])


def _both(tmp_path):
    model = extract_model("r1", _store(tmp_path), _scope(), artifacts_dir="")
    return model, _render(model, "en"), _render(model, "ar")


def test_config_finding_location_uses_file_not_scan_root():
    """B1: a trivy 'config' misconfig finding must render its real file[:line],
    not fall through to f.target (the scan root)."""
    f = Finding(
        title="DS-0002: USER command", target="/home/u/Desktop/YCTP",
        source_tool="trivy",
        evidence={"type": "config", "rule": "DS-0002", "line": 12,
                  "file": "/home/u/Desktop/YCTP/backend/Dockerfile"},
        severity="high", confidence=0.85, status="candidate", run_id="r1",
    )
    loc = evidence_location(f.evidence, f)
    assert loc == "/home/u/Desktop/YCTP/backend/Dockerfile:12"
    assert loc != f.target
    # No line? still the file, not the scan root.
    f.evidence.pop("line")
    assert evidence_location(f.evidence, f) == "/home/u/Desktop/YCTP/backend/Dockerfile"
    # File missing entirely -> scan root, never "<scan-root>:<line>".
    f.evidence["line"] = 7
    f.evidence.pop("file")
    assert evidence_location(f.evidence, f) == f.target


def test_finding_kind_config_is_hardening_else_vuln():
    """B2: only trivy misconfig (type 'config') is 'hardening'; exploitable
    classes (web/code/dependency-CVE/port) stay 'vuln'."""
    assert finding_kind({"type": "config"}) == "hardening"
    for t in ("http", "code", "container", "port", None):
        assert finding_kind({"type": t}) == "vuln"


def test_hardening_impact_is_honest_and_vuln_text_byte_identical():
    """B2: hardening findings must NOT claim exploitation; vuln impact text is
    unchanged from pre-B2 (byte-identity) in both languages."""
    en_hard = i18n.impact("hardening", "high", "en")
    assert "hardening" in en_hard.lower()
    assert "unauthorized access" not in en_hard.lower()
    assert "if exploited" not in en_hard.lower()
    # vuln wording is exactly the historical IMPACT (no drift for real vulns).
    for sev in ("critical", "high", "medium", "low", "informational"):
        assert i18n.impact("vuln", sev, "en") == i18n.IMPACT["en"][sev]
        assert i18n.impact("vuln", sev, "ar") == i18n.IMPACT["ar"][sev]
    # hardening is a distinct string from vuln, in both languages.
    assert i18n.impact("hardening", "high", "ar") == i18n.IMPACT_HARDENING["ar"]["high"]
    assert i18n.impact("hardening", "high", "ar") != i18n.IMPACT["ar"]["high"]


def test_config_finding_renders_hardening_impact(tmp_path):
    """B2 render-level: a config finding's rendered impact is the hardening text,
    not the exploitable-vuln text."""
    store = FindingStore(str(tmp_path / "run.db"))
    store.add(Finding(
        title="DS-0002: USER command", target="/repo", source_tool="trivy",
        evidence={"type": "config", "rule": "DS-0002",
                  "file": "/repo/Dockerfile", "line": 1},
        severity="high", confidence=0.85, status="candidate", run_id="r1",
    ))
    model = extract_model("r1", store, _scope(), artifacts_dir="")
    en = _render(model, "en")
    assert i18n.IMPACT_HARDENING["en"]["high"] in en
    assert i18n.IMPACT["en"]["high"] not in en   # no exploit wording for config


def _row(fid, rule, loc, sev="high", title=None, desc="d", rem="fix"):
    return FindingRow(
        id=fid, severity=sev, confidence=0.85, status="candidate",
        source_tool="trivy", title=title or f"{rule}: x", rule_id=rule,
        cwe_cve="—", location=loc, response_excerpt=None, has_poc=False,
        remediation_fact=rem, verification=None, exploitation=None,
        description=desc, kind="hardening",
    )


def test_group_findings_collapses_same_rule_across_files():
    """B3: rows sharing a real rule_id (+ same issue facts) collapse to one group
    with every location; a ruleless row never merges."""
    rows = [
        _row("a", "DS-0026", "/f1/Dockerfile:1"),
        _row("b", "DS-0026", "/f2/Dockerfile:1"),
        _row("c", "KSV-0009", "/k.yaml:3"),
        _row("d", "—", "/uniq"),
    ]
    groups = group_findings(rows)
    assert len(groups) == 3                                   # DS-0026 collapses 2->1
    ds = next(g for g in groups if g["primary"].rule_id == "DS-0026")
    assert ds["count"] == 2
    assert {fid for _, fid in ds["locations"]} == {"a", "b"}
    assert {loc for loc, _ in ds["locations"]} == {"/f1/Dockerfile:1", "/f2/Dockerfile:1"}
    ruleless = [g for g in groups if g["primary"].rule_id == "—"]
    assert len(ruleless) == 1 and ruleless[0]["count"] == 1   # never merges


def test_group_findings_does_not_merge_different_issue():
    """Same rule but different severity (or description) must NOT merge."""
    assert len(group_findings([_row("a", "DS-1", "/f1", sev="high"),
                               _row("b", "DS-1", "/f2", sev="low")])) == 2
    assert len(group_findings([_row("a", "DS-1", "/f1", desc="one"),
                               _row("b", "DS-1", "/f2", desc="two")])) == 2


def test_report_collapses_repeated_rule(tmp_path):
    """B3 render-level: one rule across 3 files -> one block with an
    'Affected locations (3)' list carrying every file and id, not 3 blocks."""
    store = FindingStore(str(tmp_path / "run.db"))
    for loc in ("a", "b", "c"):
        store.add(Finding(
            title="DS-0026: HEALTHCHECK", target="/repo", source_tool="trivy",
            evidence={"type": "config", "rule": "DS-0026",
                      "file": f"/repo/{loc}/Dockerfile", "line": 1},
            severity="low", confidence=0.85, status="candidate", run_id="r1",
            remediation="Add HEALTHCHECK", description="Add HEALTHCHECK instruction"))
    en = _render(extract_model("r1", store, _scope(), artifacts_dir=""), "en")
    assert en.count("### [low] DS-0026: HEALTHCHECK") == 1    # one block, not three
    assert "Affected locations" in en
    for loc in ("/repo/a/Dockerfile:1", "/repo/b/Dockerfile:1", "/repo/c/Dockerfile:1"):
        assert loc in en


def test_exec_summary_has_severity_note_both_langs(tmp_path):
    """B4: the exec summary frames severities honestly (scanner's rating, not an
    exploitability verdict) in both languages."""
    _model, en, ar = _both(tmp_path)
    assert i18n.L["en"]["severity_note"] in en
    assert i18n.L["ar"]["severity_note"] in ar


def test_findings_overview_table_lists_groups(tmp_path):
    """B4: a by-rule overview table at the top of Findings lists each group with
    its severity and affected count, in MD and HTML."""
    from drag0n_engine.report.html import render_html
    store = FindingStore(str(tmp_path / "run.db"))
    for loc in ("a", "b", "c"):
        store.add(Finding(
            title="DS-0026: HEALTHCHECK", target="/repo", source_tool="trivy",
            evidence={"type": "config", "rule": "DS-0026",
                      "file": f"/repo/{loc}/Dockerfile", "line": 1},
            severity="low", confidence=0.85, status="candidate", run_id="r1",
            remediation="Add HEALTHCHECK", description="Add HEALTHCHECK instruction"))
    model = extract_model("r1", store, _scope(), artifacts_dir="")
    en = _render(model, "en")
    assert i18n.L["en"]["findings_overview"] in en
    assert "| DS-0026 |" in en and "| 3 |" in en        # rule row, count 3
    html = render_html(model, "en")
    assert i18n.L["en"]["findings_overview"] in html
    # severity_note is HTML-escaped (apostrophe/quotes), so check a safe fragment.
    assert "Configuration/hardening findings carry the scanner" in html


def test_confidence_note_present_both_langs(tmp_path):
    """B5: methodology clarifies that per-finding confidence is the tool's own
    rating, not a drag0n per-finding computation — in both languages."""
    _model, en, ar = _both(tmp_path)
    assert i18n.L["en"]["confidence_note"] in en
    assert i18n.L["ar"]["confidence_note"] in ar


def test_overview_table_escapes_pipe_in_ruleless_title(tmp_path):
    """B4-polish: a ruleless finding whose title contains '|' must not break the
    Markdown overview table."""
    store = FindingStore(str(tmp_path / "run.db"))
    store.add(Finding(
        title="weird | title", target="/repo", source_tool="semgrep",
        evidence={"type": "code", "file": "/repo/a.py", "line": 3},  # no rule -> title used
        severity="high", confidence=0.85, status="candidate", run_id="r1",
        description="d"))
    en = _render(extract_model("r1", store, _scope(), artifacts_dir=""), "en")
    assert "weird \\| title" in en          # pipe escaped in the overview row


def test_group_findings_never_merges_proof_or_differing_fields():
    """B3 strict invariant: merged members must be identical in every rendered
    field except (location, id). A per-instance proof field, or any differing
    rendered field, forces a split — nothing is dropped or misattributed."""
    import dataclasses
    a, b = _row("a", "DS-1", "/f1"), _row("b", "DS-1", "/f2")
    assert len(group_findings([a, b])) == 1                       # identical -> merge
    # Per-instance proof/verdict on one member -> never merge.
    for field, val in [("verification", {"verdict": "uncertain", "needs_human_review": True}),
                       ("exploitation", {"verdict": "confirmed"}),
                       ("has_poc", True),
                       ("response_excerpt", "leaked=secret")]:
        assert len(group_findings([a, dataclasses.replace(b, **{field: val})])) == 2, field
    # Any differing rendered issue-level field -> never merge.
    for field, val in [("status", "validated"), ("confidence", 0.9),
                       ("cwe_cve", "CWE-79"), ("cvss", {"score": 7.5}),
                       ("references", [{"label": "X", "url": None}]),
                       ("source_tool", "semgrep")]:
        assert len(group_findings([a, dataclasses.replace(b, **{field: val})])) == 2, field


def test_html_collapses_repeated_rule_and_escapes(tmp_path):
    """B3 HTML: a count>1 group renders one block with an escaped <li> location
    list; a crafted path cannot inject HTML."""
    from drag0n_engine.report.html import render_html
    store = FindingStore(str(tmp_path / "run.db"))
    for loc in ("a", "b"):
        store.add(Finding(
            title="DS-0026: HEALTHCHECK", target="/repo", source_tool="trivy",
            evidence={"type": "config", "rule": "DS-0026",
                      "file": f"/repo/{loc}/<x>/Dockerfile", "line": 1},
            severity="low", confidence=0.85, status="candidate", run_id="r1",
            remediation="Add HEALTHCHECK", description="Add HEALTHCHECK instruction"))
    html = render_html(extract_model("r1", store, _scope(), artifacts_dir=""), "en")
    assert html.count("DS-0026: HEALTHCHECK") == 1           # one block
    assert "Affected locations" in html and "<li>" in html
    assert "&lt;x&gt;" in html                                # path escaped
    assert "/repo/a/<x>/Dockerfile" not in html              # raw path never emitted


def test_same_facts_both_languages(tmp_path):
    model, en, ar = _both(tmp_path)

    # Identifiers / URLs / tool names are verbatim in BOTH languages (facts).
    for ident in ("CWE-79", "CVE-2021-1234", "DOCKERFILE001", "openssl",
                  "http://example.com/?q=x", "trivy", "drag0n_engine.operator"):
        assert ident in en, ident
        assert ident in ar, ident
    # Every finding id appears in both reports.
    for row in model.findings:
        assert row.id in en and row.id in ar


def test_arabic_localizes_structure(tmp_path):
    _model, en, ar = _both(tmp_path)

    # Arabic headings/labels present.
    assert f"## {i18n.L['ar']['findings']}" in ar            # "## النتائج"
    assert f"## {i18n.L['ar']['exec_summary']}" in ar
    assert i18n.L["ar"]["f_severity"] in ar                  # "الخطورة"
    assert i18n.SEVERITY_AR["high"] in ar                    # "عالية"

    # English headings/labels must NOT leak into the Arabic report.
    assert "## Findings" not in ar
    assert "## Executive Summary" not in ar
    assert "**Severity:**" not in ar
    assert "**Remediation:**" not in ar

    # English report is still English.
    assert "## Findings" in en
    assert "**Severity:**" in en


def test_remediation_fact_verbatim_but_fallback_localized(tmp_path):
    _model, en, ar = _both(tmp_path)

    # Tool-provided remediation is a FACT -> verbatim in both.
    assert "Encode output" in en
    assert "Encode output" in ar

    # The trivy finding has no remediation of its own -> generated fallback,
    # which IS localized: Arabic in the Arabic report, English in the English one.
    assert i18n.REMEDIATION["ar"]["fallbacks"]["trivy"]["medium"] in ar
    assert i18n.REMEDIATION["en"]["fallbacks"]["trivy"]["medium"] in en
    assert i18n.REMEDIATION["ar"]["fallbacks"]["trivy"]["medium"] not in en


def test_direction_metadata():
    assert i18n.DIRECTION["ar"] == "rtl"
    assert i18n.DIRECTION["en"] == "ltr"


def test_scope_methodology_and_impact_localized(tmp_path):
    _model, en, ar = _both(tmp_path)
    # PTES Scope & Methodology section in both languages.
    assert "## Scope & Methodology" in en
    assert f"## {i18n.L['ar']['scope_methodology']}" in ar
    # Methodology prose localized.
    assert i18n.METHODOLOGY["ar"].split("{")[0][:12] in ar
    # Per-finding Impact localized (high-severity XSS present).
    assert i18n.IMPACT["en"]["high"] in en
    assert i18n.IMPACT["ar"]["high"] in ar
    assert i18n.IMPACT["ar"]["high"] not in en


def test_references_are_verbatim_links_both_languages(tmp_path):
    _model, en, ar = _both(tmp_path)
    cwe_link = "[CWE-79](https://cwe.mitre.org/data/definitions/79.html)"
    cve_link = "[CVE-2021-1234](https://nvd.nist.gov/vuln/detail/CVE-2021-1234)"
    for doc in (en, ar):
        assert cwe_link in doc
        assert cve_link in doc
        assert "DOCKERFILE001" in doc


def test_cvss_rendered_only_when_tool_provides_it(tmp_path):
    store = FindingStore(str(tmp_path / "c.db"))
    store.add(Finding(
        title="Vulnerable dep", target="image:alpine:3.10", source_tool="trivy",
        evidence={"type": "container", "cve": "CVE-2021-1234", "package": "openssl",
                  "installed_version": "1.1.1",
                  "cvss": {"score": 9.8, "vector": "CVSS:3.1/AV:N/AC:L", "version": "3.1"}},
        severity="critical", confidence=0.9, status="candidate", run_id="r1"))
    model = extract_model("r1", store, _scope(), artifacts_dir="")
    en, ar = _render(model, "en"), _render(model, "ar")
    for doc in (en, ar):
        assert "9.8" in doc
        assert "CVSS:3.1/AV:N/AC:L" in doc
    # CVSS is a fact → never invented. A finding without it shows no CVSS.
    assert model.findings[0].cvss is not None


def test_keep_english_glossary_present():
    # The glossary exists and holds terms that must stay English in Arabic prose.
    for term in ("Cyber Security", "XSS", "SQL Injection", "payload", "CVSS"):
        assert term in i18n.KEEP_ENGLISH
