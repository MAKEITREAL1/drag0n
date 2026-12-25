"""Bilingual reporting + triage agent — deterministic backbone + fail-closed LLM.

Locks in: deterministic en/ar executive summary; LLM enrichment only when an
offline model is available; fail-closed on any router problem; authoritative counts
always deterministic; the agent never changes a verdict/status.
"""
from drag0n_engine.report.model import FindingRow, ReportModel
from drag0n_engine import report_agent


def _row(fid, status="validated", severity="high",
         title="SQL injection (confirmed) in 'q'", kind="vuln",
         etype="dast-sqli", location="https://uni-a.example/s?q=1"):
    return FindingRow(
        id=fid, severity=severity, confidence=0.9, status=status, source_tool="dast",
        title=title, rule_id="—", cwe_cve="CWE-89", location=location,
        response_excerpt=None, has_poc=True, remediation_fact=None,
        verification=None, exploitation=None, kind=kind, evidence_type=etype)


def _model(findings, engagement="UST assessment", kev=0):
    return ReportModel(
        engagement=engagement, domains=["uni-a.example"], repo_paths=[], images=[],
        run_id="r1", timestamp="2026-12-25T00:00:00Z", tools=["dast"],
        total=len(findings), sev_counts={}, verified=sum(1 for f in findings if f.status == "validated"),
        verdicts={}, needs_human_review=0, findings=findings, kev_count=kev)


class _Cfg:
    def __init__(self, offline=True):
        self.offline = offline


class _FakeRouter:
    def __init__(self, reply=None, offline=True, ok=True, raise_=False):
        self.config = _Cfg(offline)
        self._reply = reply
        self._ok = ok
        self._raise = raise_

    def check_model(self, role):
        return (self._ok, "ok" if self._ok else "model down")

    def complete(self, role, messages, timeout=30):
        if self._raise:
            raise RuntimeError("model call blew up")
        return self._reply


_MIX = [_row("v1", "validated"),
        _row("c1", "candidate", "medium", "Reflected XSS (candidate) in 'q'", etype="dast-xss"),
        _row("cov", "candidate", "informational", "DAST active-check coverage", etype="coverage")]


def test_deterministic_exec_en():
    a = report_agent.build_assessment(_model(_MIX), lang="en", router=None)
    assert a.source == "deterministic"
    assert a.counts == {"validated": 1, "candidate": 1, "coverage": 1, "total": 3}
    assert "1 validated" in a.exec_summary and "1 candidate" in a.exec_summary


def test_deterministic_exec_ar_is_arabic():
    a = report_agent.build_assessment(_model(_MIX), lang="ar", router=None)
    assert a.source == "deterministic"
    assert "مؤكَّدة" in a.exec_summary  # Arabic template used


def test_llm_enriches_when_offline_model_available():
    reply = ("This assessment of the UST target found one validated SQL injection "
             "and one candidate issue; remediate the validated finding first.")
    a = report_agent.build_assessment(_model(_MIX), lang="en", router=_FakeRouter(reply=reply))
    assert a.source == "llm-enriched"
    assert a.exec_summary == reply


def test_fail_closed_on_router_error():
    a = report_agent.build_assessment(_model(_MIX), lang="en", router=_FakeRouter(raise_=True))
    assert a.source == "deterministic"


def test_fail_closed_when_not_offline():
    # online router must never be engaged (same law as brain.py)
    a = report_agent.build_assessment(_model(_MIX), lang="en",
                                      router=_FakeRouter(reply="x" * 60, offline=False))
    assert a.source == "deterministic"


def test_fail_closed_when_model_unavailable():
    a = report_agent.build_assessment(_model(_MIX), lang="en",
                                      router=_FakeRouter(reply="x" * 60, ok=False))
    assert a.source == "deterministic"


def test_llm_rejected_if_it_claims_validated_when_none():
    # 0 validated findings, but the model output claims "validated" -> reject, fall closed
    none_validated = [_row("c1", "candidate", "medium",
                           "Reflected XSS (candidate) in 'q'", etype="dast-xss")]
    bogus = "The scan validated a critical remote code execution across the whole site."
    a = report_agent.build_assessment(_model(none_validated), lang="en",
                                      router=_FakeRouter(reply=bogus))
    assert a.source == "deterministic"


def test_llm_rejected_if_implausibly_short():
    a = report_agent.build_assessment(_model(_MIX), lang="en", router=_FakeRouter(reply="ok"))
    assert a.source == "deterministic"


def test_markdown_counts_are_authoritative_even_when_enriched():
    # a misleading (but plausibility-passing) enrichment must not change the counts line
    reply = ("Everything looks completely fine and there is nothing at all to worry "
             "about on this target, rest easy and move along please.")
    m = _model(_MIX)
    a = report_agent.build_assessment(m, lang="en", router=_FakeRouter(reply=reply))
    md = report_agent.render_assessment_markdown(m, a, "en")
    assert "3 —" in md and "1 validated" in md.replace("\n", " ")  # real counts rendered
    assert reply in md  # the enriched prose appears in the exec-summary section


def test_markdown_lists_validated_before_candidate_and_omits_coverage():
    m = _model(_MIX)
    a = report_agent.build_assessment(m, lang="en", router=None)
    md = report_agent.render_assessment_markdown(m, a, "en")
    assert "SQL injection (confirmed)" in md and "Reflected XSS (candidate)" in md
    # coverage finding is not a prioritised vuln
    assert "active-check coverage" not in md.split("Prioritised findings")[-1]
    # validated appears before candidate
    assert md.index("SQL injection (confirmed)") < md.index("Reflected XSS (candidate)")


def test_secret_like_token_scrubbed_from_titles_sent_to_model():
    captured = {}

    class _Spy(_FakeRouter):
        def complete(self, role, messages, timeout=30):
            captured["user"] = messages[-1]["content"]
            return ("A clear and sufficiently long executive summary of the "
                    "assessment for testing purposes only here.")

    secret = "AKIADEADBEEF0123456789XYZ"
    rows = [_row("v1", "validated", title=f"Exposed token {secret} in 'q'")]
    report_agent.build_assessment(_model(rows), lang="en", router=_Spy(reply=""))
    assert secret not in captured["user"]  # long token scrubbed before the model saw it
