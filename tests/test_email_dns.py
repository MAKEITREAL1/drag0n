"""Email/DNS posture — parse SPF/DMARC from collected DNS findings and flag
anti-spoofing misconfigurations, evaluating only records actually present."""
from __future__ import annotations

from drag0n_engine import email_dns
from drag0n_engine.findings import Finding


def _dns(host, title, record_text):
    return Finding(title=title, target=host, source_tool="nuclei",
                   evidence={"type": "dns", "host": host, "response": record_text},
                   severity="informational", confidence=0.7, status="candidate",
                   description=title)


def _by_title(out, frag):
    return [f for f in out if frag in f.title]


def test_permissive_spf_plus_all_is_high():
    out = email_dns.detect([_dns("uni-b.example", "SPF Record - Detection",
                                 'uni-b.example IN TXT "v=spf1 +a +mx +ip4:1.2.3.4 +all"')])
    hits = _by_title(out, "SPF permits any sender")
    assert len(hits) == 1 and hits[0].severity == "high"
    assert hits[0].evidence["domain"] == "uni-b.example"


def test_bare_all_treated_as_permissive():
    out = email_dns.detect([_dns("x.ye", "SPF", '"v=spf1 include:_spf.example.com all"')])
    assert _by_title(out, "SPF permits any sender")


def test_softfail_and_hardfail_spf_are_fine():
    soft = email_dns.detect([_dns("a.ye", "SPF", '"v=spf1 include:spf.spacemail.com ~all"')])
    hard = email_dns.detect([_dns("b.ye", "SPF", '"v=spf1 mx -all"')])
    # no SPF misconfig finding (the only thing possible is the DMARC-not-observed note)
    assert not _by_title(soft, "SPF permits") and not _by_title(soft, "neutral")
    assert not _by_title(hard, "SPF permits") and not _by_title(hard, "neutral")


def test_neutral_qall_is_medium():
    out = email_dns.detect([_dns("x.ye", "SPF", '"v=spf1 a ?all"')])
    hits = _by_title(out, "SPF policy is neutral")
    assert len(hits) == 1 and hits[0].severity == "medium"


def test_dmarc_p_none_is_low():
    out = email_dns.detect([
        _dns("_dmarc.uni-a.example", "DNS DMARC - Detect", '"v=DMARC1; p=none; rua=mailto:x@uni-a.example"'),
    ])
    hits = _by_title(out, "not enforced")
    assert len(hits) == 1 and hits[0].severity == "low"
    assert hits[0].evidence["domain"] == "uni-a.example"   # _dmarc. folded in


def test_dmarc_reject_is_fine():
    out = email_dns.detect([_dns("_dmarc.uni-a.example", "DMARC", '"v=DMARC1; p=reject"')])
    assert not _by_title(out, "not enforced") and not _by_title(out, "no policy")


def test_spf_present_no_dmarc_is_informational_note():
    out = email_dns.detect([_dns("solo.ye", "SPF", '"v=spf1 mx ~all"')])
    hits = _by_title(out, "No DMARC record observed")
    assert len(hits) == 1 and hits[0].severity == "informational"


def test_spf_and_dmarc_group_to_one_domain():
    out = email_dns.detect([
        _dns("uni-a.example", "SPF Record - Detection", '"v=spf1 +all"'),
        _dns("_dmarc.uni-a.example", "DNS DMARC - Detect", '"v=DMARC1; p=none"'),
    ])
    domains = {f.evidence["domain"] for f in out}
    assert domains == {"uni-a.example"}
    # no false "DMARC not observed" because a DMARC record WAS present
    assert not _by_title(out, "No DMARC record observed")


def test_does_not_rescan_own_output():
    first = email_dns.detect([_dns("x.ye", "SPF", '"v=spf1 +all"')])
    again = email_dns.detect(first)          # feeding our own findings back
    assert again == []


def test_report_renders_posture_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    findings = email_dns.detect([_dns("uni-a.example", "SPF", '"v=spf1 +all"')])
    model = _model_from_findings("run-dns", findings, engagement="t",
                                 domains=["uni-a.example"], repo_paths=[], images=[],
                                 artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "SPF permits any sender" in en
    ar = report_mod._render(model, "ar")
    assert "uni-a.example" in ar
