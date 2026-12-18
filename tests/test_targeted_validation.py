"""Targeted validation — version/CVE candidate -> validated with real proof.

Covers selection/ranking, the match->validated promotion (with a crafted
audit.jsonl so real evidence IDs anchor the proof), and every abstain path:
no-match, run error, and matched-but-unanchorable. A candidate that is not
confirmed must stay a candidate — never cleared, never a fabricated proof.
"""
from __future__ import annotations

from drag0n_engine import targeted_validation as tv
from drag0n_engine.findings import Finding


# --- builders -------------------------------------------------------------

def _httpx(host, server):
    """An httpx finding whose Server/tech string carries a product+version."""
    url = f"https://{host}"
    return Finding(title="probe", target=url, source_tool="httpx",
                   evidence={"host": host, "url": url, "webserver": server,
                             "tech": [server]},
                   severity="informational", confidence=0.8, status="candidate",
                   description="httpx probe")


def _cve_candidate(product, version, cve, *, severity="high", kev=False,
                   epss=None, cvss=None):
    return Finding(
        title=f"{cve} — {product} {version} (known CVE for this version)",
        target=f"{product} {version}", source_tool="grype",
        evidence={"type": "version-cve", "cve": cve, "product": product,
                  "version": version, "kev": kev or None, "epss": epss,
                  "cvss": cvss},
        severity=severity, confidence=0.5, status="candidate",
        description="version-based match", remediation=f"upgrade {product}")


def _nuclei_match(cve, host):
    """What the runner returns on a template hit — a nuclei-style Finding."""
    return Finding(
        title=cve, target=f"https://{host}", source_tool="nuclei",
        evidence={"type": "http", "template_id": cve,
                  "matched_at": f"https://{host}",
                  "request": "GET / HTTP/1.1",
                  "response_excerpt": "HTTP/1.1 200 OK\n<vulnerable marker>"},
        severity="high", confidence=0.7, status="candidate")


def _audit(tmp_path, host, eid="ev-abc123"):
    """Write a run-dir audit.jsonl with one allow entry for host, as the scope
    proxy would, so evidence_ids_for_host can anchor the proof."""
    (tmp_path / "audit.jsonl").write_text(
        '{"host": "%s", "scope_check": "allow", "evidence_id": "%s"}\n' % (host, eid),
        encoding="utf-8")
    return tmp_path


# --- cve_of + selection ----------------------------------------------------

def test_cve_of_from_evidence_and_title():
    assert tv.cve_of(_cve_candidate("tomcat", "9.0.91", "CVE-2024-50379")) == "CVE-2024-50379"
    f = Finding(title="CVE-2021-44228 somewhere", target="x", source_tool="t",
                evidence={"type": "version-cve", "product": "a", "version": "1"},
                status="candidate")
    assert tv.cve_of(f) == "CVE-2021-44228"
    # not a version-cve CVE and no CVE anywhere -> None
    assert tv.cve_of(Finding(title="nope", target="x", source_tool="t",
                             evidence={"type": "version-cve"})) is None


def test_select_ranks_kev_then_epss_then_cvss_and_caps():
    low = _cve_candidate("php", "8.1.0", "CVE-2000-0001", epss=0.1)
    midepss = _cve_candidate("php", "8.1.0", "CVE-2000-0002", epss=0.9)
    kev = _cve_candidate("php", "8.1.0", "CVE-2000-0003", kev=True, epss=0.2)
    # KEV outranks any EPSS; EPSS outranks CVSS (0.9 beats 0.1 beats 0.0).
    picked = tv.select_candidates([low, midepss, kev], max_templates=3)
    assert [tv.cve_of(f) for f in picked] == ["CVE-2000-0003",
                                              "CVE-2000-0002",
                                              "CVE-2000-0001"]
    # CVSS is the final tiebreak, only when KEV and EPSS are equal.
    cvss_hi = _cve_candidate("php", "8.1.0", "CVE-2000-0010", cvss={"base_score": 9.8})
    cvss_lo = _cve_candidate("php", "8.1.0", "CVE-2000-0011", cvss={"base_score": 2.0})
    tied = tv.select_candidates([cvss_lo, cvss_hi])
    assert [tv.cve_of(f) for f in tied] == ["CVE-2000-0010", "CVE-2000-0011"]
    # cap respected
    assert len(tv.select_candidates([low, midepss, kev], max_templates=2)) == 2


def test_select_ignores_non_version_cve_and_validated():
    nv = Finding(title="x", target="h", source_tool="httpx",
                 evidence={"type": "http"}, status="candidate")
    done = _cve_candidate("php", "8.1.0", "CVE-2000-0009")
    done.status = "validated"
    assert tv.select_candidates([nv, done]) == []


# --- match -> validated ----------------------------------------------------

def test_match_promotes_to_validated_with_anchored_proof(tmp_path):
    host = "tomcat.example.com"
    findings = [
        _httpx(host, "Apache Tomcat/9.0.91"),
        _cve_candidate("tomcat", "9.0.91", "CVE-2024-50379", kev=True, epss=0.6),
    ]
    runner = lambda t, c, s: [_nuclei_match(c, host)]
    out = tv.validate(findings, None, run_dir=_audit(tmp_path, host), runner=runner)

    vals = [f for f in out if f.status == "validated"]
    assert len(vals) == 1
    v = vals[0]
    assert v.evidence["cve"] == "CVE-2024-50379"
    assert v.source_tool == "targeted-validation"
    assert v.evidence["poc"]                        # non-empty proof (invariant)
    assert v.evidence["evidence_ids"] == ["ev-abc123"]  # REAL audit id, not fabricated
    assert v.evidence["validated_candidate_id"] == findings[1].id
    assert v.evidence["kev"] and v.evidence["epss"] == 0.6
    # the original candidate is left untouched (add-only promotion)
    assert findings[1].status == "candidate"


def test_match_without_anchorable_evidence_stays_candidate(tmp_path):
    # Template matched, but no run_dir/audit -> cannot anchor a real evidence id,
    # so NO validated finding is minted (honest: never a fabricated proof).
    host = "tomcat.example.com"
    findings = [
        _httpx(host, "Apache Tomcat/9.0.91"),
        _cve_candidate("tomcat", "9.0.91", "CVE-2024-50379"),
    ]
    runner = lambda t, c, s: [_nuclei_match(c, host)]
    out = tv.validate(findings, None, run_dir=None, runner=runner)
    assert not any(f.status == "validated" for f in out)
    summ = [f for f in out if f.evidence.get("type") == "targeted-validation-summary"]
    assert summ and summ[0].evidence["confirmed"] == 0
    assert summ[0].evidence["inconclusive"] == 1


# --- abstains --------------------------------------------------------------

def test_no_match_leaves_candidate_and_is_not_cleared(tmp_path):
    host = "tomcat.example.com"
    findings = [
        _httpx(host, "Apache Tomcat/9.0.91"),
        _cve_candidate("tomcat", "9.0.91", "CVE-2024-50379"),
    ]
    runner = lambda t, c, s: []           # template ran, no match
    out = tv.validate(findings, None, run_dir=_audit(tmp_path, host), runner=runner)
    assert not any(f.status == "validated" for f in out)
    summ = [f for f in out if f.evidence.get("type") == "targeted-validation-summary"][0]
    assert summ.evidence["unconfirmed"] == 1 and summ.evidence["confirmed"] == 0
    assert findings[1].status == "candidate"


def test_runner_error_is_abstain_not_clean(tmp_path):
    host = "tomcat.example.com"
    findings = [
        _httpx(host, "Apache Tomcat/9.0.91"),
        _cve_candidate("tomcat", "9.0.91", "CVE-2024-50379"),
    ]
    def boom(t, c, s):
        raise RuntimeError("scope proxy down")
    out = tv.validate(findings, None, run_dir=_audit(tmp_path, host), runner=boom)
    assert not any(f.status == "validated" for f in out)
    summ = [f for f in out if f.evidence.get("type") == "targeted-validation-summary"][0]
    assert summ.evidence["inconclusive"] == 1
    assert findings[1].status == "candidate"


def test_no_template_is_coverage_limit_not_error(tmp_path):
    # nuclei has no local template for the CVE: a coverage limit, NOT a tool error.
    # The candidate still stays uncleared, but it must be bucketed as "no_template",
    # separate from genuine tool/proxy failures ("inconclusive").
    from drag0n_engine.adapters.nuclei import NoTemplateError
    host = "tomcat.example.com"
    findings = [
        _httpx(host, "Apache Tomcat/9.0.91"),
        _cve_candidate("tomcat", "9.0.91", "CVE-2025-31650"),
    ]
    def no_tpl(t, c, s):
        raise NoTemplateError("no nuclei template available for this selection")
    out = tv.validate(findings, None, run_dir=_audit(tmp_path, host), runner=no_tpl)
    assert not any(f.status == "validated" for f in out)
    summ = [f for f in out if f.evidence.get("type") == "targeted-validation-summary"][0]
    assert summ.evidence["no_template"] == 1
    assert summ.evidence["inconclusive"] == 0   # not counted as a tool failure
    assert "no nuclei template available to test" in summ.description
    assert findings[1].status == "candidate"    # still NOT cleared


def test_no_candidates_returns_nothing():
    assert tv.validate([_httpx("h.example.com", "nginx/1.25.0")], None) == []


def test_unlocatable_host_abstains():
    # CVE candidate exists but no scan finding disclosed that product/version,
    # so no host to aim a template at -> abstain, candidate kept.
    cand = _cve_candidate("tomcat", "9.0.91", "CVE-2024-50379")
    out = tv.validate([cand], None, runner=lambda t, c, s: [_nuclei_match(c, "x")])
    assert not any(f.status == "validated" for f in out)
    summ = [f for f in out if f.evidence.get("type") == "targeted-validation-summary"][0]
    assert summ.evidence["inconclusive"] == 1


# --- report render ---------------------------------------------------------

def test_report_renders_validated_en_and_ar(tmp_path):
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    host = "tomcat.example.com"
    findings = [
        _httpx(host, "Apache Tomcat/9.0.91"),
        _cve_candidate("tomcat", "9.0.91", "CVE-2024-50379", kev=True, epss=0.6),
    ]
    findings += tv.validate(findings, None, run_dir=_audit(tmp_path, host),
                            runner=lambda t, c, s: [_nuclei_match(c, host)])
    model = _model_from_findings("run-tv", findings, engagement="test",
                                 domains=["example.com"], repo_paths=[], images=[],
                                 artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "CVE-2024-50379 confirmed" in en
    assert "validated" in en.lower()
    ar = report_mod._render(model, "ar")
    assert "مؤكَّدة" in ar          # "validated" status word
    assert "CVE-2024-50379" in ar   # identifiers stay verbatim


# --- custom SAFE-template directory fallback -------------------------------

def test_has_templates_detects_yaml(tmp_path):
    assert tv._has_templates(str(tmp_path)) is False       # empty dir → no templates
    (tmp_path / "CVE-2025-1.yaml").write_text("id: CVE-2025-1\n", encoding="utf-8")
    assert tv._has_templates(str(tmp_path)) is True


def test_runner_falls_back_to_custom_templates_when_store_misses(tmp_path, monkeypatch):
    # Public store has no template (NoTemplateError) → drag0n retries against its
    # curated SAFE-template dir, which DOES carry one.
    from drag0n_engine.adapters import nuclei
    tdir = tmp_path / "nuclei-templates"
    tdir.mkdir()
    (tdir / "CVE-X.yaml").write_text("id: CVE-X\n", encoding="utf-8")
    seen = []

    def fake_run(target, scope, *, extra_args=None, templates_dir=None, **kw):
        seen.append(templates_dir)
        if templates_dir is None:
            raise nuclei.NoTemplateError("no nuclei template available")
        return ["MATCH"]

    monkeypatch.setattr(nuclei, "run", fake_run)
    runner = tv._default_runner(timeout=10, artifacts_dir=None, templates_dir=str(tdir))
    assert runner("https://h", "CVE-X", None) == ["MATCH"]
    assert seen == [None, str(tdir)]   # tried public store, then fell back to custom dir


def test_runner_no_fallback_when_custom_dir_empty(tmp_path, monkeypatch):
    # No template anywhere → NoTemplateError propagates (honest no-template abstain),
    # never silently swallowed.
    import pytest
    from drag0n_engine.adapters import nuclei

    def fake_run(target, scope, *, extra_args=None, templates_dir=None, **kw):
        raise nuclei.NoTemplateError("none")

    monkeypatch.setattr(nuclei, "run", fake_run)
    runner = tv._default_runner(timeout=10, artifacts_dir=None,
                                templates_dir=str(tmp_path))  # empty dir
    with pytest.raises(nuclei.NoTemplateError):
        runner("https://h", "CVE-Y", None)
