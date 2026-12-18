"""Exposed-file prober — report a sensitive path ONLY on a content-signature
match (soft-404 safe), validated when anchorable, scope-proxied."""
from __future__ import annotations

from drag0n_engine import exposed_files as ef
from drag0n_engine.findings import Finding


def _httpx(host, scheme="https"):
    url = f"{scheme}://{host}"
    return Finding(title="probe", target=url, source_tool="httpx",
                   evidence={"host": host, "url": url, "status_code": 200},
                   severity="informational", confidence=0.8, status="candidate")


# bodies keyed by URL, for an injected fetch
def _fetch_map(mapping):
    def _f(url):
        return mapping.get(url, (404, "<html>Not found</html>"))
    return _f


def _audit(tmp_path, host, eid="ev-ef-1"):
    (tmp_path / "audit.jsonl").write_text(
        '{"host": "%s", "scope_check": "allow", "evidence_id": "%s"}\n' % (host, eid),
        encoding="utf-8")
    return tmp_path


GIT_CONFIG = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
ENV_BODY = "APP_KEY=base64:xxxx\nDB_PASSWORD=s3cret\nMAIL_HOST=smtp\n"


def test_git_config_exposed_is_reported(tmp_path):
    h = "lms.example.com"
    fetch = _fetch_map({f"https://{h}/.git/config": (200, GIT_CONFIG)})
    out = ef.probe([_httpx(h)], None, run_dir=_audit(tmp_path, h), fetch=fetch)
    assert len(out) == 1
    f = out[0]
    assert f.evidence["path"] == "/.git/config" and f.severity == "high"
    assert f.status == "validated" and f.evidence["evidence_ids"] == ["ev-ef-1"]
    assert f.evidence["poc"]


def test_soft_404_two_hundred_without_signature_is_not_reported():
    h = "app.example.com"
    # every path returns 200 with a generic HTML page (classic soft-404)
    def fetch(url):
        return (200, "<html><body>Page not found, sorry!</body></html>")
    out = ef.probe([_httpx(h)], None, fetch=fetch)
    assert out == []


def test_real_404_is_not_reported():
    h = "app.example.com"
    out = ef.probe([_httpx(h)], None, fetch=lambda u: (404, "nope"))
    assert out == []


def test_env_needs_two_keylines_not_one():
    h = "app.example.com"
    # a single KEY= line (could be inline JS / coincidence) must NOT trigger
    one = _fetch_map({f"https://{h}/.env": (200, "VERSION=1\njust prose here\n")})
    assert ef.probe([_httpx(h)], None, fetch=one) == []
    # two real key lines -> exposed
    two = _fetch_map({f"https://{h}/.env": (200, ENV_BODY)})
    out = ef.probe([_httpx(h)], None, fetch=two)
    assert len(out) == 1 and out[0].evidence["path"] == "/.env"


def test_candidate_when_no_audit_anchor():
    h = "app.example.com"
    fetch = _fetch_map({f"https://{h}/.git/config": (200, GIT_CONFIG)})
    out = ef.probe([_httpx(h)], None, run_dir=None, fetch=fetch)
    assert len(out) == 1 and out[0].status == "candidate"
    assert "evidence_ids" not in out[0].evidence


def test_private_key_detected():
    h = "app.example.com"
    body = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk...\n"
    fetch = _fetch_map({f"https://{h}/.ssh/id_rsa": (200, body)})
    out = ef.probe([_httpx(h)], None, fetch=fetch)
    assert len(out) == 1 and out[0].severity == "high"


def test_only_live_httpx_hosts_are_probed():
    # a non-httpx finding contributes no base; nothing is probed
    only_portscan = Finding(title="Open port", target="h.example.com", source_tool="portscan",
                            evidence={"type": "open-port", "host": "h.example.com"},
                            severity="informational", status="candidate")
    called = []
    ef.probe([only_portscan], None, fetch=lambda u: called.append(u) or (404, ""))
    assert called == []


def test_report_renders_exposed_file_en_and_ar(tmp_path):
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    h = "lms.example.com"
    fetch = _fetch_map({f"https://{h}/.git/config": (200, GIT_CONFIG)})
    findings = [_httpx(h)] + ef.probe([_httpx(h)], None, run_dir=_audit(tmp_path, h), fetch=fetch)
    model = _model_from_findings("run-ef", findings, engagement="t",
                                 domains=["example.com"], repo_paths=[], images=[],
                                 artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "Exposed .git repository config" in en
    ar = report_mod._render(model, "ar")
    assert "lms.example.com" in ar
