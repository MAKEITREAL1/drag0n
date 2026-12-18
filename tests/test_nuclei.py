import json

import pytest

from drag0n_engine.adapters import nuclei
from drag0n_engine.scope import ScopeError
from tests.conftest import make_fake_binary

# Two realistic nuclei JSONL lines + one noise line the adapter must skip.
_LINE1 = {
    "template-id": "http-missing-security-headers",
    "info": {"name": "HTTP Missing Security Headers", "severity": "info"},
    "host": "https://example.invalid",
    "matched-at": "https://example.invalid",
}
_LINE2 = {
    "template-id": "CVE-2021-1234",
    "info": {
        "name": "Example RCE",
        "severity": "critical",
        "classification": {"cwe-id": ["cwe-77"]},
        "remediation": "patch it",
    },
    "host": "https://example.invalid",
    "matched-at": "https://example.invalid/api",
    "request": "GET /api HTTP/1.1",
    "response": "HTTP/1.1 200 OK\n...",
}


def _fake_nuclei(tmp_path):
    body = (
        f"echo '{json.dumps(_LINE1)}'\n"
        f"echo 'this is not json'\n"
        f"echo '{json.dumps(_LINE2)}'\n"
    )
    return make_fake_binary(tmp_path, "nuclei", body)


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", _fake_nuclei(tmp_path))
    with pytest.raises(ScopeError):
        nuclei.run("https://google.com", scope)


def test_parses_jsonl_into_findings(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", _fake_nuclei(tmp_path))
    findings = nuclei.run("https://example.invalid", scope)
    assert len(findings) == 2  # the non-JSON line is skipped

    crit = [f for f in findings if f.severity == "critical"][0]
    assert crit.title == "Example RCE"
    assert crit.cwe == "CWE-77"
    assert crit.source_tool == "nuclei"
    assert crit.evidence["type"] == "http"
    assert crit.evidence["request"] == "GET /api HTTP/1.1"
    assert crit.remediation == "patch it"


def _fake_nuclei_fail(tmp_path, stderr_msg, code=1):
    """A fake nuclei that writes stderr and exits non-zero with NO stdout — the
    'nonzero exit, nothing parsed = real failure' path."""
    body = f"echo {json.dumps(stderr_msg)} >&2\nexit {code}\n"
    return make_fake_binary(tmp_path, "nuclei", body)


def test_no_local_template_raises_no_template_error(scope, monkeypatch, tmp_path):
    # nuclei -id <CVE-with-no-template> exits fatal "no templates provided for
    # scan": a coverage limit, surfaced as NoTemplateError, not a generic failure.
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", _fake_nuclei_fail(
        tmp_path, "[FTL] Could not run nuclei: no templates provided for scan"))
    with pytest.raises(nuclei.NoTemplateError):
        nuclei.run("https://example.invalid", scope, extra_args=["-id", "CVE-2025-31650"])


def test_other_failure_stays_runtime_error_not_no_template(scope, monkeypatch, tmp_path):
    # A genuine crash must still raise RuntimeError and must NOT be mislabeled as
    # a missing-template coverage limit.
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", _fake_nuclei_fail(
        tmp_path, "panic: runtime error: invalid memory address", code=2))
    with pytest.raises(RuntimeError) as ei:
        nuclei.run("https://example.invalid", scope)
    assert not isinstance(ei.value, nuclei.NoTemplateError)
