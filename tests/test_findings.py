"""Finding schema: the new description field persists and round-trips."""

import pytest

from drag0n_engine.findings import Finding, FindingStore


def _validated(evidence):
    return Finding(
        title="t", target="http://x.invalid/", source_tool="nuclei",
        evidence=evidence, severity="high", status="validated",
    )


def test_validated_requires_real_poc_and_evidence_list():
    """The 'validated' invariant demands a non-empty poc string AND an
    evidence_ids LIST with >=1 non-empty string. These must all raise."""
    bad_evidences = [
        {},                                                   # nothing
        {"poc": "", "evidence_ids": ["e1"]},                  # empty poc
        {"poc": "   \t ", "evidence_ids": ["e1"]},            # whitespace poc
        {"poc": "GET / -> 200", "evidence_ids": []},          # no evidence
        {"poc": "GET / -> 200", "evidence_ids": ["", "  "]},  # blank evidence
        {"poc": "GET / -> 200", "evidence_ids": [123]},       # non-string id
        {"poc": "GET / -> 200", "evidence_ids": "ev-1"},      # bare string (type confusion)
        {"poc": 123, "evidence_ids": ["e1"]},                 # non-string poc
    ]
    for ev in bad_evidences:
        with pytest.raises(ValueError):
            _validated(ev)


def test_validated_accepts_real_proof(tmp_path):
    """A genuine proof — non-empty poc + a list with a real id — is accepted and
    round-trips through the store."""
    f = _validated({"poc": "GET http://x.invalid/ -> 200",
                    "evidence_ids": ["exploit:conf-abcd1234@2026-12-09T00:00:00+00:00"]})
    store = FindingStore(tmp_path / "f.db")
    store.add(f)  # must not raise
    got = store.all()[0]
    assert got.status == "validated"
    assert got.evidence["evidence_ids"] == f.evidence["evidence_ids"]
    store.close()


def test_description_round_trips(tmp_path):
    store = FindingStore(tmp_path / "f.db")
    store.add(
        Finding(
            title="Eval injection",
            target="app.py",
            source_tool="vulnhuntr",
            evidence={"type": "code", "file": "app.py", "line": 2,
                      "cwes": ["CWE-95", "CWE-94"]},
            cwe="CWE-95",
            severity="high",
            description="User input flows from handle() into eval() with no sanitization.",
        )
    )
    got = store.all()[0]
    assert got.description.startswith("User input flows")
    assert got.cwe == "CWE-95"
    assert got.evidence["cwes"] == ["CWE-95", "CWE-94"]  # all CWEs preserved
    store.close()


def test_description_defaults_none(tmp_path):
    store = FindingStore(tmp_path / "f.db")
    store.add(Finding(title="x", target="y", source_tool="nuclei", evidence={}))
    assert store.all()[0].description is None
    store.close()
