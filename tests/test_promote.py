"""U2b: unit tests for the confirmation-outcome promotion helper.

These exercise ``apply_confirmation_outcome`` in isolation (no broker, no
executor, no network) so the promotion contract is pinned independently of the
confirmation engine:

  * a ``confirmed`` verdict backed by a real audit record promotes the finding
    candidate -> validated with a real poc + real evidence id, and mints a
    capsule;
  * any other verdict is a no-op (records the recipe, promotes nothing);
  * a ``confirmed`` verdict with NO audit record does NOT promote -- we never
    fabricate an evidence id to satisfy the invariant;
  * recon-stage evidence ids survive promotion (merge, not overwrite);
  * a state-changing capsule is non-replayable by design.
"""
from __future__ import annotations

import json
from pathlib import Path

from drag0n_engine.exploit.capsule import is_replayable, verify_capsule_integrity
from drag0n_engine.exploit.promote import apply_confirmation_outcome, audit_evidence_id
from drag0n_engine.findings import Finding


def _finding(**over) -> Finding:
    ev = over.pop("evidence", {"type": "http"})
    kw = dict(
        title="Reflected XSS",
        target="http://tgt.invalid/",
        source_tool="nuclei",
        evidence=ev,
        severity="high",
        confidence=0.8,
        status="candidate",
    )
    kw.update(over)
    return Finding(**kw)


def _audit_record(action_id="conf-abc12345", status=200) -> dict:
    return {
        "action_id": action_id,
        "timestamp": "2026-12-08T20:00:00+00:00",
        "response_status": status,
        "executed": True,
    }


def test_confirmed_promotes_and_mints_capsule(tmp_path):
    f = _finding()
    capsule = apply_confirmation_outcome(
        f,
        verdict="confirmed",
        mode_value="active",
        method="GET",
        probe_url="http://tgt.invalid/x",
        response_status=200,
        proof_summary="GET http://tgt.invalid/x -> 200",
        checked_at="2026-12-08T20:00:01+00:00",
        audit_record=_audit_record(),
        capsules_dir=tmp_path / "capsules",
        drag0n_version="9.9.9",
    )

    # Promoted with a real poc + a real evidence id anchored to the audit line.
    assert f.status == "validated"
    assert f.verified_by == "exploit-confirmation"
    assert f.evidence["poc"] == "GET http://tgt.invalid/x -> 200"
    assert f.evidence["evidence_ids"] == ["exploit:conf-abc12345@2026-12-08T20:00:00+00:00"]
    # Structured verdict carries the recipe + status build_capsule needs.
    assert f.evidence["exploitation"]["recipe"] == {"method": "GET", "url": "http://tgt.invalid/x"}
    assert f.evidence["exploitation"]["response_status"] == 200

    # Capsule built, integrity-sound, replayable (read-only GET), and persisted.
    assert capsule is not None
    assert verify_capsule_integrity(capsule)
    assert capsule["drag0n_version"] == "9.9.9"
    assert capsule["receipt"]["verdict"] == "confirmed"
    assert is_replayable(capsule)
    on_disk = Path(tmp_path / "capsules" / f"{f.id.upper()}.json")
    assert on_disk.exists()
    assert json.loads(on_disk.read_text())["finding"]["id"] == f.id

    # The promoted finding genuinely satisfies the findings.py invariant.
    Finding(  # must not raise
        title=f.title, target=f.target, source_tool=f.source_tool,
        evidence=f.evidence, severity=f.severity, status="validated",
    )


def test_not_confirmed_is_a_noop(tmp_path):
    f = _finding()
    capsule = apply_confirmation_outcome(
        f,
        verdict="not_confirmed",
        mode_value="active",
        method="GET",
        probe_url="http://tgt.invalid/x",
        response_status=410,
        proof_summary="GET http://tgt.invalid/x -> 410",
        checked_at="t",
        audit_record=_audit_record(status=410),
        capsules_dir=tmp_path / "capsules",
    )
    assert capsule is None
    assert f.status == "candidate"            # not promoted
    assert "poc" not in f.evidence
    assert "evidence_ids" not in f.evidence
    # ...but the recipe + status are still recorded for the report.
    assert f.evidence["exploitation"]["verdict"] == "not_confirmed"
    assert f.evidence["exploitation"]["response_status"] == 410
    assert not (tmp_path / "capsules").exists()


def test_confirmed_without_audit_record_does_not_promote(tmp_path):
    """No real audit line => no evidence id => stay candidate. We never fabricate
    an id to pass the invariant."""
    f = _finding()
    capsule = apply_confirmation_outcome(
        f,
        verdict="confirmed",
        mode_value="active",
        method="GET",
        probe_url="http://tgt.invalid/x",
        response_status=200,
        proof_summary="GET http://tgt.invalid/x -> 200",
        checked_at="t",
        audit_record=None,
        capsules_dir=tmp_path / "capsules",
    )
    assert capsule is None
    assert f.status == "candidate"
    assert "evidence_ids" not in f.evidence
    assert not (tmp_path / "capsules").exists()


def test_recon_evidence_ids_survive_promotion(tmp_path):
    """A finding already linked to scope-proxy evidence at recon keeps those ids;
    the exploit evidence id is appended, not substituted."""
    f = _finding(evidence={"type": "http", "evidence_ids": ["a1b2c3d4e5f6"]})
    apply_confirmation_outcome(
        f,
        verdict="confirmed",
        mode_value="active",
        method="GET",
        probe_url="http://tgt.invalid/x",
        response_status=200,
        proof_summary="GET http://tgt.invalid/x -> 200",
        checked_at="t",
        audit_record=_audit_record(),
        capsules_dir=tmp_path / "capsules",
    )
    assert f.status == "validated"
    assert f.evidence["evidence_ids"] == [
        "a1b2c3d4e5f6",                                        # recon id preserved
        "exploit:conf-abc12345@2026-12-08T20:00:00+00:00",     # exploit id appended
    ]


def test_state_changing_capsule_is_not_replayable(tmp_path):
    f = _finding(target="http://tgt.invalid/delete")
    capsule = apply_confirmation_outcome(
        f,
        verdict="confirmed",
        mode_value="active",
        method="POST",
        probe_url="http://tgt.invalid/delete",
        response_status=200,
        proof_summary="state-changing, human-approved: POST http://tgt.invalid/delete -> 200",
        checked_at="t",
        audit_record=_audit_record(action_id="conf-sc-abc12345"),
        capsules_dir=tmp_path / "capsules",
        state_changing=True,
    )
    assert f.status == "validated"
    assert capsule is not None
    assert verify_capsule_integrity(capsule)
    assert capsule["verification_recipe"]["method"] == "POST"
    # A state-changing proof is never auto-refired: re-proving needs a fresh,
    # human-gated engagement.
    assert is_replayable(capsule) is False


def test_audit_evidence_id_refuses_empty():
    assert audit_evidence_id(None) == ""
    assert audit_evidence_id({}) == ""
    assert audit_evidence_id({"timestamp": "t"}) == ""           # no action_id
    assert audit_evidence_id({"action_id": "x"}) == "exploit:x"  # no timestamp ok
