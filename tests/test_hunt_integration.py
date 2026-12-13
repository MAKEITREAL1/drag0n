"""U2c/U2d: the confirmation engine and the runner's HUNT gate meet end-to-end.

This is the integration proof that U2b's promotion actually satisfies the
chassis contract — not a mock of it. It drives the REAL ``confirm_findings``
against a run-dir-bound ``FindingStore`` and then calls the REAL runner gate
predicates (``_findings_validated`` + ``_chain_gate_ok``) and the REAL
``finding.schema.json`` that the runner loads. If a promoted finding did not
validate against the runner's own schema, or did not satisfy the HUNT gate, this
test fails — which is exactly the regression U2c must prevent.

Contract under test:
  * ``drag0n`` confirmation promotes a candidate -> validated finding and writes
    it (via the store) into ``<run_dir>/findings/<ID>.json`` plus a capsule into
    ``<run_dir>/capsules/<ID>.json``;
  * the runner's HUNT -> GATE2 gate (``_findings_validated AND _chain_gate_ok``)
    then opens on that finding;
  * an UNconfirmed finding (non-2xx) never opens the gate — a finding reaching
    the gate is one a real probe re-proved.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from drag0n_engine.exploit.capsule import verify_capsule_integrity
from drag0n_engine.exploit.confirmation import confirm_findings
from drag0n_engine.exploit.executor import HttpResponse
from drag0n_engine.findings import Finding, FindingStore
from drag0n_engine.scope import ExploitationConfig, Scope

# Import the runner chassis the way the project runs it (tools/ on path). We call
# its gate predicates with explicit paths, so its RUNS_ROOT is never touched.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import hackbots_runner as runner  # noqa: E402


_BASE_SCOPE = """engagement: test
authorized: true
authorized_by: tester
targets:
  domains: ["example.invalid", "localhost"]
  ip_ranges: ["127.0.0.1/32"]
limits:
  spend_cap_usd: 10.0
  rate_limit_per_host: 5
"""

_EXP_ACTIVE = """exploitation:
  allow_exploitation: true
  authorized_by: "owner — active attack ack"
  authorized_date: "2026-12-04"
  allow_state_changing: false
  approved_state_changing_actions: []
  max_requests: 500
  max_duration_seconds: 600
  max_turns: 20
  spend_cap_usd: 10.0
"""


class _CannedExecutor:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def execute(self, action, decision):
        self.calls.append((action, decision))
        return self.response


def _active_scope(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(_BASE_SCOPE + _EXP_ACTIVE)
    return Scope.load(str(p))


def _active_config():
    return ExploitationConfig(
        allow_exploitation=True,
        authorized_by="owner — active attack ack",
        authorized_date="2026-12-04",
        allow_state_changing=False,
        approved_state_changing_actions=[],
        max_requests=500,
        max_duration_seconds=600,
        max_turns=20,
        spend_cap_usd=10.0,
    )


def _candidate_http_finding(run_id="run1"):
    return Finding(
        title="Reflected XSS",
        target="http://example.invalid/",
        source_tool="nuclei",
        evidence={"type": "http", "matched_at": "http://example.invalid/"},
        severity="high",
        confidence=0.8,
        status="candidate",
        run_id=run_id,
    )


def _seed_run(tmp_path, response):
    """A runner run dir with one candidate http finding, then confirmation run
    against it with the given canned response. Returns the run dir."""
    run_dir = tmp_path / "runs" / "r1"
    (run_dir / "findings").mkdir(parents=True)
    store = FindingStore(str(tmp_path / "db.sqlite"), run_dir=run_dir)
    store.add(_candidate_http_finding())
    confirm_findings(
        store, _active_scope(tmp_path), _active_config(),
        artifacts_dir=str(run_dir / "artifacts"),
        executor=_CannedExecutor(response),
        cli_flag=True, run_id="run1",
    )
    store.close()
    return run_dir


def test_confirmed_finding_opens_hunt_gate(tmp_path):
    """A confirmed (2xx) finding is promoted on disk and the runner's HUNT gate
    — its real predicates and schema — opens on it."""
    run_dir = _seed_run(tmp_path, HttpResponse(status=200, headers={}, body="ok"))

    # The finding on disk is validated and passes the runner's OWN schema.
    finding_files = list((run_dir / "findings").glob("*.json"))
    assert len(finding_files) == 1
    on_disk = json.loads(finding_files[0].read_text())
    assert on_disk["status"] == "validated"
    assert on_disk["poc"].strip()
    assert on_disk["evidence"]                                   # non-empty evidence ids
    schema = runner.load_json(runner.SCHEMAS / "finding.schema.json", {})
    assert runner.validate_against(on_disk, schema) == []        # zero schema errors

    # The HUNT -> GATE2 gate (the exact lambda the runner evaluates) opens.
    assert runner._findings_validated(run_dir / "findings") is True
    assert runner._chain_gate_ok(run_dir) is True

    # U2d: a portable proof capsule was emitted beside the findings.
    capsule_files = list((run_dir / "capsules").glob("*.json"))
    assert len(capsule_files) == 1
    capsule = json.loads(capsule_files[0].read_text())
    assert verify_capsule_integrity(capsule)
    assert capsule["receipt"]["verdict"] == "confirmed"
    assert capsule["finding"]["id"] == on_disk["id"]


def test_unconfirmed_finding_does_not_open_hunt_gate(tmp_path):
    """A probe that runs but returns non-2xx leaves the finding a candidate, so
    the HUNT gate stays closed and no capsule is minted."""
    run_dir = _seed_run(tmp_path, HttpResponse(status=410, headers={}, body="gone"))

    on_disk = json.loads(next((run_dir / "findings").glob("*.json")).read_text())
    assert on_disk["status"] == "candidate"
    assert runner._findings_validated(run_dir / "findings") is False
    assert not (run_dir / "capsules").exists()
