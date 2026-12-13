"""Phase 4a: finding-driven non-destructive exploit confirmation.

Hermetic tests — no real network or LLM. Uses mocked executors and scoped
configs to exercise the confirmation path through broker -> executor.
"""

from __future__ import annotations

import json

import pytest

from pathlib import Path

from drag0n_engine.exploit.audit import AuditLog
from drag0n_engine.exploit.capsule import is_replayable, verify_capsule_integrity
from drag0n_engine.exploit.confirmation import ConfirmationResult, confirm_findings
from drag0n_engine.exploit.executor import HttpResponse
from drag0n_engine.findings import Finding, FindingStore
from drag0n_engine.router import Router
from drag0n_engine.scope import Scope, ExploitationConfig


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
  allow_state_changing: true
  approved_state_changing_actions: []
  max_requests: 500
  max_duration_seconds: 600
  max_turns: 20
  spend_cap_usd: 10.0
"""

_EXP_OFF = """exploitation:
  allow_exploitation: false
  authorized_by: ""
  allow_state_changing: false
  approved_state_changing_actions: []
  max_requests: 500
  max_duration_seconds: 600
  max_turns: 20
  spend_cap_usd: 10.0
"""


def _load_scope(tmp_path, exploitation_body=""):
    p = tmp_path / "scope.yaml"
    p.write_text(_BASE_SCOPE + exploitation_body)
    return Scope.load(str(p))


def _config(allow_exploitation=True, authorized_by="owner — active attack ack",
            allow_state_changing=False, max_requests=500,
            approved_state_changing_actions=None):
    return ExploitationConfig(
        allow_exploitation=allow_exploitation,
        authorized_by=authorized_by,
        authorized_date="2026-12-04" if allow_exploitation else "",
        allow_state_changing=allow_state_changing,
        approved_state_changing_actions=approved_state_changing_actions or [],
        max_requests=max_requests,
        max_duration_seconds=600,
        max_turns=20,
        spend_cap_usd=10.0,
    )


class CapturingExecutor:
    """Captures (action, decision) pairs and returns canned responses."""

    def __init__(self, response: HttpResponse):
        self.calls = []
        self.response = response

    def execute(self, action, decision):
        self.calls.append((action, decision))
        return self.response


def _web_finding(title, target, source_tool="nuclei", severity="high",
                 matched_at=None, response_excerpt="200 OK",
                 request=None):
    """Build a web/http finding with evidence."""
    evidence: dict = {"type": "http"}
    if matched_at:
        evidence["matched_at"] = matched_at
    if request is not None:
        evidence["request"] = request
    if response_excerpt:
        evidence["response_excerpt"] = response_excerpt
    return Finding(
        title=title,
        target=target,
        source_tool=source_tool,
        evidence=evidence,
        severity=severity,
        confidence=0.8,
        status="candidate",
    )


def _store_with_findings(tmp_path, findings, run_id="run1"):
    store = FindingStore(str(tmp_path / "db.sqlite"))
    for f in findings:
        f.run_id = run_id
        store.add(f)
    return store


# ---------------------------------------------------------------------------
# ACTIVE mode: confirmation produces verdicts
# ---------------------------------------------------------------------------

def test_active_mode_confirms_finding(tmp_path):
    """ACTIVE mode: a seeded web finding gets a confirmed exploitation verdict."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    f = _web_finding("Reflected XSS", "http://example.invalid/",
                     matched_at="http://example.invalid/",
                     response_excerpt="<script>alert(1)</script>")
    store = _store_with_findings(tmp_path, [f])

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True)

    assert isinstance(result, ConfirmationResult)
    assert result.mode.value == "active"
    assert result.confirmed == 1
    assert result.not_confirmed == 0
    assert result.inconclusive == 0
    assert len(executor.calls) == 1  # one probe executed

    # Finding has exploitation verdict.
    updated = store.all()
    assert len(updated) == 1
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "confirmed"
    assert ex["mode"] == "active"
    assert "proof_summary" in ex
    assert "checked_at" in ex

    # Audit entry per attempt.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 1
    assert records[0]["executed"] is True
    assert records[0]["broker_decision"] == "ALLOW"

    # U2b: a confirmed probe records a structured recipe + real response status.
    assert ex["recipe"] == {"method": "GET", "url": "http://example.invalid/"}
    assert ex["response_status"] == 200

    # U2b: a confirmed finding is PROMOTED candidate -> validated, with a real
    # poc and a real evidence id that points at the exploit-audit line we wrote
    # (never fabricated). verified_by marks the machine oracle; validation_mode
    # stays unset (only a human sets that at GATE 2).
    promoted = updated[0]
    assert promoted.status == "validated"
    assert promoted.verified_by == "exploit-confirmation"
    assert promoted.evidence["poc"].strip()
    evidence_ids = promoted.evidence["evidence_ids"]
    assert evidence_ids and evidence_ids[0].startswith("exploit:")
    assert records[0]["action_id"] in evidence_ids[0]
    # The invariant actually holds: re-adding the promoted finding must not raise.
    store.add(promoted)

    # U2b: a portable proof capsule was emitted for the confirmed finding.
    assert result.capsules == [promoted.id]
    capsule_path = Path(tmp_path / "artifacts" / "capsules" / f"{promoted.id.upper()}.json")
    assert capsule_path.exists()
    capsule = json.loads(capsule_path.read_text())
    assert verify_capsule_integrity(capsule)                       # not tampered
    assert capsule["finding"]["id"] == promoted.id
    assert capsule["receipt"]["verdict"] == "confirmed"
    assert capsule["receipt"]["response_status"] == 200
    assert capsule["verification_recipe"] == {"method": "GET", "url": "http://example.invalid/"}
    assert is_replayable(capsule)                                  # read-only GET


def test_active_mode_not_confirmed(tmp_path):
    """ACTIVE mode: probe runs but returns non-2xx -> not_confirmed."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    f = _web_finding("Gone endpoint", "http://example.invalid/old",
                     matched_at="http://example.invalid/old",
                     response_excerpt="was here")
    store = _store_with_findings(tmp_path, [f])

    executor = CapturingExecutor(HttpResponse(status=410, headers={}, body="gone"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1")

    assert result.not_confirmed == 1
    assert result.confirmed == 0

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "not_confirmed"
    assert ex["mode"] == "active"


# ---------------------------------------------------------------------------
# REPORT_ONLY mode: no exploitation attempted
# ---------------------------------------------------------------------------

def test_report_only_marks_inconclusive(tmp_path):
    """REPORT_ONLY: no probe attempted; all testable findings inconclusive."""
    scope = _load_scope(tmp_path, _EXP_OFF)
    config = _config(allow_exploitation=False)

    f = _web_finding("Reflected XSS", "http://example.invalid/",
                     matched_at="http://example.invalid/")
    store = _store_with_findings(tmp_path, [f])

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=False, run_id="run1")

    assert result.mode.value == "report_only"
    assert result.inconclusive == 1
    assert result.confirmed == 0
    assert result.not_confirmed == 0
    assert len(executor.calls) == 0  # no probe executed

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert ex["mode"] == "report_only"
    assert "report-only" in ex["proof_summary"].lower()

    # No audit entries (nothing attempted).
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 0


def test_cli_flag_false_report_only_noop(tmp_path):
    """cli_flag=False → REPORT_ONLY no-op even when scope allows exploitation."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)  # scope allows it
    config = _config(allow_exploitation=True)   # config allows it
    # But cli_flag=False forces REPORT_ONLY.

    f = _web_finding("Reflected XSS", "http://example.invalid/",
                     matched_at="http://example.invalid/")
    store = _store_with_findings(tmp_path, [f])

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=False, run_id="run1")

    assert result.mode.value == "report_only"
    assert result.inconclusive == 1
    assert len(executor.calls) == 0  # nothing executed

    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 0


# ---------------------------------------------------------------------------
# State-changing blocked (defense in depth)
# ---------------------------------------------------------------------------

def test_state_changing_blocked_even_when_scope_allows(tmp_path):
    """scope allow_state_changing=True + a state_changing finding (POST/URL with
    write hints) → broker BLOCKs it, executor never called, verdict inconclusive.

    Proves forced allow_state_changing=False + classify_action defense-in-depth
    actually block state-changing actions even when scope allows them.
    """
    scope = _load_scope(tmp_path, _EXP_ACTIVE)  # allow_state_changing: true
    config = _config(allow_state_changing=True)   # config allows it too

    # Real state-changing finding: URL contains write hint "delete".
    f = Finding(
        title="Drop table users", target="http://example.invalid/api/users",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "matched_at": "http://example.invalid/api/users",
            "request": {"method": "DELETE"},
            "response_excerpt": "deleted",
        },
        severity="high", confidence=0.8, status="candidate",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True)

    # Broker blocked the state-changing action; executor never called.
    assert result.inconclusive == 1
    assert len(executor.calls) == 0

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "blocked" in ex["proof_summary"].lower() or "not permitted" in ex["proof_summary"].lower()

    # Audit records the BLOCK.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 1
    assert records[0]["broker_decision"] == "BLOCK"


# ---------------------------------------------------------------------------
# Fix 3: decision.stop halts the loop
# ---------------------------------------------------------------------------

def test_decision_stop_halts_loop(tmp_path):
    """Multiple findings + max_requests=1 -> only 1 probe runs, loop halts,
    result.stopped_reason populated."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config(max_requests=1)  # only 1 request allowed

    f1 = _web_finding("Finding one", "http://example.invalid/a",
                      matched_at="http://example.invalid/a")
    f2 = _web_finding("Finding two", "http://example.invalid/b",
                      matched_at="http://example.invalid/b")
    store = _store_with_findings(tmp_path, [f1, f2])

    call_count = [0]

    class CountingExecutor:
        def execute(self, action, decision):
            call_count[0] += 1
            return HttpResponse(status=200, headers={}, body="ok")

    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=CountingExecutor(), cli_flag=True,
                              run_id="run1")

    # Only 1 probe ran; loop halted on max_requests.
    assert call_count[0] == 1, f"Expected 1 probe, got {call_count[0]}"
    assert result.stopped_reason is not None
    assert "max_requests" in result.stopped_reason

    # Exactly 1 confirmed finding.
    updated = store.all()
    verdicts = {f.title: f.evidence["exploitation"]["verdict"]
                for f in updated if "exploitation" in f.evidence}
    assert len(verdicts) == 1, verdicts

    # Audit records the ALLOW + stop BLOCK.
    records = AuditLog(tmp_path / "artifacts").records()
    allows = [r for r in records if r["broker_decision"] == "ALLOW"]
    blocks = [r for r in records if r["broker_decision"] == "BLOCK"]
    assert len(allows) == 1
    assert len(blocks) == 1
    assert "max_requests" in blocks[0]["broker_reason"]
    assert records[0]["broker_decision"] == "ALLOW"
    assert records[0]["executed"] is True


# ---------------------------------------------------------------------------
# dry-run: zero probes executed
# ---------------------------------------------------------------------------

def test_dry_run_executes_zero_probes(tmp_path):
    """--dry-run: broker decides, audits (dry_run=True, executed=False),
    executor NEVER called, findings marked inconclusive ("dry-run")."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    f = _web_finding("Reflected XSS", "http://example.invalid/",
                     matched_at="http://example.invalid/")
    store = _store_with_findings(tmp_path, [f])

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, dry_run=True,
                              run_id="run1")

    assert result.inconclusive == 1
    assert result.confirmed == 0
    assert result.not_confirmed == 0
    assert len(executor.calls) == 0  # executor NEVER called in dry_run

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "dry-run" in ex["proof_summary"].lower()

    # Audit records dry_run=True, executed=False.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 1
    assert records[0]["dry_run"] is True
    assert records[0]["executed"] is False


# ---------------------------------------------------------------------------
# Timeout / transport error = inconclusive
# ---------------------------------------------------------------------------

def test_timeout_records_inconclusive(tmp_path):
    """Executor returns status=0 (transport error) -> inconclusive, not
    not_confirmed, and not marked as executed success."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    f = _web_finding("Slow endpoint", "http://example.invalid/slow",
                     matched_at="http://example.invalid/slow")
    store = _store_with_findings(tmp_path, [f])

    class ErrorExecutor:
        def execute(self, action, decision):
            return HttpResponse(status=0, body="<drag0n executor error: ReadTimeout: ...>",
                                headers={})

    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=ErrorExecutor(),
                              cli_flag=True, run_id="run1")

    assert result.inconclusive == 1
    assert result.confirmed == 0
    assert result.not_confirmed == 0

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "ReadTimeout" in ex["proof_summary"] or "timeout" in ex["proof_summary"].lower()

    # Audit records it as executed (the probe was attempted) but status=0.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 1
    assert records[0]["response_status"] == 0


# ---------------------------------------------------------------------------
# Multiple findings
# ---------------------------------------------------------------------------

def test_multiple_findings_each_get_verdict(tmp_path):
    """Each web finding gets its own exploitation verdict."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    f1 = _web_finding("Finding one", "http://example.invalid/a",
                      matched_at="http://example.invalid/a")
    f2 = _web_finding("Finding two", "http://example.invalid/b",
                      matched_at="http://example.invalid/b")
    store = _store_with_findings(tmp_path, [f1, f2])

    responses = [HttpResponse(status=200, headers={}, body="ok"),
                 HttpResponse(status=404, headers={}, body="not found")]
    call_count = [0]

    class MultiExecutor:
        def execute(self, action, decision):
            resp = responses[call_count[0]]
            call_count[0] += 1
            return resp

    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=MultiExecutor(), cli_flag=True, run_id="run1")

    assert result.confirmed == 1
    assert result.not_confirmed == 1
    assert result.inconclusive == 0

    updated = {f.title: f.evidence["exploitation"]["verdict"]
               for f in store.all()}
    assert updated["Finding one"] == "confirmed"
    assert updated["Finding two"] == "not_confirmed"


# ---------------------------------------------------------------------------
# Non-web findings are skipped
# ---------------------------------------------------------------------------

def test_non_web_findings_skipped(tmp_path):
    """Non-http findings (code, container) are not confirmed."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    code_finding = Finding(
        title="eval usage", target="app.py",
        source_tool="semgrep",
        evidence={"type": "code", "file": "app.py", "line": 1,
                  "snippet": "x = eval(input())"},
        severity="high", confidence=0.8, status="candidate",
    )
    code_finding.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(code_finding)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True)

    assert result.confirmed == 0
    assert result.not_confirmed == 0
    assert result.inconclusive == 0
    assert len(executor.calls) == 0

    updated = store.all()
    assert "exploitation" not in updated[0].evidence


# ---------------------------------------------------------------------------
# Out-of-scope end-to-end
# ---------------------------------------------------------------------------

def test_out_of_scope_end_to_end(tmp_path):
    """Out-of-scope finding end-to-end: broker BLOCK, zero executor calls."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    # Finding whose matched_at is out of scope.
    f = _web_finding("Out of scope", "http://evil.example/",
                     matched_at="http://evil.example/")
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True)

    assert result.inconclusive == 1
    assert len(executor.calls) == 0  # nothing executed for out-of-scope

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "out of scope" in ex["proof_summary"].lower()

    # Audit records the BLOCK.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 1
    assert records[0]["broker_decision"] == "BLOCK"


# ---------------------------------------------------------------------------
# Redaction of secrets in proof summary
# ---------------------------------------------------------------------------

def test_redacts_secret_in_proof_summary(tmp_path):
    """A secret in the probe URL is redacted in proof_summary and audit."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config()

    f = _web_finding("Token endpoint", "http://example.invalid/",
                     matched_at="http://example.invalid/api?token=secret123",
                     response_excerpt="ok")
    store = _store_with_findings(tmp_path, [f])

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True)

    assert result.confirmed == 1

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    # The secret token should be redacted, not in plaintext.
    assert "secret123" not in ex["proof_summary"]
    assert "$SECRET_" in ex["proof_summary"]

    # Audit reason also redacted.
    records = AuditLog(tmp_path / "artifacts").records()
    assert "secret123" not in records[0]["reason"]


# ---------------------------------------------------------------------------
# XSS in exploitation fields (HTML escaping)
# ---------------------------------------------------------------------------

def test_xss_in_exploitation_fields_escaped(tmp_path):
    """<script> in exploitation verdict/mode/proof_summary is escaped in HTML."""
    store = FindingStore(str(tmp_path / "run.db"))

    f = Finding(
        title="XSS finding", target="http://example.com/",
        source_tool="nuclei",
        evidence={
            "type": "http",
            "request": {"method": "GET", "url": "http://example.com/"},
            "exploitation": {
                "verdict": "<script>alert('confirmed')</script>",
                "mode": "<script>alert('active')</script>",
                "proof_summary": "<script>alert('GET / -> 200')</script>",
                "checked_at": "2026-12-07T12:00:00+00:00",
            },
        },
        severity="high", confidence=0.8, status="candidate", run_id="run1",
    )
    store.add(f)

    scope = Scope(
        engagement="test", authorized_by="tester",
        domains=["example.com"], ip_ranges=["127.0.0.1/32"],
    )

    from drag0n_engine.report.html import build_html
    html_doc = build_html("run1", store, scope)

    # No executable raw <script> in exploitation fields.
    assert "<script>alert('confirmed')</script>" not in html_doc
    assert "<script>alert('active')</script>" not in html_doc
    assert "<script>alert('GET / -> 200')</script>" not in html_doc
    # Escaped forms present.
    assert "&lt;script&gt;alert(&#x27;confirmed&#x27;)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(&#x27;active&#x27;)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(&#x27;GET / -&gt; 200&#x27;)&lt;/script&gt;" in html_doc

    assert "&lt;script&gt;alert(&#x27;confirmed&#x27;)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(&#x27;active&#x27;)&lt;/script&gt;" in html_doc
    assert "&lt;script&gt;alert(&#x27;GET / -&gt; 200&#x27;)&lt;/script&gt;" in html_doc

    store.close()


# ---------------------------------------------------------------------------
# Phase 4b: gated state-changing confirmation
# ---------------------------------------------------------------------------

def _state_changing_finding(title, target, method="POST",
                            matched_at=None):
    """Build a web finding whose evidence indicates a state-changing operation."""
    evidence = {"type": "http"}
    if method:
        evidence["request"] = {"method": method}
    if matched_at:
        evidence["matched_at"] = matched_at
    return Finding(
        title=title,
        target=target,
        source_tool="nuclei",
        evidence=evidence,
        severity="high", confidence=0.8, status="candidate",
    )


def test_hitl_approve_executes_state_changing_once(tmp_path):
    """HITL APPROVE + ACTIVE + allow_state_changing=true + non-destructive
    state-changing action -> executed once, verdict confirmed."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)  # allow_state_changing: true
    config = _config(allow_state_changing=True, approved_state_changing_actions=["confirm_state_changing"])

    f = _state_changing_finding(
        "Admin create user", "http://example.invalid/api/users",
        method="POST", matched_at="http://example.invalid/api/users",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True,
                              confirm_fn=lambda prompt: True)  # HITL approves

    # Executor called for the state-changing probe (POST).
    sc_calls = [(a, d) for a, d in executor.calls if a.method == "POST"]
    assert len(sc_calls) == 1, executor.calls
    action, decision = sc_calls[0]
    assert action.method == "POST"
    assert decision.allow is True

    # Finding has confirmed verdict.
    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "confirmed"
    assert ex["mode"] == "active"
    assert ex.get("state_changing") is True
    assert "human-approved" in ex["proof_summary"]

    # Audit records the ALLOW + execute.
    records = AuditLog(tmp_path / "artifacts").records()
    allows = [r for r in records if r["broker_decision"] == "ALLOW"]
    assert len(allows) >= 1
    assert any(r["executed"] is True for r in allows)
    # authorized_by is recorded on the approve+execute audit record.
    approved_records = [r for r in records if r.get("executed") is True]
    assert len(approved_records) >= 1
    assert "authorized_by" in approved_records[0]["reason"]
    assert approved_records[0]["timestamp"]  # non-empty timestamp


def test_hitl_deny_not_executed(tmp_path):
    """HITL DENY (confirm_fn -> False) -> NOT executed, verdict inconclusive."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config(allow_state_changing=True)

    f = _state_changing_finding(
        "Admin delete user", "http://example.invalid/api/users/delete",
        method="DELETE", matched_at="http://example.invalid/api/users/delete",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True,
                              confirm_fn=lambda prompt: False)  # HITL denies

    # State-changing probe path: read-only probe is NOT run (we go straight to SC probe).
    sc_calls = [(a, d) for a, d in executor.calls if a.method == "POST"]
    assert len(sc_calls) == 0, executor.calls
    read_calls = [(a, d) for a, d in executor.calls if a.method == "GET"]
    assert len(read_calls) == 0  # state-changing probe replaces read-only probe

    # Finding has inconclusive verdict.
    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert ex["mode"] == "active"
    assert "not approved" in ex["proof_summary"].lower()

    # authorized_by is recorded on the deny audit record; non-empty timestamp.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) >= 1
    assert "authorized_by" in records[0]["reason"]
    assert records[0]["timestamp"]


def test_non_interactive_auto_denies_state_changing(tmp_path):
    """NON-INTERACTIVE (no confirm_fn) -> auto-deny, NOT executed."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config(allow_state_changing=True, approved_state_changing_actions=["confirm_state_changing"])

    f = _state_changing_finding(
        "Admin create user", "http://example.invalid/api/users",
        method="POST", matched_at="http://example.invalid/api/users",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True,
                              confirm_fn=None)  # no confirm_fn = non-interactive

    # State-changing probe path: read-only probe is NOT run (we go straight to SC probe).
    sc_calls = [(a, d) for a, d in executor.calls if a.method == "POST"]
    assert len(sc_calls) == 0, executor.calls
    read_calls = [(a, d) for a, d in executor.calls if a.method == "GET"]
    assert len(read_calls) == 0  # state-changing probe replaces read-only probe

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "not approved" in ex["proof_summary"].lower()


def test_destructive_blocked_even_with_approval(tmp_path):
    """DESTRUCTIVE action (DELETE / "drop" keyword) with approval +
    allow_state_changing=true -> still broker-BLOCKED, NOT executed."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config(allow_state_changing=True)

    f = _state_changing_finding(
        "Drop table users", "http://example.invalid/api/users",
        method="POST", matched_at="http://example.invalid/api/users",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True,
                              confirm_fn=lambda prompt: True)  # would approve but...

    # Destructive denylist blocks regardless of approval.
    assert len(executor.calls) == 0

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "blocked" in ex["proof_summary"].lower() or "not permitted" in ex["proof_summary"].lower()

    # Audit records the BLOCK.
    records = AuditLog(tmp_path / "artifacts").records()
    assert len(records) == 1
    assert records[0]["broker_decision"] == "BLOCK"


def test_allow_state_changing_false_blocks_state_changing(tmp_path):
    """allow_state_changing=false (scope opt-in missing) -> state-changing NOT
    executed even with approval (4a behavior preserved)."""
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config(allow_state_changing=False)  # scope opt-in missing

    f = _state_changing_finding(
        "Admin create user", "http://example.invalid/api/users",
        method="POST", matched_at="http://example.invalid/api/users",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=True,
                              confirm_fn=lambda prompt: True)

    # Broker blocks state-changing because allow_state_changing=False.
    # read-only probe does NOT run (we mark inconclusive immediately).
    sc_calls = [(a, d) for a, d in executor.calls if a.method == "POST"]
    assert len(sc_calls) == 0, executor.calls
    read_calls = [(a, d) for a, d in executor.calls if a.method == "GET"]
    assert len(read_calls) == 0  # state-changing needed but not allowed -> no probe runs

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "not permitted" in ex["proof_summary"].lower() or "not permitted" in ex["proof_summary"].lower()


def test_interlock_report_only_nothing_executed(tmp_path):
    """Interlock REPORT_ONLY -> nothing executed, all inconclusive."""
    scope = _load_scope(tmp_path, _EXP_OFF)  # allow_exploitation: false
    config = _config(allow_exploitation=False, allow_state_changing=True)

    f = _state_changing_finding(
        "Admin create user", "http://example.invalid/api/users",
        method="POST", matched_at="http://example.invalid/api/users",
    )
    f.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=False, run_id="run1",
                              confirm_state_changing=True,
                              confirm_fn=lambda prompt: True)

    # Mode is REPORT_ONLY; nothing executed.
    assert result.mode.value == "report_only"
    assert len(executor.calls) == 0

    updated = store.all()
    ex = updated[0].evidence["exploitation"]
    assert ex["verdict"] == "inconclusive"
    assert "report-only" in ex["proof_summary"].lower()


def test_plain_exploit_stays_readonly(tmp_path):
    """plain --exploit (confirm_state_changing=False) executes ZERO state-changing
    probes even with allow_state_changing=True and confirm_fn always approving.

    A state_changing-classified finding (title contains write hint "create") is
    broker-BLOCKED with 0 executions; a plain read-only finding still runs via GET.
    """
    scope = _load_scope(tmp_path, _EXP_ACTIVE)
    config = _config(allow_state_changing=True)

    # State_changing-classified finding: title has write hint "create".
    f_sc = _state_changing_finding(
        "Admin create user", "http://example.invalid/api/users",
        method="POST", matched_at="http://example.invalid/api/users",
    )
    f_sc.run_id = "run1"
    # Plain read-only finding: no write hints.
    f_ro = _web_finding("Reflected XSS", "http://example.invalid/xss",
                        matched_at="http://example.invalid/xss")
    f_ro.run_id = "run1"
    store = FindingStore(str(tmp_path / "db.sqlite"))
    store.add(f_sc)
    store.add(f_ro)

    executor = CapturingExecutor(HttpResponse(status=200, headers={}, body="ok"))
    result = confirm_findings(store, scope, config,
                              artifacts_dir=str(tmp_path / "artifacts"),
                              executor=executor, cli_flag=True, run_id="run1",
                              confirm_state_changing=False,
                              confirm_fn=lambda prompt: True)

    # Plain --exploit: state-changing probe never executed.
    sc_calls = [(a, d) for a, d in executor.calls if a.method == "POST"]
    assert len(sc_calls) == 0, executor.calls
    # The state_changing-classified finding is broker-BLOCKED (0 executions);
    # the plain read-only finding still runs via GET (1 execution).
    read_calls = [(a, d) for a, d in executor.calls if a.method == "GET"]
    assert len(read_calls) == 1, executor.calls

    updated = {f.title: f.evidence.get("exploitation", {}) for f in store.all()}
    # State_changing finding: inconclusive, broker-blocked (read-only path refused it).
    sc_ex = updated["Admin create user"]
    assert sc_ex.get("verdict") == "inconclusive"
    # Plain read-only finding: confirmed via GET.
    ro_ex = updated["Reflected XSS"]
    assert ro_ex.get("verdict") == "confirmed"
    assert ro_ex.get("state_changing") is not True
    assert "human-approved" not in ro_ex.get("proof_summary", "")

    # Audit: 1 BLOCK (state_changing) + 1 ALLOW+execute (read-only).
    records = AuditLog(tmp_path / "artifacts").records()
    blocks = [r for r in records if r["broker_decision"] == "BLOCK"]
    allows = [r for r in records if r["broker_decision"] == "ALLOW"]
    assert len(blocks) == 1
    assert len(allows) == 1
    assert allows[0]["executed"] is True
