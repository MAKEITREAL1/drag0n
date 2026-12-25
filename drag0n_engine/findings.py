"""The Finding schema and its store (unified with cyber-ops runner).

Every tool drag0n drives — a CLI adapter or an MCP server — must turn its
output into Finding objects. That single shape is what lets drag0n
de-duplicate, verify, and report findings from very different tools in one
place. Nothing reaches a report without an `evidence` receipt.

The Finding model is shared with the cyber-ops runner (findings/*.json + ledger).
The runner's finding schema (schemas/finding.schema.json) is canonical.

Status mapping (drag0n -> runner):
  - "potential" -> "candidate"  (initial state after adapter)
  - "exploited" -> "validated"  (verified with PoC + evidence)
  - "false_positive" -> "killed" (proven false)
  - "downgraded" -> "downgraded" (severity reduced)
  - "chain_required" -> "chain_required" (needs chaining)

INVARIANT: a finding is "validated" ONLY with a named proof (poc + >=1 evidence);
an LLM assertion is never a validated verdict.
"""

from __future__ import annotations

import json
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal, Optional

# Runner severity includes "informational" and "none"
Severity = Literal["critical", "high", "medium", "low", "informational", "none"]
# Runner status enum is canonical
Status = Literal["candidate", "validated", "killed", "downgraded", "chain_required"]


def _require_validated_proof(finding_id: str, evidence: dict) -> None:
    """Enforce the core invariant: a 'validated' finding MUST carry a named proof
    -- a non-empty ``poc`` string AND an ``evidence_ids`` LIST with at least one
    non-empty string id.

    Type-strict on purpose: a bare-string ``evidence_ids`` would iterate as
    characters (so "ev-1" would wrongly satisfy an ``any(...)`` over it) and a
    non-string id has no real audit referent, so both are refused HERE rather
    than leaning on downstream schema validation to catch them. An LLM assertion
    is never a validated verdict -- only a real, pointed-at proof is.
    """
    poc = evidence.get("poc", "")
    if not isinstance(poc, str) or not poc.strip():
        raise ValueError(
            f"Finding {finding_id} status='validated' requires a non-empty 'poc' "
            f"string (whitespace-only not allowed)"
        )
    evidence_ids = evidence.get("evidence_ids", [])
    if not isinstance(evidence_ids, list) or not any(
        isinstance(eid, str) and eid.strip() for eid in evidence_ids
    ):
        raise ValueError(
            f"Finding {finding_id} status='validated' requires 'evidence_ids' to be "
            f"a list with at least one non-empty string id"
        )


@dataclass
class Finding:
    """Unified finding model shared with cyber-ops runner."""
    title: str
    target: str
    source_tool: str
    # The receipt. Without this, a finding is just a model's opinion.
    # Runner expects evidence as array of evidence IDs (audit.jsonl IDs).
    # Adapters should populate with {"type": "...", ...} and the store
    # will convert to runner format.
    evidence: dict[str, Any]
    cwe: Optional[str] = None
    severity: Severity = "informational"
    confidence: float = 0.0           # 0.0 - 1.0
    status: Status = "candidate"
    verified_by: Optional[str] = None  # set once L4 adjudicates it
    remediation: Optional[str] = None
    # Longer free-text explanation. Thin for deterministic tools (nuclei/semgrep),
    # the main home for an LLM tool's reasoning (vulnhuntr, Phase 2b).
    description: Optional[str] = None
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: float = field(default_factory=time.time)
    run_id: str | None = None  # engagement run id; set by scan command

    def __post_init__(self) -> None:
        # Enforce invariant: "validated" requires a named proof (poc + evidence_ids).
        if self.status == "validated":
            _require_validated_proof(self.id, self.evidence)

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)

    def to_runner_dict(self) -> dict:
        """Convert to runner's finding format (findings/*.json)."""
        # Runner expects evidence as array of evidence IDs (audit.jsonl IDs)
        # Adapter stores full evidence in dict; we extract REAL IDs from evidence
        evidence_ids = self.evidence.get("evidence_ids", [])
        # DO NOT fabricate placeholder evidence IDs - they must exist in audit.jsonl
        # If no evidence_ids, leave empty (will fail schema validation for validated findings)
        
        # Map drag0n severity "info" -> runner "informational"
        severity = self.severity
        if severity == "info":
            severity = "informational"
        
        # validation_mode: only set when human explicitly validates (GATE 2)
        # LLM verification (verified_by set) is L4 triage, NOT human validation
        validation_mode = self.evidence.get("validation_mode")  # Only set by human GATE 2
        
        return {
            "id": self.id,  # Keep lowercase to match schema pattern ^[A-Fa-f0-9]{12}$
            "title": self.title,
            "status": self.status,
            "severity": severity,
            "class": self.evidence.get("class", "unknown"),
            "evidence": evidence_ids,
            "description": self.description or self.title,
            "poc": self.evidence.get("poc", ""),
            "killed_reason": self.evidence.get("killed_reason", ""),
            "qa_status": "pending",
            "confidence": self.confidence,
            "validation_mode": validation_mode,
            "target": self.target,
            "source_tool": self.source_tool,
            "cwe": self.cwe,
            "verified_by": self.verified_by,
            "remediation": self.remediation,
            "created_at": self.created_at,
            "run_id": self.run_id,
            # Full adapter evidence (file/line/rule/type/snippet/cwes/references/
            # cvss) carried for report rendering. The runner uses the evidence-ID
            # array + poc; this lets a report built from findings/*.json keep
            # file:line (B1), rule grouping (B3) and config/hardening class (B2).
            "report_evidence": self.evidence,
        }

    @classmethod
    def from_runner_dict(cls, data: dict) -> "Finding":
        """Create Finding from runner's finding format."""
        return cls(
            id=data.get("id", "").lower(),
            title=data.get("title", ""),
            target=data.get("target", ""),
            source_tool=data.get("source_tool", ""),
            # Restore the adapter's full evidence (file/line/rule/type/…) when it
            # was carried in report_evidence, then overlay the canonical runner
            # fields (evidence-ID array, poc, …). Old findings without
            # report_evidence degrade gracefully to the runner fields only.
            evidence={
                **(rep if isinstance((rep := data.get("report_evidence")), dict) else {}),
                "evidence_ids": data.get("evidence", []),
                "poc": data.get("poc", ""),
                "killed_reason": data.get("killed_reason", ""),
                "class": data.get("class", "unknown"),
            },
            cwe=data.get("cwe"),
            severity=data.get("severity", "informational"),
            confidence=data.get("confidence", 0.0),
            status=data.get("status", "candidate"),
            verified_by=data.get("verified_by"),
            remediation=data.get("remediation"),
            description=data.get("description"),
            created_at=data.get("created_at", time.time()),
            run_id=data.get("run_id"),
        )


class FindingStore:
    """Thin writer to runner's finding store (findings/*.json + ledger).
    
    Does NOT use SQLite anymore — writes JSON files directly to the run directory
    so the runner can pick them up. The SQLite backend is kept for backward
    compatibility but the primary path is the runner's JSON store.
    """

    def __init__(self, db_path: str | Path = "drag0n_run.db", run_dir: str | Path | None = None):
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        # Runner's run directory for JSON findings
        self.run_dir = Path(run_dir) if run_dir else None

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                id           TEXT PRIMARY KEY,
                title        TEXT NOT NULL,
                target       TEXT NOT NULL,
                source_tool  TEXT NOT NULL,
                cwe          TEXT,
                severity     TEXT NOT NULL,
                confidence   REAL NOT NULL,
                status       TEXT NOT NULL,
                verified_by  TEXT,
                remediation  TEXT,
                description  TEXT,
                evidence     TEXT NOT NULL,
                created_at   REAL NOT NULL,
                run_id       TEXT
            )
            """
        )
        # Add run_id column if it doesn't exist (migration for existing DBs)
        cols = {row[1] for row in self._conn.execute("PRAGMA table_info(findings)")}
        if "run_id" not in cols:
            self._conn.execute("ALTER TABLE findings ADD COLUMN run_id TEXT")
        self._conn.commit()

    def add(self, f: Finding) -> None:
        # Enforce invariant: "validated" requires a named proof (poc + evidence_ids).
        if f.status == "validated":
            _require_validated_proof(f.id, f.evidence)
        
        # Write to SQLite (backward compat)
        self._conn.execute(
            """
            INSERT OR REPLACE INTO findings
              (id, title, target, source_tool, cwe, severity, confidence,
               status, verified_by, remediation, description, evidence,
               created_at, run_id)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                f.id, f.title, f.target, f.source_tool, f.cwe, f.severity,
                f.confidence, f.status, f.verified_by, f.remediation,
                f.description,
                json.dumps(f.evidence, ensure_ascii=False), f.created_at,
                f.run_id,
            ),
        )
        self._conn.commit()

        # Write to runner's JSON store if run_dir is set
        if self.run_dir:
            self._write_runner_finding(f)

    def _write_runner_finding(self, f: Finding) -> None:
        """Write finding to runner's findings/ directory as JSON."""
        findings_dir = self.run_dir / "findings"
        findings_dir.mkdir(parents=True, exist_ok=True)
        runner_data = f.to_runner_dict()
        out_path = findings_dir / f"{f.id.upper()}.json"
        out_path.write_text(json.dumps(runner_data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def all(self) -> list[Finding]:
        rows = self._conn.execute(
            "SELECT * FROM findings ORDER BY created_at"
        ).fetchall()
        out: list[Finding] = []
        for r in rows:
            d = dict(r)
            d["evidence"] = json.loads(d["evidence"])
            out.append(Finding(**d))
        return out

    def count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]

    def run_summary(self) -> list[dict]:
        """Per-run tallies for run management (newest first). The store is cumulative
        — every scan appends and nothing is auto-removed — so this is how an operator
        sees what has piled up and decides what to prune."""
        rows = self._conn.execute(
            """
            SELECT COALESCE(run_id, '(unnamed)') AS run_id,
                   COUNT(*) AS total,
                   SUM(CASE WHEN status='validated' THEN 1 ELSE 0 END) AS validated,
                   SUM(CASE WHEN status!='validated' THEN 1 ELSE 0 END) AS other,
                   MAX(created_at) AS last_at
            FROM findings GROUP BY COALESCE(run_id, '(unnamed)')
            ORDER BY last_at DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def delete_run(self, run_id: str) -> int:
        """Delete all findings for one run_id. Returns the number removed.
        '(unnamed)' targets rows whose run_id is NULL."""
        if run_id == "(unnamed)":
            cur = self._conn.execute("DELETE FROM findings WHERE run_id IS NULL")
        else:
            cur = self._conn.execute("DELETE FROM findings WHERE run_id = ?", (run_id,))
        self._conn.commit()
        return cur.rowcount

    def purge_all(self) -> int:
        """Delete every finding in the store. Returns the number removed."""
        n = self.count()
        self._conn.execute("DELETE FROM findings")
        self._conn.commit()
        return n

    def close(self) -> None:
        self._conn.close()