"""drag0n G2 triage overlay — analyst dispositions in a SIDECAR DB.

The engine's findings DB stays read-only to the web UI (G1's invariant). A human's
disposition of a finding is TRIAGE, never PROOF: it is stored here, keyed on the
finding's stable ``id``, and it NEVER changes a finding's engine status/tier. There
is deliberately no disposition that promotes a candidate to "validated" — that word
is reserved for reproducible machine proof. A human agreeing with a candidate
leaves it a candidate (human-confirmed).

A fresh sqlite connection is opened per operation (like the read-only dashboard),
so the store is safe to use from the server's worker threads.
"""
from __future__ import annotations

import sqlite3
import time
from typing import Optional

# Analyst dispositions. NONE of these is "validated".
DISPOSITIONS = ("unreviewed", "confirmed", "dismissed", "needs-info")
DEFAULT_DISPOSITION = "unreviewed"

# How each disposition reads in the UI, beside (never replacing) the engine tier.
DISPOSITION_LABEL = {
    "unreviewed": "unreviewed",
    "confirmed": "human-confirmed",            # still candidate by proof, if it was
    "dismissed": "dismissed (false-positive / accepted-risk)",
    "needs-info": "needs more info",
}


class TriageStore:
    """Read-write sidecar store for analyst dispositions.

    Kept in its own file so the browser never writes the operator's findings DB.
    """

    def __init__(self, path: str = "drag0n_triage.db"):
        self.path = str(path)
        self._init_schema()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path)
        c.row_factory = sqlite3.Row
        return c

    def _init_schema(self) -> None:
        c = self._conn()
        try:
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS triage (
                    finding_id   TEXT PRIMARY KEY,
                    disposition  TEXT NOT NULL,
                    note         TEXT,
                    analyst      TEXT,
                    decided_at   REAL NOT NULL
                )
                """
            )
            c.commit()
        finally:
            c.close()

    def set(self, finding_id: str, disposition: str, *, note: str = "",
            analyst: str = "") -> dict:
        """Record a disposition. Raises ValueError on an unknown disposition or an
        empty finding_id — the disposition vocabulary is closed on purpose, so a
        stray value can never sneak in a status the UI would mis-render."""
        if not finding_id:
            raise ValueError("finding_id required")
        if disposition not in DISPOSITIONS:
            raise ValueError(
                f"unknown disposition {disposition!r}; expected one of {DISPOSITIONS}")
        c = self._conn()
        try:
            c.execute(
                "INSERT OR REPLACE INTO triage "
                "(finding_id, disposition, note, analyst, decided_at) VALUES (?,?,?,?,?)",
                (finding_id, disposition, note or "", analyst or "", time.time()),
            )
            c.commit()
        finally:
            c.close()
        return self.get(finding_id)  # type: ignore[return-value]

    def get(self, finding_id: str) -> Optional[dict]:
        c = self._conn()
        try:
            r = c.execute("SELECT * FROM triage WHERE finding_id=?", (finding_id,)).fetchone()
        finally:
            c.close()
        return dict(r) if r else None

    def all(self) -> dict:
        """finding_id -> disposition row dict (only findings that have been triaged)."""
        c = self._conn()
        try:
            rows = c.execute("SELECT * FROM triage").fetchall()
        finally:
            c.close()
        return {r["finding_id"]: dict(r) for r in rows}

    def counts(self) -> dict:
        """disposition -> count, zero-filled for every known disposition."""
        out = {d: 0 for d in DISPOSITIONS}
        c = self._conn()
        try:
            rows = c.execute(
                "SELECT disposition, COUNT(*) AS c FROM triage GROUP BY disposition").fetchall()
        finally:
            c.close()
        for r in rows:
            if r["disposition"] in out:
                out[r["disposition"]] = r["c"]
        return out
