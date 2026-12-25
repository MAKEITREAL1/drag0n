"""drag0n web UI (G1) — a local, offline-first, READ-ONLY dashboard over the run
store. Opens drag0n_run.db read-only (no writes, no schema migration) and renders
runs + findings with the validated/candidate/abstain tiers. All finding text is
HTML-escaped (it is untrusted scanner output), and secret values are never shown.

G1 is read-only by design. Scan launching, the live scope-proxy audit stream, and
HITL approvals are G2 — they wire onto drag0n's existing scope proxy and exploit
broker, behind the same HITL discipline, never an auto-approve.
"""
from .app import create_app

__all__ = ["create_app"]
