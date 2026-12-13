"""Ledger + evidence wiring — connect adapter findings to the runner's run dir.

Two jobs, both of which the merge was missing (U1):

1. **Evidence IDs.** The scope_proxy logs every request it allows or denies to
   ``runs/<run_id>/audit.jsonl`` with a unique ``evidence_id`` (and echoes it on
   the response as ``X-CyberOps-Evidence``). A finding's claim is only checkable
   if it points at the real request that produced it. ``link_evidence`` reads the
   audit log and stamps each finding with the evidence IDs of the allowed
   requests to that finding's host, so ``to_runner_dict()`` no longer serializes
   an empty ``evidence`` array.

2. **Ledger endpoints.** The runner's RECON gate and the dual-graph both read
   ``runs/<run_id>/ledger.json`` (dict sections keyed by item). Adapters that
   discover live URLs must record them there. ``update_ledger_endpoints`` merges
   discovered endpoints into that file so the runner sees them and coverage works.

Both functions are deterministic, read/write only inside the run directory, and
never invent an evidence ID that is not actually in audit.jsonl.
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from .findings import Finding


def _host_of(target: str) -> str:
    """Bare lowercase host from a URL or host[:port]; '' if unparseable."""
    t = (target or "").strip()
    if not t:
        return ""
    if "://" in t:
        return (urlparse(t).hostname or "").lower()
    return t.split("/")[0].split(":")[0].lower()


def read_audit(run_dir: str | Path) -> list[dict]:
    """Return parsed audit.jsonl entries for this run (empty if none)."""
    audit = Path(run_dir) / "audit.jsonl"
    if not audit.exists():
        return []
    out: list[dict] = []
    for line in audit.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def evidence_ids_for_host(
    run_dir: str | Path, host: str, decision: str | None = "allow"
) -> list[str]:
    """Evidence IDs from audit.jsonl for ``host`` (optionally filtered by decision).

    ``decision`` is "allow" (default), "deny", or None for any. Host match is
    exact on the bare hostname the proxy logged. Order preserved, de-duplicated.
    """
    host = (host or "").lower().split(":")[0]
    ids: list[str] = []
    seen: set[str] = set()
    for e in read_audit(run_dir):
        if e.get("host", "").lower().split(":")[0] != host:
            continue
        if decision is not None and e.get("scope_check") != decision:
            continue
        eid = e.get("evidence_id")
        if eid and eid not in seen:
            seen.add(eid)
            ids.append(eid)
    return ids


def link_evidence(run_dir: str | Path, findings: list[Finding]) -> int:
    """Stamp each finding with the real allow-evidence IDs for its host.

    Mutates ``finding.evidence['evidence_ids']`` in place (merging, never
    overwriting IDs an adapter already attached). Returns how many findings got
    at least one evidence ID. Findings whose host produced no audit entry are
    left as-is (honest: no fabricated IDs).
    """
    linked = 0
    for f in findings:
        host = _host_of(f.target)
        if not host:
            continue
        ids = evidence_ids_for_host(run_dir, host, decision="allow")
        if not ids:
            continue
        existing = list(f.evidence.get("evidence_ids", []) or [])
        merged = existing + [i for i in ids if i not in existing]
        f.evidence["evidence_ids"] = merged
        linked += 1
    return linked


def update_ledger_endpoints(run_dir: str | Path, findings: list[Finding]) -> int:
    """Merge discovered endpoints into runs/<id>/ledger.json. Returns new count.

    The runner's ledger is ``{"domain", "endpoints": {}, "params": {},
    "secrets": {}, "sinks": {}}`` with dict sections keyed by the item. We add
    each finding's URL to ``endpoints`` (idempotent — re-running does not
    duplicate). This is what lets the RECON gate pass and the dual-graph import
    the assets.
    """
    led_path = Path(run_dir) / "ledger.json"
    if led_path.exists():
        try:
            led = json.loads(led_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            led = {}
    else:
        led = {}
    led.setdefault("endpoints", {})
    led.setdefault("params", {})
    led.setdefault("secrets", {})
    led.setdefault("sinks", {})

    added = 0
    for f in findings:
        url = f.target
        if not url or "://" not in url:
            # Only record things that look like reachable endpoints.
            continue
        if url not in led["endpoints"]:
            led["endpoints"][url] = {
                "category": f.source_tool,
                "status": f.evidence.get("status_code"),
            }
            added += 1

    led_path.write_text(
        json.dumps(led, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return added


def wire_findings(run_dir: str | Path, findings: list[Finding]) -> dict:
    """Convenience: link evidence IDs and update the ledger in one call.

    Returns {"linked": n, "endpoints_added": m} for logging. Call this after an
    adapter returns, once the proxy has flushed its audit entries.
    """
    linked = link_evidence(run_dir, findings)
    added = update_ledger_endpoints(run_dir, findings)
    return {"linked": linked, "endpoints_added": added}
