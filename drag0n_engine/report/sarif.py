"""SARIF 2.1.0 export.

SARIF is the lingua franca for security findings: GitHub code scanning, VS Code,
and most CI gates ingest it. Emitting it lets any pipeline consume drag0n's
output directly.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Optional

from .. import __version__
from ..findings import Finding

_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json"

# our severity -> SARIF level
_LEVEL = {
    "critical": "error", "high": "error",
    "medium": "warning",
    "low": "note", "info": "note",
}


def _result(f: Finding) -> dict:
    ev = f.evidence or {}
    uri = ev.get("file") or f.target
    region = {}
    try:
        if ev.get("line") is not None:
            region = {"startLine": int(ev["line"])}
    except (TypeError, ValueError):
        region = {}  # a non-numeric line from some future adapter: just omit it
    text = f.title if not f.description else f"{f.title}\n\n{f.description}"
    result = {
        "ruleId": f.cwe or ev.get("rule") or f.source_tool,
        "level": _LEVEL.get(f.severity, "note"),
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(uri)},
                    **({"region": region} if region else {}),
                }
            }
        ],
        "properties": {
            "severity": f.severity,
            "confidence": f.confidence,
            "status": f.status,
            "source_tool": f.source_tool,
        },
    }
    # False positives are suppressed, never deleted.  In SARIF they appear as a
    # result with a "suppressions" entry (kind: external) so consumers can
    # distinguish them from confirmed findings.
    if f.status == "killed":
        result["suppressions"] = [
            {
                "kind": "external",
                "justification": {
                    "text": ev.get("suppression_reason", "false positive"),
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(uri)},
                            **({"region": region} if region else {}),
                        }
                    }
                ],
            }
        ]
    return result


def _invocations(tools: Iterable[str], tool_errors: Optional[Iterable[str]] = None) -> list:
    """Build SARIF invocation entries, one per orchestrated tool.

    executionSuccessful is false for any tool that errored; those errors are
    recorded as toolExecutionNotification entries so consumers can tell a
    partial run from a clean one.
    """
    tools = list(tools)
    error_map = {}
    for e in tool_errors or []:
        # format: "<tool>: <error message>"
        tool, _, msg = e.partition(": ")
        error_map[tool] = msg
    # Include tools that errored even if they produced no findings.
    for tool in error_map:
        if tool not in tools:
            tools.append(tool)
    invocations = []
    for tool in tools:
        err = error_map.get(tool)
        invocation = {
            "executionSuccessful": err is None,
            "tool": {"name": tool},
        }
        if err is not None:
            invocation["toolExecutionNotifications"] = [
                {
                    "message": {"text": err},
                    "level": "error",
                }
            ]
        invocations.append(invocation)
    return invocations


def build_sarif(
    findings: Iterable[Finding],
    tool_errors: Optional[Iterable[str]] = None,
    hidden_count: int = 0,
    grype_db_built: Optional[str] = None,
    grype_max_db_age_days: Optional[int] = None,
    verified_count: int = 0,
    total_eligible: int = 0,
    verifier_counts: Optional[dict] = None,
) -> dict:
    findings = list(findings)
    tools = sorted({f.source_tool for f in findings})
    props: dict = {
        "orchestrated_tools": tools,
        "findings_hidden_by_min_confidence": hidden_count,
        "grype_db_built": grype_db_built,
    }
    if grype_max_db_age_days is not None:
        props["grype_max_db_age_days"] = grype_max_db_age_days
    if verified_count:
        props["verifier_verified_count"] = verified_count
    if total_eligible:
        props["verifier_total_eligible"] = total_eligible
    if verifier_counts:
        props["verifier_counts"] = verifier_counts
    return {
        "$schema": _SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "drag0n_engine",
                        "version": __version__,
                        "properties": props,
                    }
                },
                "invocations": _invocations(tools, tool_errors),
                "results": [_result(f) for f in findings],
                "properties": props,
            }
        ],
    }


def write_sarif(
    findings: Iterable[Finding],
    path: str | Path,
    tool_errors: Optional[Iterable[str]] = None,
    hidden_count: int = 0,
    grype_db_built: Optional[str] = None,
    grype_max_db_age_days: Optional[int] = None,
    verified_count: int = 0,
    total_eligible: int = 0,
    verifier_counts: Optional[dict] = None,
) -> None:
    Path(path).write_text(json.dumps(build_sarif(findings, tool_errors, hidden_count,
                        grype_db_built=grype_db_built,
                        grype_max_db_age_days=grype_max_db_age_days,
                        verified_count=verified_count,
                        total_eligible=total_eligible,
                        verifier_counts=verifier_counts), indent=2))
