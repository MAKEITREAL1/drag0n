"""L2 — the supervisor loop.

Deliberately simple for now: plan -> run each selected tool -> collect findings.
Deduplication, confidence normalization, and secret redaction happen in the
L4 verification pipeline (drag0n.verify.verify_findings), which runs after all
tools finish and before findings are stored or reported.

Target routing:
  * ``image:``      -> container image tools (trivy + grype, + syft with --sbom)
  * a filesystem path -> code tools (semgrep + trivy config)
  * a URL / host / IP            -> web tools (naabu, httpx, nuclei)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from ..findings import Finding
from ..scope import Scope, looks_like_path


@dataclass
class Plan:
    target: str
    kind: str                     # "image", "code" or "web"
    tools: list[str] = field(default_factory=list)


def plan(target: str, deep: bool = False, sbom: bool = False) -> Plan:
    """Decide what kind of target this is and which tools apply.

    Uses the same classifier as the scope gate so routing and gating never
    disagree about whether a target is image/code/web. `deep` adds the heavier,
    billable tools (vulnhuntr) — off by default. `sbom` adds syft SBOM
    generation for image targets.
    """
    if target.startswith("image:"):
        tools = ["trivy", "grype"]
        if sbom:
            tools.append("syft")
        return Plan(target=target, kind="image", tools=tools)
    if looks_like_path(target):
        tools = ["semgrep", "trivy"]
        if deep:
            tools.append("vulnhuntr")  # Python-only; skipped at run time if no .py
        if sbom:
            tools.append("syft")       # SBOM artifact for the code target
        return Plan(target=target, kind="code", tools=tools)
    return Plan(target=target, kind="web", tools=["naabu", "httpx", "nuclei"])


def _has_python(path: str) -> bool:
    root = Path(path)
    if root.is_file():
        return root.suffix == ".py"
    return any(root.rglob("*.py"))


def _dispatch(tool: str, target: str, scope: Scope, **opts) -> list[Finding]:
    """Call one adapter by name. Adapters are imported lazily so a missing
    optional dependency only affects the tool that needs it."""
    if tool == "nuclei":
        from ..adapters import nuclei
        return nuclei.run(target, scope, **opts)
    if tool == "httpx":
        from ..adapters import httpx
        return httpx.run(target, scope, **opts)
    if tool == "naabu":
        from ..adapters import naabu
        return naabu.run(target, scope, **opts)
    if tool == "semgrep":
        from ..adapters import semgrep
        return semgrep.run(target, scope, **opts)
    if tool == "vulnhuntr":
        from ..adapters import vulnhuntr
        return vulnhuntr.run(target, scope, **opts)
    if tool == "trivy":
        from ..adapters import trivy
        # trivy runs in "image" mode for image targets, "config" mode for code.
        mode = "image" if target.startswith("image:") else "config"
        return trivy.run(target, scope, mode=mode, **opts)
    if tool == "grype":
        from ..adapters import grype
        return grype.run(target, scope, **opts)
    if tool == "syft":
        from ..adapters import syft
        return syft.run(target, scope, **opts)
    raise ValueError(f"unknown tool '{tool}'")


def supervise(
    target: str,
    scope: Scope,
    tool_opts: Optional[dict] = None,
    deep: bool = False,
    sbom: bool = False,
    artifacts_dir: Optional[str] = None,
    on_event: Optional[Callable[[str], None]] = None,
    status: Optional[dict] = None,
) -> tuple[list[Finding], list[str]]:
    """Run the plan for `target`, collect findings from each tool.

    Does NOT deduplicate or store — that happens in the L4 verification
    pipeline (drag0n.verify.verify_findings), which runs after all tools
    finish and before findings are stored or reported.

    Returns (findings, tool_errors) where tool_errors is a list of
    "<tool>: <error>" strings for any planned tool that raised. A tool error
    does not abort the other tools, but the caller should treat it as a
    partial failure (e.g. exit with a distinct code).

    If `status` is a dict, it is filled with the coverage of this run — kind,
    planned/ran/skipped tools, and errors — so the caller can persist it to the
    run dir and a later report can disclose that (e.g.) semgrep did not run,
    rather than letting an incomplete scan read as complete.
    """
    tool_opts = tool_opts or {}
    log = on_event or (lambda _m: None)
    artifacts_dir = artifacts_dir or "drag0n_run_artifacts"
    p = plan(target, deep=deep, sbom=sbom)
    # Give every planned tool the artifacts dir so adapters that write raw
    # reports (trivy, grype, vulnhuntr) don't fall back to the CWD default
    # and pollute drag0n_run_artifacts/.
    for tool in p.tools:
        tool_opts.setdefault(tool, {})["artifacts_dir"] = artifacts_dir
    for opts in tool_opts.values():
        opts.setdefault("artifacts_dir", artifacts_dir)
    log(f"plan: {p.kind} target -> {', '.join(p.tools)}")

    collected: list[Finding] = []
    tool_errors: list[str] = []
    ran: list[str] = []
    skipped: list[str] = []
    for tool in p.tools:
        # vulnhuntr is Python-only and billable; skip it when there's no Python.
        if tool == "vulnhuntr" and not _has_python(target):
            skipped.append(tool)
            log("vulnhuntr: no Python found, skipping")
            continue
        log(f"running {tool} ...")
        try:
            findings = _dispatch(tool, target, scope, **tool_opts.get(tool, {}))
        except Exception as exc:  # a tool failed: log it, keep going with the rest
            tool_errors.append(f"{tool}: {exc}")
            log(f"{tool}: ERROR — {exc}")
            continue
        ran.append(tool)
        collected.extend(findings)
        log(f"{tool}: {len(findings)} finding(s)")
    if tool_errors:
        log("tool errors: " + "; ".join(tool_errors))
    if status is not None:
        status.update({
            "kind": p.kind,
            "planned": list(p.tools),
            "ran": ran,
            "skipped": skipped,
            "errors": list(tool_errors),
        })
    return collected, tool_errors
