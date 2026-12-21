"""L2 — the supervisor loop.

Deliberately simple for now: plan -> run each selected tool -> collect findings.
Deduplication, confidence normalization, and secret redaction happen in the
L4 verification pipeline (drag0n.verify.verify_findings), which runs after all
tools finish and before findings are stored or reported.

Target routing:
  * ``image:``      -> container image tools (trivy + grype, + syft with --sbom)
  * a filesystem path -> code tools (semgrep + trivy fs: deps + secrets + misconfig)
  * a URL / host / IP            -> web tools (portscan, httpx, banner, nuclei)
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


# Byproduct / installed-dependency / cache directories that are NOT the
# project's own source. Excluding them from the file-scanners (semgrep, trivy-fs,
# syft) for a code/path target stops drag0n from re-ingesting its OWN scan output
# (circular: drag0n_run_artifacts/ holds prior reports, incl. secrets) and from
# cataloging an installed virtualenv as if it were the project's dependencies
# (syft over .venv reported hundreds of transitive packages as "undeclared").
# Conservative on purpose: every entry is drag0n's output, a third-party install
# dir, or a cache — NEVER a place a user keeps their own source. gitleaks is not
# affected (it scans git HISTORY, not the working tree).
_DEFAULT_PATH_EXCLUDES = [
    "drag0n_run_artifacts",   # drag0n's own scan output — re-scanning is circular
    ".venv", "venv",          # virtualenvs: installed deps, not the project's source
    ".git",                   # VCS internals (gitleaks handles history separately)
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "node_modules",
]
# tools that take a directory-exclusion list (gitleaks/vulnhuntr do not)
_EXCLUDABLE_TOOLS = {"semgrep", "trivy", "syft"}


def _compute_path_excludes(artifacts_dir: Optional[str],
                           sbom_path: Optional[str]) -> list[str]:
    """Directory-name tokens to exclude for a code/path scan.

    Starts from the conservative default set and adds the *live* run's own
    artifacts dir (in case a non-default --artifacts-dir was used) so this run
    never scans the files it is itself writing.
    """
    import os as _os
    names = list(_DEFAULT_PATH_EXCLUDES)
    for p in (artifacts_dir, sbom_path):
        if not p:
            continue
        base = _os.path.basename(_os.path.normpath(p))
        # a file (e.g. the SBOM) contributes its parent dir only if named;
        # a dir contributes its own basename.
        if base and base not in names and not base.startswith("."):
            # keep the SBOM's *directory*, not the json file itself, out of scans
            cand = base if "." not in base else _os.path.basename(
                _os.path.dirname(_os.path.normpath(p)) or "")
            if cand and cand not in names:
                names.append(cand)
    return names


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
        tools = ["semgrep", "trivy", "gitleaks"]   # gitleaks = git-HISTORY secrets
        if deep:
            tools.append("vulnhuntr")  # Python-only; skipped at run time if no .py
        if sbom:
            tools.append("syft")       # SBOM artifact for the code target
        return Plan(target=target, kind="code", tools=tools)
    return Plan(target=target, kind="web", tools=["portscan", "httpx", "banner", "nuclei"])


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
    if tool == "portscan":
        from ..adapters import portscan
        return portscan.run(target, scope, **opts)
    if tool == "naabu":
        from ..adapters import naabu
        return naabu.run(target, scope, **opts)
    if tool == "banner":
        from ..adapters import banner
        return banner.run(target, scope, **opts)
    if tool == "semgrep":
        from ..adapters import semgrep
        return semgrep.run(target, scope, **opts)
    if tool == "vulnhuntr":
        from ..adapters import vulnhuntr
        return vulnhuntr.run(target, scope, **opts)
    if tool == "gitleaks":
        from ..adapters import gitleaks
        return gitleaks.run(target, scope, **opts)
    if tool == "trivy":
        from ..adapters import trivy
        # trivy runs in "image" mode for image targets; for a source tree it runs
        # "fs" mode (dependency CVEs + committed secrets + IaC/Dockerfile misconfig),
        # which supersedes the old misconfig-only "config" mode.
        mode = "image" if target.startswith("image:") else "fs"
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
    enum_subdomains: bool = False,
    fanout_san: bool = False,
    only: Optional[set] = None,
    skip: Optional[set] = None,
    apply_default_excludes: bool = True,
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
    # portscan dedupes by resolved IP across the probe set (many vhosts share one
    # box): give it a per-run cache so each unique IP is scanned once and the
    # rest are disclosed as aliases.
    if "portscan" in p.tools:
        tool_opts.setdefault("portscan", {}).setdefault("seen_ips", {})

    # For a code/path target, keep the file-scanners off drag0n's own byproducts
    # (its artifacts dir) and installed deps (.venv) — see _DEFAULT_PATH_EXCLUDES.
    # Disclosed in the log so the scan honestly reports it narrowed the tree, and
    # overridable via apply_default_excludes=False (CLI: --no-default-excludes).
    if p.kind == "code" and apply_default_excludes:
        sbom_path = (tool_opts.get("syft") or {}).get("sbom_path")
        excludes = _compute_path_excludes(artifacts_dir, sbom_path)
        for tool in p.tools:
            if tool in _EXCLUDABLE_TOOLS:
                tool_opts.setdefault(tool, {}).setdefault("excludes", excludes)
        log(f"excluding byproduct/dep dirs (not your source): {', '.join(excludes)}")

    log(f"plan: {p.kind} target -> {', '.join(p.tools)}")

    collected: list[Finding] = []
    tool_errors: list[str] = []
    ran: list[str] = []
    skipped: list[str] = []

    # Tool selection (--only / --skip). A step is deselected when `only` is set
    # and it isn't listed, or when it appears in `skip`. "subdomains" is a valid
    # selector name even though it isn't in p.tools. Deselected planned tools are
    # recorded in `skipped` so coverage stays honest (the report discloses them).
    def _selected(name: str) -> bool:
        if only and name not in only:
            return False
        if skip and name in skip:
            return False
        return True

    # RECON pre-pass: for a web target, discover in-scope subdomains and add
    # them to the probe set, so the box that actually carries the finding is
    # visited (not only the apex). Passive + scope-filtered; see
    # adapters/subdomains.py. Off unless the caller opts in (the scan CLI does).
    web_targets: list[str] = [target]
    sub_requested = enum_subdomains and p.kind == "web"
    if sub_requested and not _selected("subdomains"):
        skipped.append("subdomains")
        log("subdomains: skipped (tool selection)")
    elif sub_requested:
        from ..adapters import subdomains as _subs
        log("running subdomains ...")
        try:
            res = _subs.enumerate(target, scope, on_event=log)
            collected.extend(res.findings)
            base = _subs.host_of(target)
            for h in res.hosts:
                if h and h != base and h not in web_targets:
                    web_targets.append(h)
            ran.append("subdomains")
            log(f"subdomains: probe set is now {len(web_targets)} target(s)")
        except Exception as exc:   # discovery must never abort the scan
            tool_errors.append(f"subdomains: {exc}")
            log(f"subdomains: ERROR — {exc}")

    # RECON pre-pass 2: cert-SAN fan-out. Probe each seed host's TLS certificate
    # and add any in-scope SAN hostnames to the probe set, so sibling hosts named
    # on the same cert get the FULL tool set (not a partial pass). Scope stays the
    # hard gate — out-of-scope and wildcard SANs are never added. One level deep
    # and capped, so a cert with a huge SAN list can't blow up the run. See
    # adapters/httpx.discover_sans. Off unless the caller opts in (the scan CLI does).
    MAX_FANOUT = 50
    fanout_requested = fanout_san and p.kind == "web"
    if fanout_requested and not _selected("cert-san"):
        skipped.append("cert-san")
        log("cert-san fan-out: skipped (tool selection)")
    elif fanout_requested:
        from ..adapters import httpx as _httpx_mod
        log("running cert-san fan-out ...")
        try:
            discovered: list[str] = []
            for seed in list(web_targets):
                for h in _httpx_mod.discover_sans(seed, scope):
                    if h not in web_targets and h not in discovered:
                        discovered.append(h)
                if len(discovered) >= MAX_FANOUT:
                    log(f"cert-san fan-out: hit cap of {MAX_FANOUT} new host(s); "
                        f"stopping expansion")
                    break
            discovered = discovered[:MAX_FANOUT]
            for h in discovered:
                web_targets.append(h)
            ran.append("cert-san")
            log(f"cert-san fan-out: added {len(discovered)} in-scope host(s); "
                f"probe set is now {len(web_targets)} target(s)")
        except Exception as exc:   # discovery must never abort the scan
            tool_errors.append(f"cert-san-fanout: {exc}")
            log(f"cert-san fan-out: ERROR — {exc}")

    for tool in p.tools:
        # Deselected by --only/--skip: record it so the report discloses it
        # wasn't run (honest coverage), then move on.
        if not _selected(tool):
            skipped.append(tool)
            log(f"{tool}: skipped (tool selection)")
            continue
        # vulnhuntr is Python-only and billable; skip it when there's no Python.
        if tool == "vulnhuntr" and not _has_python(target):
            skipped.append(tool)
            log("vulnhuntr: no Python found, skipping")
            continue
        # gitleaks scans git HISTORY; skip it when the target is not a git repo.
        if tool == "gitleaks":
            from ..adapters.gitleaks import _is_git_repo
            if not _is_git_repo(target):
                skipped.append(tool)
                log("gitleaks: not a git repository, skipping")
                continue
        # Web tools run against every discovered in-scope host; non-web tools
        # (code/image) only ever run against the single target.
        targets_for_tool = web_targets if p.kind == "web" else [target]
        ran_ok = False
        for t in targets_for_tool:
            log(f"running {tool} ..." if len(targets_for_tool) == 1
                else f"running {tool} on {t} ...")
            try:
                findings = _dispatch(tool, t, scope, **tool_opts.get(tool, {}))
            except Exception as exc:  # a tool failed: log it, keep going
                tool_errors.append(f"{tool}: {exc}" if len(targets_for_tool) == 1
                                   else f"{tool}[{t}]: {exc}")
                log(f"{tool}: ERROR — {exc}")
                continue
            ran_ok = True
            collected.extend(findings)
            log(f"{tool}: {len(findings)} finding(s)" if len(targets_for_tool) == 1
                else f"{tool} {t}: {len(findings)} finding(s)")
        if ran_ok:
            ran.append(tool)
    if tool_errors:
        log("tool errors: " + "; ".join(tool_errors))

    # Verbose-error / debug-page disclosure: promote under-rated error pages to
    # the information-disclosure finding they really are, and feed any leaked
    # version into correlation. Read-only over what we already captured.
    try:
        from ..error_disclosure import detect as _detect_debug
        debug_findings = _detect_debug(collected)
    except Exception:          # detection must never abort or alter the scan
        debug_findings = []
    for df in debug_findings:
        ev = df.evidence or {}
        log(f"debug-page disclosure: {ev.get('host')} "
            f"({ev.get('framework') or 'framework'} debug page) — promoted to {df.severity}")
    collected.extend(debug_findings)

    # Origin exposure: is a CDN-fronted target leaking its real origin IP via its
    # own DNS/SPF/MX? Passive — reads what we already collected, never bypasses
    # the CDN or hunts the internet.
    try:
        from ..origin_exposure import detect as _detect_origin
        origin_findings = _detect_origin(collected)
    except Exception:          # detection must never abort or alter the scan
        origin_findings = []
    for of in origin_findings:
        ev = of.evidence or {}
        if ev.get("type") == "exposed-origin":
            log(f"origin exposure: candidate origin {ev.get('candidate_origin_ips')} "
                f"behind Cloudflare — {of.severity}")
    collected.extend(origin_findings)

    # Email/DNS posture: read the SPF/DMARC records we already pulled and flag
    # anti-spoofing misconfigurations (permissive SPF, unenforced DMARC).
    # Passive — evaluates records actually present, never asserts absence.
    try:
        from ..email_dns import detect as _detect_email
        email_findings = _detect_email(collected)
    except Exception:          # detection must never abort or alter the scan
        email_findings = []
    for ef in email_findings:
        log(f"email/dns posture: {(ef.evidence or {}).get('domain')} — {ef.title.split(' — ')[0]} ({ef.severity})")
    collected.extend(email_findings)

    # Access interference: did a WAF/rate-limiter block us mid-scan? If so, the
    # affected hosts have incomplete coverage — disclose it, never hide it.
    blocked_hosts: dict = {}
    try:
        from ..block_detect import detect_blocks
        blocked_hosts = detect_blocks(collected)
    except Exception:          # detection must never abort or alter the scan
        blocked_hosts = {}
    for host, reason in blocked_hosts.items():
        log(f"access interference: {host} — {reason} "
            f"(coverage for this host is incomplete; consider an allowlist or throttling)")

    if status is not None:
        status.update({
            "kind": p.kind,
            "planned": (["subdomains"] if sub_requested else [])
                       + (["cert-san"] if fanout_requested else [])
                       + list(p.tools),
            "ran": ran,
            "skipped": skipped,
            "errors": list(tool_errors),
            "blocked_hosts": blocked_hosts,
        })
    return collected, tool_errors
