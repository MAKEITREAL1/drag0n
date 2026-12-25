"""drag0n command-line entrypoint (Phase 0).

What works now:
  drag0n version
  drag0n doctor                 - check config & optional deps
  drag0n scope show             - print the loaded engagement scope
  drag0n scope check TARGET...  - the Phase 0 acceptance test (in/out of scope)
  drag0n scan TARGET            - enforces scope, then runs the scanners
  drag0n scan TARGET --exploit  - Phase 5a mock active-exploitation boundary
  drag0n exploit-proxy          - loopback scope-enforcing egress proxy

Everything that could touch a target goes through Scope.check() first. Active
exploitation is additionally gated by the ActionBroker; Phase 5a ships only an
inert mock agent (no real attacking tool is connected).
"""

from __future__ import annotations

import subprocess
import sys
import os
import uuid
import ipaddress
import urllib.request
from pathlib import Path
from typing import Optional
from datetime import datetime, timezone

import click
import yaml
from rich.console import Console
from rich.table import Table

from . import __version__
from .exploit.audit import AUDIT_FILENAME
from .exploit.broker import exploitation_mode
from .exploit.confirmation import confirm_findings
from .exploit.executor import HttpExecutor
from .exploit.operator import LLMUnavailable, Operator
from .findings import Finding, FindingStore
from .orchestrator.supervisor import supervise
from .report.report import build_report, write_report
from .report.html import build_html, write_html
from .report.sarif import write_sarif
from .router import Router, RouterConfig
from .scope import Scope, ScopeError, looks_like_path
from .verify import verify_findings

console = Console()
err = Console(stderr=True)


def _load_scope(path: str) -> Scope:
    try:
        return Scope.load(path)
    except ScopeError as e:
        err.print(f"[bold red]Scope error:[/] {e}")
        sys.exit(2)


def _scope_template_path() -> Path:
    """Locate the bundled scope.example.yaml template.

    In a source checkout it lives at the repo root (next to the drag0n
    package). When installed as a package it ships as package data at
    drag0n/scope.example.yaml.
    """
    root = Path(__file__).resolve().parent.parent / "scope.example.yaml"
    if root.exists():
        return root
    try:
        from importlib import resources as _resources

        pkg_file = _resources.files("drag0n_engine").joinpath("scope.example.yaml")
        # Traversable and Path both expose read_text() and is_file().
        if pkg_file.is_file():
            return pkg_file  # type: ignore[return-value]
    except Exception:  # pragma: no cover - defensive
        pass
    return root


def _report_operator_model(rc: RouterConfig) -> None:
    """Report whether the operator model is reachable.

    Offline: verify the local model endpoint is reachable, so we never
    silently fall back to a cloud provider. Uses this module's ``urllib`` so
    tests can patch ``drag0n.cli.urllib.request.urlopen``.

    * When ``DRAG0N_OFFLINE_API_BASE`` is set, treat the base as an
      OpenAI-compatible endpoint and probe ``GET {api_base}/models``; HTTP 200
      means reachable. Do not label this "Ollama". A prefix-stripped configured
      name that is absent from the listed models is a warning only (single-model
      servers ignore the requested name); it never blocks.
    * Otherwise probe the Ollama ``/api/tags`` endpoint and check the model is
      pulled.
    """
    import json as _json

    from .router import _strip_provider_prefix

    model = rc.model_for("operator")
    if rc.offline:
        api_base = (
            rc.offline_api_base or os.getenv("OLLAMA_HOST", "http://localhost:11434")
        )
        is_openai_compat = bool(rc.offline_api_base)
        try:
            if is_openai_compat:
                url = f"{api_base}/models"
            else:
                url = f"{api_base}/api/tags"
            with urllib.request.urlopen(url, timeout=5) as resp:
                if resp.status != 200:
                    raise OSError(f"HTTP {resp.status}")
                tags = _json.loads(resp.read())
        except OSError as exc:
            label = "model endpoint" if is_openai_compat else "Ollama"
            console.print(
                f"[red]FAIL[/]  operator model: {label} at {api_base} not "
                f"reachable: {exc}"
            )
            console.print(
                "[yellow]Offline mode: not falling back to a cloud provider. "
                "Start the local model server and pull the model, or run online.[/]"
            )
            return
        except Exception as exc:  # pragma: no cover - defensive
            label = "model endpoint" if is_openai_compat else "Ollama"
            console.print(
                f"[red]FAIL[/]  operator model: could not query {label} at "
                f"{api_base}: {exc}"
            )
            return
        models_list = tags.get("models") or tags.get("data") or []
        models = [m.get("id") or m.get("name", "") for m in models_list]
        plain = _strip_provider_prefix(model)
        if not models:
            console.print(
                f"[red]FAIL[/]  operator model: offline model endpoint at "
                f"{api_base} returned no models; not falling back to a cloud "
                "provider"
            )
            return
        if is_openai_compat:
            # OpenAI-compatible servers ignore the requested model name; any
            # listed model means the endpoint works. A name mismatch is a
            # warning, not a block.
            if any(plain == m or plain == m.split(":")[0] for m in models):
                console.print(f"[green]OK[/]  operator model: offline model {plain} installed")
            else:
                console.print(
                    f"[yellow]WARNING[/]  operator model: offline endpoint "
                    f"reachable ({len(models)} model(s)); model {plain} not "
                    f"listed at {api_base} (warning only, not blocking)"
                )
        else:
            if any(plain == m or plain == m.split(":")[0] for m in models):
                console.print(f"[green]OK[/]  operator model: offline model {plain} installed")
            else:
                console.print(
                    f"[red]FAIL[/]  operator model: offline model {plain} not "
                    f"pulled (run: ollama pull {plain}); not falling back to a "
                    "cloud provider"
                )
    else:
        from .router import _PROVIDER_KEY_ENV
        provider = model.split("/", 1)[0] if "/" in model else ""
        env = _PROVIDER_KEY_ENV.get(provider)
        if env and not os.getenv(env):
            console.print(
                f"[red]FAIL[/]  operator model: online model {model} needs "
                f"{env}, but it is not set (set the key, or run offline)"
            )
        else:
            console.print(
                f"[green]OK[/]  operator model: online model {model} "
                f"(reachability not probed without a call)"
            )


def _run_exploit_phase(target: str, sc: Scope, artifacts_dir: str, dry_run: bool,
                       store: Optional[FindingStore] = None,
                       run_id: Optional[str] = None,
                       report_path: Optional[str] = None,
                       html_path: Optional[str] = None,
                       confirm_state_changing: bool = False,
                       lang: str = "en") -> None:
    """Phase 4a/5b: run confirmation on stored findings, then the operator loop.

    Phase 4a: for each stored web finding, attempt a non-destructive
    confirmation probe through the broker->executor path and attach
    ``evidence["exploitation"]`` verdicts back onto the findings in the store.

    Phase 5b: the operator (Router role ``operator``) proposes actions, the
    Phase 5a ActionBroker allows/blocks each, and only broker-ALLOW actions
    are executed by HttpExecutor. Nothing is executed in report-only mode.

    Reports (MD + HTML) are written after confirmation + operator loop so the
    per-finding exploitation verdicts are surfaced.  ``--report``/``--html``
    paths are honored when given; otherwise reports are written under
    ``artifacts_dir``.
    """
    if store is None:
        store = FindingStore()

    # ------------------------------------------------------------------ Phase 4a: confirmation
    confirm_fn = None
    if confirm_state_changing and sys.stdin.isatty():
        confirm_fn = lambda prompt: click.confirm(prompt, default=False)
    conf_result = confirm_findings(
        store, sc, sc.exploitation, artifacts_dir,
        dry_run=dry_run, cli_flag=True, run_id=run_id,
        confirm_state_changing=confirm_state_changing,
        confirm_fn=confirm_fn,
        report=lambda m: console.print(m),
    )

    # ------------------------------------------------------------------ Phase 5b: operator loop
    mode, reason = exploitation_mode(sc.exploitation, True)
    console.print(f"[bold]Active exploitation:[/] {mode.value}"
                  + (f" — {reason}" if reason else ""))
    console.print("[dim]Phase 5b: operator loop; only broker-ALLOW actions execute.[/]")
    router = Router(config=RouterConfig.from_env(), spend_cap_usd=sc.exploitation.spend_cap_usd)
    # Check the operator model is reachable before starting the loop. In
    # offline mode this refuses to silently fall back to a cloud provider.
    ok, why = router.check_model("operator")
    if not ok:
        console.print(
            f"[yellow]Operator loop skipped:[/] finding-confirmation phase "
            f"completed; {why}"
        )
        sys.exit(2)
    operator = Operator(
        sc, sc.exploitation, router, artifacts_dir=artifacts_dir, store=store,
        report=lambda message: console.print(message),
    )
    result = operator.run(target, dry_run=dry_run)

    # A clean LLM-unavailability stop is reported by the operator as one line
    # ([exploit] LLM unavailable: ... — stopping) with no traceback. End the
    # phase with a non-zero exit so the caller knows exploitation did not run.
    if result.stopped_reason and "LLM unavailable" in result.stopped_reason:
        sys.exit(1)

    console.print(
        f"[dim]exploit: {len(result.executed)} execution(s), "
        f"{len(result.findings)} finding(s), {len(result.decisions)} decision(s); "
        f"audit -> {os.path.join(artifacts_dir, AUDIT_FILENAME)}[/]"
    )
    console.print(
        f"[dim]confirmation: {conf_result.confirmed} confirmed, "
        f"{conf_result.not_confirmed} not_confirmed, "
        f"{conf_result.inconclusive} inconclusive (mode={conf_result.mode.value})[/]"
    )

    # ------------------------------------------------------------------ reports
    # Write reports after confirmation so exploitation verdicts are surfaced.
    if run_id is not None:
        for f in store.all():
            if f.run_id == run_id:
                # Ensure updated findings (with exploitation verdicts) are stored.
                store.add(f)

        if report_path:
            md = build_report(run_id, store, sc, artifacts_dir=artifacts_dir, lang=lang)
            written = write_report(md, report_path)
            console.print(f"[green]Report written[/] -> {written}")
        else:
            md = build_report(run_id, store, sc, artifacts_dir=artifacts_dir, lang=lang)
            written = write_report(md, os.path.join(artifacts_dir, "report.md"))
            console.print(f"[green]Report written[/] -> {written}")

        if html_path:
            html_doc = build_html(run_id, store, sc, artifacts_dir=artifacts_dir, lang=lang)
            written = write_html(html_doc, html_path)
            console.print(f"[green]HTML report written[/] -> {written}")
        else:
            html_doc = build_html(run_id, store, sc, artifacts_dir=artifacts_dir, lang=lang)
            written = write_html(html_doc, os.path.join(artifacts_dir, "report.html"))
            console.print(f"[green]HTML report written[/] -> {written}")


@click.group(help="drag0n — test your own projects, help others test theirs.")
@click.version_option(__version__, prog_name="drag0n")
def main() -> None:
    pass


@main.command()
def version() -> None:
    """Print the drag0n version."""
    console.print(f"drag0n {__version__}")


@main.command("cve")
@click.argument("product")
@click.argument("product_version")
@click.option("--vendor", default=None, help="CPE vendor (e.g. apache). Inferred for common products; override when unknown.")
@click.option("--cpe", default=None, help="Explicit CPE 2.3 string; overrides product/version/vendor inference.")
@click.option("--run-dir", "run_dir_opt", default=None, help="Write findings into this run dir (else a fresh runs/<id>).")
def cve(product: str, product_version: str, vendor, cpe, run_dir_opt) -> None:
    """Correlate a service PRODUCT PRODUCT_VERSION against grype's OFFLINE DB.

    Sends nothing to any target: it synthesizes a CPE from the fingerprint you
    already have (a banner, an error-page footer, a prior scan) and lists the
    CVEs known for that version as *candidate* findings. A version match shows
    the version is known-vulnerable, NOT that the target is exploitable —
    applicability depends on configuration and is never auto-validated.

    Example:  drag0n cve tomcat 9.0.91
    """
    from drag0n_engine.adapters import cve_match
    try:
        findings = cve_match.match(
            product, product_version, vendor=vendor, cpe=cpe,
            on_event=lambda m: console.print(f"[dim]{m}[/]"),
        )
    except RuntimeError as e:
        err.print(f"[bold red]{e}[/]")
        sys.exit(3)

    runs_root = Path(os.getenv("DRAG0N_RUNS_ROOT", str(Path(__file__).resolve().parent.parent / "runs")))
    if run_dir_opt:
        run_dir = Path(run_dir_opt)
        run_id = run_dir.name
    else:
        run_id = uuid.uuid4().hex[:12]
        run_dir = runs_root / run_id
    (run_dir / "findings").mkdir(parents=True, exist_ok=True)
    store = FindingStore(run_dir=run_dir)
    for f in findings:
        f.run_id = run_id
        store.add(f)
    store.close()

    counts: dict = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in
                        ("critical", "high", "medium", "low", "informational") if counts.get(s))
    console.print(
        f"\n[bold]{len(findings)} known CVE(s)[/] for {product} {product_version} "
        f"[dim](candidate — version-based, not validated)[/]"
        + (f"\n  {summary}" if summary else "")
    )
    console.print(f"[dim]findings written to {run_dir}[/]")
    console.print(f"[green]Report:[/] drag0n report --run-dir {run_dir} --lang en --report cve-report.md")


@main.command("init")
@click.option("--name", default=None,
              help="Engagement name (default: '<current directory> engagement').")
@click.option("--authorized-by", default=None,
              help="Person authorizing this engagement (required to pass the scope gate).")
@click.option("--target", "targets", multiple=True, default=None,
              help="Target to put in scope (repeatable). Auto-classified: "
                   "filesystem paths go to repo_paths, IP/CIDR to ip_ranges, "
                   "image: refs to images, anything else to domains.")
@click.option("--force", is_flag=True, default=False,
              help="Overwrite an existing scope.yaml.")
def init(name: str | None, authorized_by: str | None, targets: tuple[str, ...],
         force: bool) -> None:
    """Scaffold a scope.yaml in the current directory.

    drag0n refuses to run without a valid scope file. This command copies the
    bundled scope.example.yaml into ./scope.yaml, fills in the engagement name,
    authorization, and targets you provide, and sets ``authorized: true`` so the
    scaffolded file passes the scope gate.

    Use:

        drag0n init --name "My project" --authorized-by "You" --target example.invalid

    Then edit scope.yaml to confirm your targets and run:

        drag0n scan <target>
    """
    out = Path.cwd() / "scope.yaml"
    if out.exists() and not force:
        err.print(f"[red]Refusing to overwrite[/] {out}: scope.yaml already exists.")
        err.print("Re-run with --force to overwrite, or edit the existing file.")
        sys.exit(1)

    template = _scope_template_path()
    try:
        data = yaml.safe_load(template.read_text()) or {}
    except FileNotFoundError:
        err.print(f"[red]Cannot scaffold:[/] scope template not found at {template}")
        sys.exit(2)
    except yaml.YAMLError as exc:  # pragma: no cover - defensive
        err.print(f"[red]Cannot scaffold:[/] bad template {template}: {exc}")
        sys.exit(2)

    if not name:
        name = f"{Path.cwd().name} engagement"
    data["engagement"] = name
    data["authorized"] = True

    if not authorized_by:
        if sys.stdin.isatty():
            authorized_by = click.prompt(
                "Authorized by (person taking responsibility)", type=str
            )
        else:
            err.print("[red]--authorized-by is required[/] (non-interactive run).")
            err.print("Provide it with --authorized-by, or run interactively so "
                      "drag0n can prompt.")
            sys.exit(2)
    data["authorized_by"] = str(authorized_by).strip()
    if not data["authorized_by"]:
        err.print("[red]--authorized-by must not be empty.[/]")
        sys.exit(2)
    data["authorized_date"] = data.get("authorized_date") or ""

    # When --target is given, classify each value into the correct bucket and
    # replace the template's example target values (the user should confirm
    # their real targets in scope.yaml). Without --target, keep the template
    # defaults so the scaffold is still a valid, complete scope file.
    if targets:
        tgt: dict[str, list[str]] = {}
        for value in targets:
            if looks_like_path(value):
                bucket = tgt.setdefault("repo_paths", [])
                if value not in bucket:
                    bucket.append(value)
            elif value.startswith("image:"):
                ref = value[len("image:"):]
                bucket = tgt.setdefault("images", [])
                if ref not in bucket:
                    bucket.append(ref)
            else:
                try:
                    ipaddress.ip_network(value, strict=False)
                    bucket = tgt.setdefault("ip_ranges", [])
                    if value not in bucket:
                        bucket.append(value)
                except ValueError:
                    bucket = tgt.setdefault("domains", [])
                    if value not in bucket:
                        bucket.append(value)
    else:
        tgt = data.setdefault("targets", {}) or {}
    data["targets"] = tgt

    out.write_text(yaml.safe_dump(data, sort_keys=False, default_flow_style=False))
    console.print(f"[green]Wrote[/] {out}")
    console.print("[dim]Edit scope.yaml to confirm your targets, then: drag0n scan <target>[/]")


@main.command()
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
def doctor(scope_path: str) -> None:
    """Sanity-check the environment before a run."""
    console.print("[bold]drag0n doctor[/]\n")

    # Scope
    sc = None   # stays None when no scope file exists (fresh install) — doctor
                # must still run, so anything below guards on `sc`.
    try:
        sc = Scope.load(scope_path)
        console.print(f"[green]OK[/]  scope file: {sc.source_file}")
        console.print(f"      engagement: {sc.engagement}  (authorized by {sc.authorized_by})")
    except ScopeError as e:
        console.print(f"[yellow]..[/]  scope: {e}")

    # Model router config
    rc = RouterConfig.from_env()
    mode = "offline (Ollama)" if rc.offline else "online"
    console.print(f"[green]OK[/]  model mode: {mode}")
    _report_operator_model(rc)

    # Optional deps
    for mod, why in [("litellm", "model router"), ("yaml", "scope parsing")]:
        try:
            __import__(mod)
            console.print(f"[green]OK[/]  {mod} ({why})")
        except ImportError:
            console.print(f"[yellow]..[/]  {mod} missing ({why})")

    # Container scanners (Phase 3)
    from drag0n_engine.adapters import grype, syft, trivy
    for name, mod in [("trivy", trivy), ("grype", grype), ("syft", syft)]:
        if mod.is_available():
            db = ""
            if name == "trivy":
                db = "db cached" if mod.db_present() else "db missing"
            elif name == "grype":
                status = mod.db_status()
                if status and status.get("valid"):
                    db = f"db cached (built {status.get('built', 'unknown')[:10]})"
                elif status:
                    max_age = sc.limits.grype_max_db_age_days if sc else 5  # 5 = ScopeLimits default
                    db = f"db expired (built {status.get('built', 'unknown')[:10]}, max age {max_age} days)"
                else:
                    db = "db missing"
            console.print(f"[green]OK[/]  {name} binary present ({db})")
        else:
            console.print(f"[yellow]..[/]  {name} binary missing")

    # Web scanners (Phase 2a/2b)
    from drag0n_engine.adapters import httpx as _httpx
    if _httpx.is_available():
        console.print("[green]OK[/]  httpx binary present")
    else:
        console.print("[yellow]..[/]  httpx binary missing")

    from drag0n_engine.adapters import naabu as _naabu
    if _naabu.is_available():
        console.print("[green]OK[/]  naabu binary present")
    else:
        console.print("[yellow]..[/]  naabu binary missing")

    # Ollama / offline API base status
    if rc.offline:
        api_base = os.getenv("DRAG0N_OFFLINE_API_BASE") or os.getenv("OLLAMA_HOST", "http://localhost:11434")
        try:
            resp = urllib.request.urlopen(f"{api_base}/api/tags", timeout=5)
            import json as _json
            tags = _json.loads(resp.read())
            models = [m.get("name", "") for m in tags.get("models", [])]
            offline_model = os.getenv("DRAG0N_OFFLINE_MODEL", "")
            if offline_model.startswith("ollama/"):
                offline_model = offline_model[len("ollama/"):]
            if offline_model and offline_model in models:
                console.print(f"[green]OK[/]  Offline API base {api_base} (model {offline_model} installed)")
            elif offline_model:
                console.print(f"[yellow]..[/]  Offline API base {api_base} but model {offline_model} not installed")
            else:
                console.print(f"[yellow]..[/]  Offline API base {api_base} (no DRAG0N_OFFLINE_MODEL set)")
        except Exception:
            console.print(f"[yellow]..[/]  Offline API base {api_base} not reachable")


@main.group()
def scope() -> None:
    """Inspect and test the engagement scope."""


@scope.command("show")
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
def scope_show(scope_path: str) -> None:
    """Print the loaded scope."""
    sc = _load_scope(scope_path)
    console.print(f"[bold]{sc.engagement}[/] — authorized by {sc.authorized_by}\n")
    console.print("domains:        " + (", ".join(sc.domains) or "(none)"))
    console.print(f"  subdomains:   {sc.allow_subdomains}")
    console.print("ip_ranges:      " + (", ".join(sc.ip_ranges) or "(none)"))
    console.print("repo_paths:     " + (", ".join(sc.repo_paths) or "(none)"))
    console.print(
        f"limits:         destructive={sc.limits.allow_destructive}  "
        f"spend_cap=${sc.limits.spend_cap_usd}  rate={sc.limits.rate_limit_per_host}/s"
    )


@scope.command("check")
@click.argument("targets", nargs=-1, required=True)
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
def scope_check(targets: tuple[str, ...], scope_path: str) -> None:
    """Report whether each TARGET is in scope. (Phase 0 acceptance test.)"""
    sc = _load_scope(scope_path)
    table = Table(show_header=True, header_style="bold")
    table.add_column("target")
    table.add_column("verdict")
    table.add_column("reason")
    any_out = False
    for t in targets:
        ok, reason = sc.check(t)
        if ok:
            table.add_row(t, "[green]IN SCOPE[/]", reason)
        else:
            any_out = True
            table.add_row(t, "[red]REFUSED[/]", reason)
    console.print(table)
    sys.exit(1 if any_out else 0)


@main.group()
def runs() -> None:
    """Inspect and prune stored scan runs. The findings DB is CUMULATIVE — every
    scan appends to it and nothing is auto-removed — so old runs pile up until you
    prune them here. (Deleting run-dirs or reports does NOT touch this DB.)"""


@runs.command("list")
@click.option("--db", "db_path", default="drag0n_run.db", show_default=True,
              help="Findings DB to inspect.")
def runs_list(db_path: str) -> None:
    """List every stored run with its tier counts (newest first)."""
    if not os.path.exists(db_path):
        console.print(f"[yellow]no findings DB at {db_path}[/] — nothing stored yet.")
        return
    store = FindingStore(db_path)
    try:
        summary = store.run_summary()
    finally:
        store.close()
    if not summary:
        console.print("no runs stored.")
        return
    from datetime import datetime, timezone
    table = Table(show_header=True, header_style="bold")
    table.add_column("run_id")
    table.add_column("validated", justify="right")
    table.add_column("other", justify="right")
    table.add_column("total", justify="right")
    table.add_column("last finding")
    for r in summary:
        try:
            ts = datetime.fromtimestamp(r["last_at"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M")
        except Exception:
            ts = ""
        table.add_row(r["run_id"], str(r["validated"]), str(r["other"]), str(r["total"]), ts)
    console.print(table)
    console.print(f"[dim]{len(summary)} run(s). Prune with 'drag0n runs rm <run_id>' "
                  f"or clear all with 'drag0n runs purge'.[/]")


@runs.command("rm")
@click.argument("run_id")
@click.option("--db", "db_path", default="drag0n_run.db", show_default=True,
              help="Findings DB to prune.")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
def runs_rm(run_id: str, db_path: str, yes: bool) -> None:
    """Delete all stored findings for one RUN_ID (use '(unnamed)' for null run_id)."""
    if not os.path.exists(db_path):
        console.print(f"[yellow]no findings DB at {db_path}[/].")
        return
    if not yes and not click.confirm(f"Delete all findings for run '{run_id}' from {db_path}?"):
        console.print("aborted.")
        return
    store = FindingStore(db_path)
    try:
        removed = store.delete_run(run_id)
    finally:
        store.close()
    console.print(f"[green]removed {removed} finding(s)[/] for run '{run_id}'.")


@runs.command("purge")
@click.option("--db", "db_path", default="drag0n_run.db", show_default=True,
              help="Findings DB to clear.")
@click.option("--yes", is_flag=True, help="Skip the confirmation prompt.")
def runs_purge(db_path: str, yes: bool) -> None:
    """Delete EVERY stored finding (clears the whole cumulative DB)."""
    if not os.path.exists(db_path):
        console.print(f"[yellow]no findings DB at {db_path}[/].")
        return
    store = FindingStore(db_path)
    try:
        total = store.count()
        if not yes and not click.confirm(
                f"Delete ALL {total} finding(s) from {db_path}? This cannot be undone."):
            console.print("aborted.")
            return
        removed = store.purge_all()
    finally:
        store.close()
    console.print(f"[green]purged {removed} finding(s)[/] from {db_path}.")


_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_SEV_STYLE = {
    "critical": "bold red", "high": "red", "medium": "yellow",
    "low": "cyan", "informational": "dim",
}


@main.command()
@click.argument("target")
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
@click.option("--db", "db_path", default="drag0n_run.db", show_default=True,
              help="SQLite file to store findings in.")
@click.option("--severity", default=None,
              help="nuclei severity filter, e.g. medium,high,critical.")
@click.option("--tags", default=None, help="nuclei template tags, e.g. cve,exposure.")
@click.option("--config", "sg_config", default="baseline", show_default=True,
              help="semgrep ruleset for code targets: 'baseline' (drag0n's bundled "
                   "offline rules), 'auto' (semgrep registry, needs network), or a "
                   "ruleset name / local path.")
@click.option("--deep", is_flag=True, default=False,
              help="Add heavier LLM-driven tools (vulnhuntr) for Python code. "
                   "Billable: these spend on their own LLM, outside drag0n's cap.")
@click.option("--correlate/--no-correlate", default=True, show_default=True,
              help="After scanning, read any product/version the target disclosed "
                   "(Server header, tech-detect, error-page footer) and list the "
                   "known CVEs for that version from grype's offline DB, as "
                   "candidate findings. Offline; sends nothing extra to the target.")
@click.option("--validate/--no-validate", "validate_cves", default=True, show_default=True,
              help="For a web target, take the weightiest version->CVE candidates "
                   "(CISA KEV first, then EPSS, then CVSS) and run each CVE's OWN "
                   "nuclei template against the host that disclosed it, scope-enforced "
                   "and proxied. A match promotes the candidate to a 'validated' "
                   "finding with the request/response as proof; a non-match leaves it "
                   "a candidate (never cleared). Bounded (top candidates only).")
@click.option("--probe-files/--no-probe-files", "probe_files", default=True, show_default=True,
              help="For a web target, probe a short curated list of sensitive paths "
                   "(.git/config, .env, backups, private keys, server-status, …) "
                   "against each live host, scope-enforced and proxied. A path is "
                   "reported ONLY when the response body matches that file's content "
                   "signature (a bare 200 / soft-404 never counts).")
@click.option("--scan-ua", "scan_ua", default=None,
              help="Send this User-Agent on httpx/nuclei probes so an authorized "
                   "client can allowlist drag0n's traffic in their WAF. This "
                   "IDENTIFIES the scan; it does not evade or bypass any control.")
@click.option("--scan-header", "scan_headers", multiple=True, metavar="'Name: Value'",
              help="Add an identifying header to httpx/nuclei probes (repeatable), "
                   "e.g. --scan-header 'X-Drag0n-Engagement: ust-2026', for the "
                   "client to allowlist or filter their logs by. Not an evasion knob.")
@click.option("--subdomains/--no-subdomains", default=True, show_default=True,
              help="For a web target, discover in-scope subdomains (passive: DNS "
                   "resolution + crt.sh when online, built-in/wordlist/CT-cache "
                   "offline) and probe the ones that resolve and pass scope. Set "
                   "DRAG0N_SUBS_WORDLIST / DRAG0N_SUBS_CT_CACHE for extra sources.")
@click.option("--fanout/--no-fanout", default=True, show_default=True,
              help="For a web target, expand the probe set with in-scope hosts named "
                   "on each target's TLS certificate (Subject Alternative Names), so "
                   "sibling hosts on the same cert get the full tool set. Scope is the "
                   "hard gate: out-of-scope and wildcard SANs are observed but never "
                   "probed. One level deep, capped at 50 new hosts.")
@click.option("--proxy", "proxy_mode", type=click.Choice(["auto", "none"]), default="none",
              show_default=True,
              help="'auto' starts the scope-enforcing proxy for you (web targets): it "
                   "serializes your scope, runs tools/scope_proxy.py on a free local "
                   "port bound to the run dir, routes httpx/nuclei/banner through it, "
                   "and stops it when done — one command instead of a second terminal. "
                   "'none' (default) expects DRAG0N_HTTP_PROXY to point at a proxy you "
                   "started. Scope enforcement is identical either way.")
@click.option("--only", "only_tools", default=None,
              help="Run ONLY these steps (comma-separated), e.g. --only subdomains,httpx "
                   "for a fast recon+probe pass with no port scan or nuclei. Valid names: "
                   "subdomains, portscan, naabu, httpx, nuclei, semgrep, trivy, grype, syft, "
                   "vulnhuntr. Deselected steps are disclosed as skipped in the report.")
@click.option("--skip", "skip_tools", default=None,
              help="Skip these steps (comma-separated), e.g. --skip portscan,nuclei. Same "
                   "names as --only. Deselected steps are disclosed as skipped.")
@click.option("--sbom", "sbom_path", default=None,
              help="Also write a CycloneDX SBOM artifact to this path (image targets only).")
@click.option("--min-confidence", default=0.0, type=float, show_default=True,
              help="Hide findings below this confidence (0.0-1.0) from the "
                   "table and SARIF. They remain in the database.")
@click.option("--verify", is_flag=True, default=False,
              help="Enable LLM verification (Phase 4b). Uses the Router "
                   "verifier role; billable — spends against --spend-cap.")
@click.option("--spend-cap", default=10.0, type=float, show_default=True,
              help="LLM spend cap in USD for the verifier (Phase 4b). "
                   "Effective cap = min(scope.limits.spend_cap_usd, --spend-cap).")
@click.option("--sarif", "sarif_path", default=None,
              help="Write findings as SARIF 2.1 to this path.")
@click.option("--report", "report_path", default=None,
              help="Write a human-readable Markdown run report to this path. "
                   "If the path ends in .pdf and a renderer (pandoc/weasyprint/"
                   "typst) is installed, emit a PDF; otherwise write a .md next "
                   "to it and print a note.")
@click.option("--html", "html_path", default=None,
              help="Write a self-contained HTML run report to this path. "
                   "Inline CSS only, no external resources — opens fully offline.")
@click.option("--lang", "lang", type=click.Choice(["en", "ar"]), default="en",
              show_default=True,
              help="Report language. 'ar' renders an Arabic (right-to-left) "
                   "report from the same facts; identifiers stay verbatim.")
@click.option("--exploit", is_flag=True, default=False,
              help="Run drag0n's gated autonomous operator loop (interlock + "
                   "HITL + audit). Requires scope.exploitation.allow_exploitation "
                   "AND exploitation.authorized_by AND --exploit; otherwise "
                   "everything is blocked and logged (report-only).")
@click.option("--dry-run", is_flag=True, default=False,
              help="With --exploit: show broker decisions only; execute nothing.")
@click.option("--confirm-state-changing", is_flag=True, default=False,
              help="With --exploit: additionally attempt non-destructive "
                   "state-changing confirmation probes (e.g. POST) for web "
                   "findings whose evidence indicates a state-changing "
                   "endpoint. Requires scope.exploitation.allow_state_changing "
                   "to be true; every such probe requires explicit per-action "
                   "HITL approval and destructive actions are always blocked. "
                   "Without this flag, --exploit stays read-only (Phase 4a).")
@click.option("--artifacts-dir", default="drag0n_run_artifacts", show_default=True,
              help="Directory for the append-only exploit audit JSONL.")
@click.option("--run-dir", "run_dir_opt", default=None,
              help="Runner run directory (runs/<name>) to write findings + ledger "
                   "into. Default: inferred from --scope when it sits inside a "
                   "runner run (a scope.json next to state.json), else a new "
                   "runs/<run_id>. Evidence IDs link from that run's audit.jsonl.")
@click.option("--no-default-excludes", "no_default_excludes", is_flag=True, default=False,
              help="For a code/path scan, do NOT auto-exclude byproduct/dep dirs "
                   "(drag0n_run_artifacts/, .venv, caches). By default those are "
                   "skipped and disclosed; use this to scan the entire tree.")
def scan(target, scope_path, db_path, severity, tags, sg_config, deep, correlate, validate_cves, probe_files, scan_ua, scan_headers, subdomains, fanout, proxy_mode, only_tools, skip_tools, sbom_path, min_confidence, verify, spend_cap, sarif_path, report_path, html_path, lang, exploit, dry_run, confirm_state_changing, artifacts_dir, run_dir_opt, no_default_excludes):
    """Scan TARGET.

    TARGET is a URL/host (portscan + httpx probe + banner + nuclei), a local
    repo path (semgrep [+vulnhuntr with --deep]), or a container image
    (trivy/grype/syft via ``image:`` ref). Enforces the scope gate before any
    scanner runs.
    """
    sc = _load_scope(scope_path)
    ok, reason = sc.check(target)
    if not ok:
        err.print(f"[bold red]REFUSED[/] '{target}': {reason}")
        err.print("drag0n will not act on a target outside scope.yaml.")
        sys.exit(1)
    console.print(f"[green]IN SCOPE[/] '{target}' — {reason}\n")

    # Print grype DB build date if available (always shown per AGENTS.md Rule 9).
    from drag0n_engine.adapters import grype as _grype_mod
    _gs = _grype_mod.db_status()
    if _gs:
        built = _gs.get("built", "unknown")
        valid = _gs.get("valid", False)
        max_age = sc.limits.grype_max_db_age_days
        if valid:
            db_status_msg = f"grype DB built {built[:10]}"
        else:
            db_status_msg = f"grype DB built {built[:10]} (EXPIRED, max age {max_age} days)"
        console.print(f"[dim]{db_status_msg}[/]")

    # Findings + ledger go into the cyber-ops RUNNER's run dir so the runner's
    # gates and the dual-graph see what the scan produced, and evidence IDs link
    # from that run's audit.jsonl. Resolve which run dir:
    #   1. explicit --run-dir wins;
    #   2. else if --scope is a scope.json inside an existing runner run (a dir
    #      that also holds state.json), write INTO that run — this is the real
    #      engagement flow (runner init my-run → scope_proxy --audit
    #      runs/my-run/audit.jsonl → drag0n scan --scope runs/my-run/scope.json);
    #   3. else mint a fresh runs/<run_id> under the runner root.
    # Without (2), the scan wrote to an orphaned random run dir with no audit.jsonl,
    # so wire_findings linked 0 and the runner's RECON gate stayed empty (agy C).
    runs_root = Path(os.getenv("DRAG0N_RUNS_ROOT", str(Path(__file__).resolve().parent.parent / "runs")))
    scope_parent = Path(scope_path).resolve().parent
    if run_dir_opt:
        run_dir = Path(run_dir_opt)
        run_id = run_dir.name
    elif (scope_parent / "state.json").exists():
        run_dir = scope_parent
        run_id = run_dir.name
    else:
        run_id = uuid.uuid4().hex[:12]
        run_dir = runs_root / run_id
    artifacts_dir_base = artifacts_dir  # save base before joining (exploit audit, reports)
    # Per-run artifacts dir (reports + exploit audit) honors --artifacts-dir.
    artifacts_dir = os.path.join(artifacts_dir, run_id)
    (run_dir / "findings").mkdir(parents=True, exist_ok=True)
    store = FindingStore(db_path, run_dir=run_dir)

    tool_opts = {
        "nuclei": {k: v for k, v in (("severity", severity), ("tags", tags)) if v},
        "semgrep": {"config": sg_config},
    }
    if sbom_path:
        tool_opts["syft"] = {"sbom_path": sbom_path}
    # Identifiable-access: thread an operator-supplied User-Agent / headers into
    # the HTTP probes so an authorized client can allowlist drag0n at their WAF.
    # Opt-in; honest labelling, not evasion (see drag0n_engine/scan_identity.py).
    if scan_ua or scan_headers:
        from .scan_identity import identify_args, HeaderFormatError
        try:
            ident = identify_args(scan_ua, scan_headers)
        except HeaderFormatError as e:
            err.print(f"[bold red]{e}[/]")
            sys.exit(2)
        for _t in ("httpx", "nuclei"):
            _opts = tool_opts.setdefault(_t, {})
            _opts["extra_args"] = list(_opts.get("extra_args") or []) + ident
    scan_status: dict = {}
    # --proxy auto: start the scope-enforcing proxy ourselves for a web target
    # and route the probes through it for the length of the scan. No-op for code
    # or image targets (they don't use the HTTP proxy).
    import contextlib as _ctx
    if proxy_mode == "auto" and not looks_like_path(target) and not target.startswith("image:"):
        from .autoproxy import scope_proxy_process
        proxy_cm = scope_proxy_process(sc, run_dir,
                                       on_event=lambda m: console.print(f"[dim]{m}[/]"))
    else:
        proxy_cm = _ctx.nullcontext()
    try:
        with proxy_cm:
            findings, tool_errors = supervise(
                target, sc, tool_opts=tool_opts, deep=deep, sbom=bool(sbom_path),
                artifacts_dir=artifacts_dir,
                on_event=lambda m: console.print(f"[dim]{m}[/]"),
                status=scan_status,
                enum_subdomains=subdomains,
                fanout_san=fanout,
                only={t.strip() for t in only_tools.split(",") if t.strip()} if only_tools else None,
                skip={t.strip() for t in skip_tools.split(",") if t.strip()} if skip_tools else None,
                apply_default_excludes=not no_default_excludes,
            )

            # Auto version->CVE correlation: read any product/version the target
            # already disclosed (Server header, tech-detect, error-page footer)
            # from the findings we just collected, and add the known CVEs for that
            # version as *candidate* findings via grype's offline DB. Sends nothing
            # extra to the target. A version match is candidate-only (applicability
            # is config-dependent). Best effort: if grype/its DB is unavailable,
            # log and continue — never abort the scan over this optional step.
            # Runs INSIDE the proxy context so targeted validation (next) can reuse
            # the same scope proxy.
            if correlate:
                from .adapters import cve_match as _cve
                cve_findings = _cve.correlate_findings(
                    findings, artifacts_dir=artifacts_dir, status=scan_status,
                    on_event=lambda m: console.print(f"[dim]{m}[/]"))
                if cve_findings:
                    findings.extend(cve_findings)
                    console.print(f"[green]correlation:[/] added {len(cve_findings)} "
                                  f"known CVE(s) from disclosed version(s) (candidate)")

            # Targeted validation: promote the weightiest version->CVE candidates
            # (KEV>EPSS>CVSS) to 'validated' by running each CVE's OWN nuclei
            # template against the host that disclosed it — through THIS scope
            # proxy, so it stays up for the run. A match = reproducible proof; a
            # non-match leaves the candidate a candidate (never cleared). Opt out
            # with --no-validate. Best-effort: a failure here must never abort or
            # alter the scan (honest-verification invariant).
            if validate_cves and not looks_like_path(target) and not target.startswith("image:"):
                try:
                    from .targeted_validation import validate as _tv
                    tv_findings = _tv(
                        findings, sc, run_dir=run_dir,
                        artifacts_dir=artifacts_dir,
                        on_event=lambda m: console.print(f"[dim]{m}[/]"))
                except Exception as exc:   # validation must never abort the scan
                    tv_findings = []
                    console.print(f"[dim]targeted-validation: skipped ({exc})[/]")
                if tv_findings:
                    findings.extend(tv_findings)
                    _nval = sum(1 for f in tv_findings if f.status == "validated")
                    if _nval:
                        console.print(f"[green]targeted-validation:[/] {_nval} candidate(s) "
                                      f"promoted to validated with proof")

            # Exposed-file probe: curated sensitive paths vs each live host,
            # through THIS scope proxy, reported only on a content-signature
            # match (soft-404 safe). Opt out with --no-probe-files. Best-effort.
            if probe_files and not looks_like_path(target) and not target.startswith("image:"):
                try:
                    from .exposed_files import probe as _probe_files
                    ef_findings = _probe_files(
                        findings, sc, run_dir=run_dir,
                        on_event=lambda m: console.print(f"[dim]{m}[/]"))
                except Exception as exc:   # probing must never abort the scan
                    ef_findings = []
                    console.print(f"[dim]exposed-files: skipped ({exc})[/]")
                if ef_findings:
                    findings.extend(ef_findings)
                    console.print(f"[green]exposed-files:[/] {len(ef_findings)} "
                                  f"sensitive file(s)/endpoint(s) exposed")
    except ScopeError as e:
        err.print(f"[bold red]{e}[/]")
        sys.exit(1)
    except FileNotFoundError as e:
        err.print(f"[bold red]Tool not installed:[/] {e}")
        sys.exit(3)
    except RuntimeError as e:   # e.g. --proxy auto could not start the proxy
        err.print(f"[bold red]{e}[/]")
        sys.exit(3)

    # Persist scan coverage to the run dir NOW, before any later step can exit,
    # so that a later `drag0n report --run-dir` can disclose which scanners ran
    # or errored. Without this, an incomplete scan (e.g. semgrep missing) would
    # read as complete in the run-dir report. (honest-verification invariant.)
    from .report.model import write_scan_status
    write_scan_status(run_dir, target=target, scan_status=scan_status)

    # CVE candidate rollup: collapse many version->CVE candidates for the same
    # product+version into one finding (full CVE list preserved in evidence, any
    # validated CVE cross-referenced), so the report shows one actionable
    # 'upgrade X' item instead of dozens of rows. Presentation only — no status
    # changes, nothing invented. Best-effort: never abort the scan.
    if correlate:
        try:
            from .cve_rollup import rollup as _rollup
            _before = len(findings)
            findings = _rollup(findings)
            if len(findings) != _before:
                _nver = sum(1 for f in findings if (f.evidence or {}).get('type') == 'version-cve-rollup')
                _ndep = sum(1 for f in findings if (f.evidence or {}).get('type') == 'dep-cve-rollup')
                _ncfg = sum(1 for f in findings if (f.evidence or {}).get('type') == 'misconfig-rollup')
                _nsec = sum(1 for f in findings if (f.evidence or {}).get('type') == 'secret-rollup')
                console.print(f"[green]cve-rollup:[/] collapsed findings into "
                              f"{_nver} version + {_ndep} dependency + {_ncfg} misconfig "
                              f"+ {_nsec} secret rollup finding(s)")
        except Exception as exc:
            console.print(f"[dim]cve-rollup: skipped ({exc})[/]")

    # Phase D — base-image end-of-life (image targets only; offline, tag-based).
    # A vuln scanner reports known CVEs; it won't tell you the whole base is EOL and
    # will never be patched. This does, from the image tag.
    if target.startswith("image:"):
        try:
            from .base_image_eol import check as _eol_check
            _eol = _eol_check(target)
            if _eol is not None:
                findings.append(_eol)
                console.print(f"[yellow]base-image:[/] {_eol.title}")
        except Exception as exc:
            console.print(f"[dim]base-image-eol: skipped ({exc})[/]")

    # Phase D-2 — SBOM license-risk flagging (when an SBOM was generated).
    # syft already wrote a CycloneDX SBOM; this reads it and flags copyleft /
    # undeclared-license risk. Offline, pure-logic. License risk is NOT a security
    # vuln, so these land at informational severity with the legal tier named.
    if sbom_path:
        try:
            from .sbom_license import check as _lic_check
            _lic = _lic_check(sbom_path, target)
            for _f in _lic:
                findings.append(_f)
            if _lic:
                console.print(
                    f"[cyan]sbom-license:[/] {len(_lic)} license-risk finding(s)"
                )
        except Exception as exc:
            console.print(f"[dim]sbom-license: skipped ({exc})[/]")

    # Wire findings into the runner's run dir: stamp each with the REAL
    # audit.jsonl evidence IDs for its host, and record discovered endpoints in
    # ledger.json (so the RECON gate + dual-graph see them). Deterministic,
    # run-dir only, never fabricates an evidence ID. (agy U1 blocker C.)
    from .ledger import wire_findings
    _wire = wire_findings(run_dir, findings)
    console.print(
        f"[dim]ledger: linked evidence to {_wire['linked']} finding(s), "
        f"recorded {_wire['endpoints_added']} endpoint(s)[/]"
    )

    # L4 verification pipeline: normalize confidence, dedup, redact secrets,
    # optionally LLM-verify via Router role="verifier".
    # Effective spend cap = min(scope limit, --spend-cap).
    eff_spend_cap = min(sc.limits.spend_cap_usd, spend_cap)
    router = Router(config=RouterConfig.from_env(), spend_cap_usd=eff_spend_cap) if verify else None
    if verify and router is not None:
        # Pre-flight: refuse to verify if the verifier model isn't reachable
        # (offline), so we never silently fall back to a cloud provider or
        # report all-uncertain as if verification ran. Mirrors the --exploit
        # pre-flight check for the operator model.
        ok, why = router.check_model("verifier")
        if not ok:
            console.print("[red]VERIFICATION SKIPPED[/]")
            console.print(f"[red]  verifier model: {why}[/]")
            console.print(
                "[yellow]Offline mode: not falling back to a cloud provider. "
                "Start the local model server and pull the model, or run online.[/]"
            )
            console.print("[red]No findings were LLM-verified.[/]")
            sys.exit(2)
    findings, vinfo = verify_findings(
        findings, min_confidence=min_confidence,
        router=router, verify=verify,
        severity_threshold="medium",
        spend_cap_usd=eff_spend_cap,
    )

    # Get grype DB build date for SARIF run properties.
    grype_db_built = None
    from drag0n_engine.adapters import grype as _grype_mod
    _gs = _grype_mod.db_status()
    if _gs:
        grype_db_built = _gs.get("built")

    # Assign run_id to all findings
    for f in findings:
        f.run_id = run_id

    # Store verified findings.
    for f in findings:
        store.add(f)

    # --exploit: confirm stored findings, then run the operator loop; write
    # reports (with exploitation verdicts) from within _run_exploit_phase.
    if exploit:
        # Use base artifacts_dir (un-joined) so audit log lands at expected
        # top-level path: <base>/artifacts/exploit_audit.jsonl
        _run_exploit_phase(target, sc, artifacts_dir_base, dry_run,
                           store=store, run_id=run_id,
                           report_path=report_path, html_path=html_path,
                           confirm_state_changing=confirm_state_changing, lang=lang)
        store.close()
        return

    # Write the human-readable run report if requested.
    if report_path:
        md = build_report(run_id, store, sc, artifacts_dir=artifacts_dir, lang=lang)
        written = write_report(md, report_path)
        console.print(f"[green]Report written[/] -> {written}")

    if html_path:
        html_doc = build_html(run_id, store, sc, artifacts_dir=artifacts_dir, lang=lang)
        written = write_html(html_doc, html_path)
        console.print(f"[green]HTML report written[/] -> {written}")

    if tool_errors:
        err.print("[bold red]PARTIAL FAILURE[/] some scanners errored:")
        for e in tool_errors:
            err.print(f"  [red]·[/] {e}")
        # Still write SARIF (with invocations marking failures) before exiting.
        if sarif_path:
            write_sarif(findings, sarif_path, tool_errors=tool_errors,
                        hidden_count=vinfo["hidden_count"],
                        grype_db_built=grype_db_built,
                        grype_max_db_age_days=sc.limits.grype_max_db_age_days,
                        verified_count=vinfo.get("verified_count", 0),
                        total_eligible=vinfo.get("total_eligible", 0),
                        verifier_counts=vinfo.get("counts", {}))
            console.print(f"\n[green]SARIF written[/] -> {sarif_path}")
        if verify:
            counts = vinfo.get("counts", {"true_positive": 0, "false_positive": 0, "uncertain": 0, "invalid": 0})
            err.print(f"[dim]verifier: {vinfo.get('verified_count', 0)} of "
                      f"{vinfo['total_eligible']} finding(s)"
                      f"{' (spend cap reached)' if vinfo['verified_count'] < vinfo['total_eligible'] else ''}[/]")
        run_count = sum(1 for f in store.all() if f.run_id == run_id)
        err.print(f"[dim]stored {run_count} finding(s) in {db_path} "
                  f"(run_id={run_id})[/]")
        store.close()
        sys.exit(4)

    if not findings:
        console.print("\n[green]No findings.[/]")
    else:
        from rich.markup import escape as _mesc   # finding text is untrusted: escape it
        findings.sort(key=lambda f: _SEV_ORDER.get(f.severity, 0), reverse=True)
        table = Table(show_header=True, header_style="bold", title=f"{len(findings)} finding(s)")
        table.add_column("severity")
        table.add_column("title")
        table.add_column("where", overflow="fold")
        table.add_column("tool")
        for f in findings:
            style = _SEV_STYLE.get(f.severity, "")
            where = f.evidence.get("matched_at") or f.evidence.get("file") or f.target
            sev_txt = _mesc(f.severity or "?")
            # only wrap in a color tag when we HAVE a style — otherwise "[]x[/]" is
            # invalid markup (unknown severities like grype's 'negligible' crashed here)
            sev_cell = f"[{style}]{sev_txt}[/]" if style else sev_txt
            table.add_row(sev_cell, _mesc(f.title or ""),
                          _mesc(str(where)), _mesc(f.source_tool or ""))
        console.print(table)

    verify_failed = False
    if verify:
        counts = vinfo.get("counts", {"true_positive": 0, "false_positive": 0, "uncertain": 0, "invalid": 0, "errored": 0})
        errored = counts.get("errored", 0)
        err.print(f"[dim]verifier: {vinfo.get('verified_count', 0)} judged -> "
                  f"{counts['true_positive']} true_positive, "
                  f"{counts['false_positive']} false_positive, "
                  f"{counts['uncertain']} uncertain, "
                  f"{counts.get('invalid', 0)} invalid, "
                  f"{errored} errored[/]")
        if errored:
            err.print(f"[bold red]VERIFICATION ERRORS[/] — {errored} of "
                      f"{vinfo.get('total_eligible', 0)} finding(s) could not be "
                      f"verified (model unavailable/errored).")
        if vinfo.get("total_eligible", 0) > 0 and vinfo.get("verified_count", 0) == 0:
            err.print("[bold red]VERIFICATION FAILED[/] — no findings were "
                      "actually verified; treat these results as UNVERIFIED, not "
                      "as reviewed.")
            verify_failed = True

    if sarif_path:
        write_sarif(findings, sarif_path, tool_errors=tool_errors,
                    hidden_count=vinfo["hidden_count"],
                    grype_db_built=grype_db_built,
                    grype_max_db_age_days=sc.limits.grype_max_db_age_days,
                    verified_count=vinfo.get("verified_count", 0),
                    total_eligible=vinfo.get("total_eligible", 0),
                    verifier_counts=vinfo.get("counts", {}))
        console.print(f"\n[green]SARIF written[/] -> {sarif_path}")

    run_count = sum(1 for f in store.all() if f.run_id == run_id)
    console.print(f"[dim]stored {run_count} finding(s) in {db_path} "
                  f"(run_id={run_id})[/]")
    store.close()

    # Findings are stored and reported, but if verification was requested and
    # nothing could actually be verified, exit non-zero so a caller/CI never
    # mistakes an unverified run for a verified one.
    if verify_failed:
        sys.exit(2)


@main.command("report")
@click.option("--run-dir", "run_dir", required=True,
              help="Runner run directory (runs/<name>) to build the report from.")
@click.option("--lang", type=click.Choice(["en", "ar"]), default="en", show_default=True,
              help="Report language ('ar' = right-to-left Arabic).")
@click.option("--report", "report_path", default=None,
              help="Write the Markdown report to this path.")
@click.option("--html", "html_path", default=None,
              help="Write the self-contained HTML report to this path.")
@click.option("--engagement", default=None,
              help="Engagement name override (else from scope.json / run name).")
def report_cmd(run_dir, lang, report_path, html_path, engagement):
    """Render a bilingual (en|ar) report for an existing runner run directory.

    Reads findings/*.json + scope.json from the run dir (no re-scan). With no
    --report/--html, writes both report.<lang>.md and report.<lang>.html into
    the run dir. The runner JSON store is thinner than a full drag0n scan
    (proof-gated essentials, not full adapter evidence)."""
    from .report.model import extract_model_from_run_dir
    from .report.report import render_markdown, write_report
    from .report.html import render_html, write_html
    model = extract_model_from_run_dir(run_dir, engagement=engagement)
    if not report_path and not html_path:
        report_path = os.path.join(run_dir, f"report.{lang}.md")
        html_path = os.path.join(run_dir, f"report.{lang}.html")
    if report_path:
        write_report(render_markdown(model, lang), report_path)
        console.print(f"[green]Report written[/] -> {report_path}")
    if html_path:
        write_html(render_html(model, lang), html_path)
        console.print(f"[green]HTML report written[/] -> {html_path}")
    console.print(f"[dim]{model.total} finding(s) from {run_dir} (lang={lang})[/]")


@main.command("assess")
@click.option("--run-dir", "run_dir", required=True,
              help="Runner run directory (runs/<name>) to assess.")
@click.option("--lang", type=click.Choice(["en", "ar"]), default="en", show_default=True,
              help="Assessment language ('ar' = right-to-left Arabic).")
@click.option("--out", "out_path", default=None,
              help="Write the assessment Markdown here (default: run-dir/assessment.<lang>.md).")
@click.option("--engagement", default=None,
              help="Engagement name override (else from scope.json / run name).")
@click.option("--offline", is_flag=True,
              help="Enable offline local-model enrichment of the executive summary "
                   "(fail-closed; never changes verdicts/counts; secrets never sent).")
def assess_cmd(run_dir, lang, out_path, engagement, offline):
    """Agent-written bilingual assessment: executive summary + prioritised findings.

    Deterministic by default. With --offline, an available local model enriches ONLY
    the executive-summary prose; it never changes a verdict, severity, or count, and
    it falls closed to the deterministic text on any problem. The authoritative
    counts are always rendered deterministically."""
    import dataclasses as _dc
    from .report.model import extract_model_from_run_dir
    from .report_agent import build_assessment, render_assessment_markdown
    model = extract_model_from_run_dir(run_dir, engagement=engagement)
    router = None
    if offline:
        try:
            from .router import Router, RouterConfig
            router = Router(_dc.replace(RouterConfig.from_env(), offline=True))
        except Exception as e:  # noqa: BLE001
            console.print(f"[yellow]offline enrichment unavailable ({e}); using deterministic text[/]")
    a = build_assessment(model, lang=lang, router=router)
    md = render_assessment_markdown(model, a, lang)
    out_path = out_path or os.path.join(run_dir, f"assessment.{lang}.md")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(md)
    console.print(f"[green]Assessment written[/] -> {out_path}  "
                  f"[dim](exec summary: {a.source}; {model.total} finding(s), lang={lang})[/]")


@main.command("diff")
@click.argument("run_a")
@click.argument("run_b")
@click.option("--lang", type=click.Choice(["en", "ar"]), default="en", show_default=True,
              help="Diff report language ('ar' = right-to-left Arabic).")
@click.option("--md", "md_path", default=None, help="Write the Markdown diff to this path.")
@click.option("--html", "html_path", default=None, help="Write the HTML diff to this path.")
def diff_cmd(run_a, run_b, lang, md_path, html_path):
    """Compare two run directories and show what changed between them.

    RUN_A is the baseline (older) run dir, RUN_B the newer. Matches findings on a
    stable semantic key (not their random ids), then reports what is new,
    resolved, or changed since RUN_A — with highlights for a CVE newly confirmed,
    a component version upgraded, or a host newly WAF-blocked. Reads
    findings/*.json + scan_status.json from each run dir; never re-scans."""
    from .report.model import findings_from_run_dir, read_scan_status
    from .scan_diff import diff as _diff, render_markdown, render_html

    a_f, b_f = findings_from_run_dir(run_a), findings_from_run_dir(run_b)
    if not os.path.isdir(os.path.join(run_a, "findings")):
        err.print(f"[bold red]No findings/ in {run_a}[/] — is it a drag0n run dir?")
        sys.exit(2)
    if not os.path.isdir(os.path.join(run_b, "findings")):
        err.print(f"[bold red]No findings/ in {run_b}[/] — is it a drag0n run dir?")
        sys.exit(2)

    res = _diff(a_f, b_f,
                a_name=os.path.basename(os.path.normpath(run_a)),
                b_name=os.path.basename(os.path.normpath(run_b)),
                a_status=read_scan_status(run_a), b_status=read_scan_status(run_b))

    console.print(f"[bold]diff[/] {res.a_name} \u2192 {res.b_name}: "
                  f"[green]{len(res.new)} new[/], [cyan]{len(res.resolved)} resolved[/], "
                  f"[yellow]{res.changed_count} changed[/], {res.unchanged} unchanged"
                  + (f", [magenta]{res.unconfirmed_count} no-longer-observed[/]"
                     if res.unconfirmed else ""))
    if res.highlights:
        console.print(f"\n[bold]Highlights[/]")
        for h in res.highlights:
            console.print(f"  {h}")
    if res.new:
        console.print(f"\n[bold]New[/]")
        for f in res.new:
            console.print(f"  [{f.severity}] {f.title} — {_sd_host(f)}")
    if res.resolved:
        console.print(f"\n[bold]Resolved[/] [dim](confirmed — gone under equal/better coverage)[/]")
        for f in res.resolved:
            console.print(f"  [{f.severity}] {f.title} — {_sd_host(f)}")
    if res.unconfirmed:
        console.print(f"\n[bold]No longer observed[/] [dim](coverage changed — NOT confirmed fixed)[/]")
        for f, reason in res.unconfirmed:
            console.print(f"  [{f.severity}] {f.title} — {_sd_host(f)} [dim]({reason})[/]")
    if res.changed:
        console.print(f"\n[bold]Changed[/]")
        for c in res.changed:
            console.print(f"  {c.after.title} — {_sd_host(c.after)}: {'; '.join(c.reasons)}")

    if not md_path and not html_path:
        md_path = os.path.join(run_b, f"diff-from-{res.a_name}.{lang}.md")
        html_path = os.path.join(run_b, f"diff-from-{res.a_name}.{lang}.html")
    if md_path:
        with open(md_path, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(res, lang))
        console.print(f"\n[green]diff written[/] -> {md_path}")
    if html_path:
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(render_html(res, lang))
        console.print(f"[green]HTML diff written[/] -> {html_path}")


def _sd_host(f):
    from .scan_diff import _host
    return _host(f)


@main.command("crawl")
@click.argument("target")
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
@click.option("--depth", default=3, show_default=True, type=int,
              help="Maximum crawl depth.")
@click.option("--max-endpoints", default=500, show_default=True, type=int,
              help="Cap on in-scope endpoints kept (surface marked partial if hit).")
def crawl_cmd(target: str, scope_path: str, depth: int, max_endpoints: int) -> None:
    """Map a web target's attack surface (DAST B2.1 — discovery only, no payloads).

    Crawls TARGET through the scope proxy and prints the in-scope endpoints and
    injectable parameters it found, plus how many out-of-scope URLs it refused to
    follow. Sends no attack payloads and changes no state; this is the map the
    active checks (B2.2+) will work from. Scope is the hard gate — nothing outside
    scope.yaml is ever added to the surface."""
    from .adapters import katana

    sc = _load_scope(scope_path)
    try:
        res = katana.crawl(target, sc, max_depth=depth, max_endpoints=max_endpoints)
    except ScopeError as e:
        err.print(f"[bold red]Scope error:[/] {e}")
        sys.exit(2)

    if not res.ok:
        for f in res.findings:
            console.print(f"[yellow]⚠ {f.title}[/]")
            console.print(f"  [dim]{f.description}[/]")
        sys.exit(1)

    params = [p for p in res.points if p.param]
    console.print(f"[bold]crawl[/] {target}: [green]{res.reached} in-scope endpoint(s)[/], "
                  f"[cyan]{len(params)} injectable parameter(s)[/], "
                  f"[dim]{res.out_of_scope_skipped} out-of-scope URL(s) refused[/]")
    if res.endpoints:
        console.print("\n[bold]Endpoints[/]")
        for u in res.endpoints[:40]:
            console.print(f"  {u}")
        if len(res.endpoints) > 40:
            console.print(f"  [dim]... and {len(res.endpoints) - 40} more[/]")
    if params:
        console.print("\n[bold]Injectable parameters[/] [dim](method · param @ location)[/]")
        for p in params[:40]:
            console.print(f"  {p.method} · [cyan]{p.param}[/] @ {p.location} — {p.url}")
        if len(params) > 40:
            console.print(f"  [dim]... and {len(params) - 40} more[/]")


def _jwt_claims_hint(bearer: str) -> str:
    """Decode a JWT's public claims (iss/aud/role) WITHOUT verifying — a hygiene aid
    so the operator can eyeball whether a token is meant for this target before it is
    sent. Never returns or logs the token itself. '' if the value isn't a JWT."""
    import base64 as _b64
    import json as _json
    parts = (bearer or "").split(".")
    if len(parts) != 3:
        return ""
    try:
        pad = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = _json.loads(_b64.urlsafe_b64decode(pad))
    except Exception:
        return ""
    bits = [f"{k}={claims[k]}" for k in ("iss", "aud", "role") if claims.get(k)]
    return " ".join(bits)


def _execute_dast(target, sc, auth, authed, auth2, allow_sc,
                  depth, max_endpoints, max_requests, headless, seed_urls=(),
                  oob_mode="none", oob_collector="", allow_oob_exploit=False,
                  crawl_timeout=600):
    """Run the crawl + active checks (inside the proxy context if one is active)."""
    from .adapters import katana
    from .dast.active import run_active_checks
    from .dast.blind import run_blind_sqli
    from .dast.http import make_sender

    try:
        crawl = katana.crawl(target, sc, max_depth=depth, max_endpoints=max_endpoints,
                             headers=auth or None, headless=headless, timeout=crawl_timeout)
    except ScopeError as e:
        err.print(f"[bold red]Scope error:[/] {e}")
        sys.exit(2)
    # The crawler can be unavailable (katana missing) or error out. This used to
    # hard-abort the scan — but a spec-described API (every FastAPI app, so YCTP)
    # can be mapped from its OpenAPI spec below, and an operator can feed endpoints
    # via --seed-url. So degrade gracefully: keep the crawl gap as an HONEST
    # coverage finding and proceed on the spec/seed surface; only abort later if
    # NOTHING yields a testable point (a coverage gap, never a clean result).
    crawl_gap_findings: list = []
    if not crawl.ok:
        crawl_gap_findings = list(crawl.findings)
        for f in crawl.findings:
            console.print(f"[yellow]⚠ {f.title}[/]\n  [dim]{f.description}[/]")
        console.print("[dim]crawler unavailable — trying the API's OpenAPI spec and any "
                      "--seed-url endpoints instead (coverage gap recorded, not a clean result).[/]")
    crawl_points = list(crawl.points) if crawl.ok else []

    params = [p for p in crawl_points if p.param]
    auth_note = f"[green]authenticated[/] ({len(auth)} header(s))" if authed else "unauthenticated"
    _reached = getattr(crawl, "reached", 0) if crawl.ok else 0
    _oos = getattr(crawl, "out_of_scope_skipped", 0)
    console.print(f"[bold]dast[/] {target} [{auth_note}]: surface = {_reached} endpoint(s), "
                  f"{len(params)} parameter(s); {_oos} out-of-scope refused")

    send = make_sender(sc, extra_headers=auth or None)

    # B2.8/B2.9 — import the API's own OpenAPI/Swagger spec (FastAPI/YCTP etc.)
    # for complete parameter discovery a crawler can't get. Fetched DIRECT (not
    # through the proxy, which chokes on large specs); scope.check still gates it.
    from .dast.openapi import discover as _oa_discover
    oa_send = make_sender(sc, extra_headers=auth or None, direct=True)
    oa_points, oa_finding = _oa_discover(target, oa_send)
    points = list(crawl_points)
    _seen_pts = {(p.method, p.url, p.param, p.location) for p in points}
    for p in oa_points:
        k = (p.method, p.url, p.param, p.location)
        if k not in _seen_pts:
            _seen_pts.add(k)
            points.append(p)
    if oa_finding is not None and oa_finding.evidence.get("found"):
        oa_params = len([p for p in oa_points if p.param])
        console.print(f"[dim]openapi: {oa_finding.title} (+{oa_params} injectable point(s))[/]")
    elif oa_finding is not None:
        # honesty: say we looked and didn't find one (never silent).
        console.print(f"[dim]openapi: no spec at common paths — API params may be undiscovered[/]")

    # Seed endpoints — URLs the crawler can't reach (SPA routes, spec-less APIs,
    # object-by-id URLs for the IDOR check). Fed via --seed-url/--seed-urls, parsed
    # to injection points, scope-checked, and folded into the surface. This is how a
    # pentester feeds a known endpoint list instead of relying on crawl recall.
    if seed_urls:
        seed_pts, seed_in, seed_refused = katana.points_from_seeds(seed_urls, sc, base=target)
        added = 0
        for p in seed_pts:
            k = (p.method, p.url, p.param, p.location)
            if k not in _seen_pts:
                _seen_pts.add(k)
                points.append(p)
                added += 1
        msg = f"seed: +{added} injection point(s) from {seed_in} in-scope seed URL(s)"
        if seed_refused:
            msg += f"; {seed_refused} out-of-scope refused"
        console.print(f"[dim]{msg}[/]")

    # If the crawler was unavailable AND the spec import and seeds produced nothing,
    # there is genuinely no surface to test — say so honestly and stop, rather than
    # "scanning" an empty set (a coverage gap, never a clean result).
    if not points:
        console.print("[yellow]⚠ No attack surface could be mapped[/] — crawler "
                      "unavailable, no OpenAPI spec found, and no --seed-url given. "
                      "Nothing was tested; this is a coverage gap, not a clean result.")
        sys.exit(1)

    # Static-asset / CDN-infra params are not injectable application surface: a
    # ?ver= cache-buster on a .css or Cloudflare's ?ray= on /cdn-cgi/ has no
    # server-side query handling, so probing it only manufactures false positives
    # (a time/reflection "signal" that is pure jitter — the exact cause of the
    # bogus 'validated SQLi' on a CDN main.js). Exclude them from ALL active
    # injection checks here (one place → every check benefits) and disclose the
    # exclusion as a coverage finding — excluded, never counted as "clean".
    from .dast.http import is_probably_static
    _n_before = len(points)
    static_points = [p for p in points if is_probably_static(p.url)]
    points = [p for p in points if not is_probably_static(p.url)]
    static_excluded = _n_before - len(points)
    if static_excluded:
        console.print(f"[dim]surface: {static_excluded} param(s) on static assets / CDN "
                      f"infra excluded from injection checks (not injectable surface).[/]")

    res = run_active_checks(points, sc, send,
                            max_requests=max_requests, allow_state_changing=allow_sc)
    res.findings.extend(crawl_gap_findings)   # keep the crawl coverage gap visible
    if static_excluded:
        from urllib.parse import urlparse as _up
        _hosts = sorted({_up(p.url).path for p in static_points})[:6]
        res.findings.append(Finding(
            title="DAST static-asset exclusion",
            target="(surface filtering)", source_tool="dast",
            evidence={"type": "coverage", "stage": "surface-filter",
                      "static_excluded": static_excluded,
                      "sample_paths": _hosts},
            severity="informational", confidence=0.9, status="candidate",
            description=(f"{static_excluded} discovered param(s) sit on static assets "
                         f"(.js/.css/images/fonts) or CDN infrastructure (/cdn-cgi/) and were "
                         f"EXCLUDED from active injection checks — these endpoints have no "
                         f"server-side query handling, so a time/reflection signal on them is "
                         f"network jitter, not a vulnerability. Excluded as not-injectable "
                         f"surface, NOT tested clean."),
        ))
    if oa_finding is not None:
        res.findings.append(oa_finding)
    # B2.3 — blind SQLi (boolean + time differential) for the silent cases.
    blind_res = run_blind_sqli(points, sc, send,
                               max_requests=max_requests, allow_state_changing=allow_sc)
    res.findings.extend(blind_res.findings)
    res.inconclusive += blind_res.inconclusive
    res.skipped_state_changing += blind_res.skipped_state_changing
    res.auth_required += blind_res.auth_required
    res.capped = res.capped or blind_res.capped

    # B2.19 — NoSQL injection (error-based + boolean reproduction; in-contract).
    from .dast.nosqli import run_nosqli_checks
    nosql_res = run_nosqli_checks(points, sc, send, max_requests=max_requests,
                                  allow_state_changing=allow_sc)
    res.findings.extend(nosql_res.findings)
    res.inconclusive += nosql_res.inconclusive
    res.auth_required += nosql_res.auth_required
    res.capped = res.capped or nosql_res.capped

    # B2.20 — UNION-based SQLi confirmation (in-band marker reflection; in-contract).
    from .dast.union import run_union_sqli
    union_res = run_union_sqli(points, sc, send, max_requests=max_requests,
                               allow_state_changing=allow_sc)
    res.findings.extend(union_res.findings)
    res.inconclusive += union_res.inconclusive
    res.auth_required += union_res.auth_required
    res.capped = res.capped or union_res.capped

    # B2.18 — open redirect (one benign off-origin probe per query point; no evasion).
    # Uses a NON-following sender so the 3xx Location is visible, not auto-followed.
    from .dast.redirect import run_redirect_checks
    redir_send = make_sender(sc, extra_headers=auth or None, follow_redirects=False)
    redir_res = run_redirect_checks(points, sc, redir_send,
                                    max_requests=max_requests, allow_state_changing=allow_sc)
    res.findings.extend(redir_res.findings)
    res.inconclusive += redir_res.inconclusive
    res.auth_required += redir_res.auth_required
    res.capped = res.capped or redir_res.capped

    # B2.5 — out-of-band checks via drag0n's OWN built-in HTTP collector (offline-safe:
    # no DNS, no interactsh, no internet). SSRF is in-contract; blind cmdi is the gated
    # exploit tier (off unless --confirm-oob-exploit AND scope allow_oob_exploit).
    if oob_mode == "auto":
        from urllib.parse import urlparse as _urlparse

        from .dast.oob import BuiltinHTTPCollector, run_cmdi_oob, run_ssrf_oob
        # If the operator advertises a reachable address (e.g. the docker-host IP so a
        # containerised target can call back), bind all interfaces on that port; else
        # bind loopback and advertise 127.0.0.1 (works when the target runs on this host).
        _oob_port = (_urlparse(oob_collector).port or 0) if oob_collector else 0
        collector = BuiltinHTTPCollector(
            advertise_base=oob_collector,
            bind_host="0.0.0.0" if oob_collector else "127.0.0.1", port=_oob_port)
        console.print(f"[dim]oob: built-in HTTP collector advertising {collector.advertise} "
                      f"(offline, no interactsh/DNS; the target must be able to reach this "
                      f"address — for a container pass --oob-collector http://<host-ip>:<port>)[/]")
        try:
            for runner, kw in ((run_ssrf_oob, {}),
                               (run_cmdi_oob, {"allow_oob_exploit": allow_oob_exploit})):
                r = runner(points, sc, send, collector, max_requests=max_requests,
                           allow_state_changing=allow_sc, **kw)
                res.findings.extend(r.findings)
                res.inconclusive += r.inconclusive
                res.auth_required += r.auth_required
                res.capped = res.capped or r.capped
        finally:
            collector.close()

    # B2.4b — IDOR/access-control, only with a second identity (A vs B vs unauth).
    if auth2:
        if not authed:
            console.print("[yellow]--auth2-* ignored:[/] IDOR needs a FIRST identity too "
                          "(--auth-* / $DRAG0N_AUTH_*). Skipping access-control check.")
        else:
            from .dast.access import run_idor_checks
            send_b = make_sender(sc, extra_headers=auth2)
            send_unauth = make_sender(sc)   # no session
            idor_res = run_idor_checks(points, sc, send, send_b, send_unauth,
                                       max_requests=max_requests)
            res.findings.extend(idor_res.findings)
            res.inconclusive += idor_res.inconclusive
            res.capped = res.capped or idor_res.capped
            console.print("[dim]access-control: ran IDOR three-way check with a second identity[/]")

    # Collapse near-identical candidates that differ only by a query value (one
    # reflected ?p= param reported once per post id) so the summary and the stored
    # findings show one finding per distinct (check, param, endpoint), not dozens.
    from .dast.active import coalesce_findings
    res.findings = coalesce_findings(res.findings)

    vulns = [f for f in res.findings if f.evidence.get("type", "").startswith("dast-")]
    validated = [f for f in vulns if f.status == "validated"]
    console.print(f"[bold]active checks:[/] [red]{len(validated)} validated[/], "
                  f"{len(vulns) - len(validated)} candidate(s); "
                  f"[yellow]{res.auth_required} auth-blocked (need token)[/], "
                  f"{res.inconclusive} inconclusive, "
                  f"{res.skipped_state_changing} state-changing skipped"
                  + (" [yellow](budget hit — partial)[/]" if res.capped else ""))
    _attempted = len([p for p in points if p.param])
    if res.auth_required and not authed:
        console.print("  [dim]tip: many params sit behind an auth wall — re-run with "
                      "--auth-bearer <token> / --auth-cookie to test them.[/]")
    elif authed and _attempted and res.auth_required >= max(10, _attempted) and not validated:
        # A token WAS supplied but ~every tested point still came back 401/403. Almost
        # always an expired/invalid token (short-lived JWT), not a secure API. Say so
        # loudly so "0 validated" is never misread as a clean bill of health.
        console.print("  [bold yellow]⚠ a token was supplied but nearly every tested point "
                      "was auth-blocked[/] — the token is most likely expired or invalid "
                      "(short-lived JWT?). Re-mint a fresh token and re-run. These are "
                      "ABSTENTIONS, not a clean result.")
    for f in sorted(vulns, key=lambda x: 0 if x.status == "validated" else 1):
        tag = "[red]VALIDATED[/]" if f.status == "validated" else "[yellow]candidate[/]"
        cc = f.evidence.get("coalesced_count")
        suffix = f" [dim](×{cc} URLs, same param)[/]" if cc else ""
        console.print(f"  {tag} [{f.severity}] {f.title}{suffix}")
        console.print(f"    [dim]{f.target}[/]")
        if f.evidence.get("poc"):
            console.print(f"    [dim]poc: {f.evidence['poc']}[/]")
    if not vulns:
        console.print("  [dim]no injection signals on tested parameters "
                      "(abstentions above are NOT clean results)[/]")
    return res


@main.command("dast")
@click.argument("target")
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
@click.option("--depth", default=3, show_default=True, type=int, help="Crawl depth.")
@click.option("--max-endpoints", default=500, show_default=True, type=int,
              help="Cap on in-scope endpoints crawled.")
@click.option("--max-requests", default=500, show_default=True, type=int,
              help="Cap on active-check requests (coverage marked partial if hit).")
@click.option("--crawl-timeout", default=600, show_default=True, type=int,
              help="Seconds the crawler may run before it's stopped. Large sites may need "
                   "more; a partial crawl is salvaged and disclosed if the budget is hit.")
@click.option("--confirm-state-changing", is_flag=True, default=False,
              help="Allow checks on state-changing (POST/body) points. Requires the "
                   "scope to also permit it; off by default. Use only on targets you own.")
@click.option("--auth-cookie", default="", help="Cookie header for an authenticated scan "
              "(e.g. 'session=abc; csrf=xyz'). Prefer $DRAG0N_AUTH_COOKIE to keep it out "
              "of shell history. Credential is never logged or written to findings.")
@click.option("--auth-bearer", default="", help="Bearer token for an authenticated scan "
              "(sent as 'Authorization: Bearer ...'). Prefer $DRAG0N_AUTH_BEARER.")
@click.option("--auth-header", "auth_headers", multiple=True,
              help="Extra 'Header: value' for an authenticated scan (repeatable).")
@click.option("--auth2-cookie", default="", help="Cookie for a SECOND identity, enabling "
              "the IDOR/access-control check (B sees A's resource?). Prefer $DRAG0N_AUTH2_COOKIE.")
@click.option("--auth2-bearer", default="", help="Bearer token for the second identity "
              "(prefer $DRAG0N_AUTH2_BEARER).")
@click.option("--auth2-header", "auth2_headers", multiple=True,
              help="Extra 'Header: value' for the second identity (repeatable).")
@click.option("--headless", is_flag=True, default=False,
              help="Render JavaScript with a headless browser while crawling (needs "
                   "Chromium). Finds more surface on single-page apps / SPAs, slower.")
@click.option("--seed-url", "seed_urls_cli", multiple=True, metavar="URL",
              help="Add an endpoint the crawler can't reach (SPA route, spec-less API, "
                   "object-by-id URL for IDOR). Repeatable; scope-checked like any other. "
                   "Relative paths resolve against TARGET. Include query params to test "
                   "them, e.g. '/rest/products/search?q=1' or '/rest/basket/1'.")
@click.option("--seed-urls", "seed_urls_file", default=None, metavar="FILE",
              help="File of seed endpoint URLs (one per line; '#' comments allowed), "
                   "folded into the surface alongside --seed-url.")
@click.option("--oob", "oob_mode", type=click.Choice(["auto", "none"]), default="none",
              show_default=True,
              help="Out-of-band checks via drag0n's built-in OFFLINE HTTP collector "
                   "(no DNS/interactsh/internet). 'auto' runs SSRF (and gated blind cmdi).")
@click.option("--oob-collector", default="", metavar="URL",
              help="Base URL the TARGET should use to reach the collector, e.g. "
                   "http://172.17.0.1:8899 for a container. Default http://127.0.0.1:<port> "
                   "(works when the target runs on this host).")
@click.option("--confirm-oob-exploit", is_flag=True, default=False,
              help="Enable the OOB EXPLOIT tier (blind command injection). Also requires "
                   "the scope to set allow_oob_exploit:true. Off by default; authorized "
                   "targets only. Benign lookup canaries only, never destructive commands.")
@click.option("--proxy", "proxy_mode", type=click.Choice(["auto", "none"]), default="none",
              show_default=True,
              help="'auto' starts the scope-enforcing proxy for you for this run (one "
                   "command, no separate terminal). 'none' uses $DRAG0N_HTTP_PROXY / a "
                   "proxy you started yourself.")
@click.option("--db", "db_path", default="drag0n_run.db", show_default=True,
              help="SQLite findings store to persist DAST results into.")
@click.option("--run-dir", "run_dir_opt", default=None,
              help="Run directory (runs/<name>) to write findings + ledger into. "
                   "Default: a new runs/dast-<id>. Enables `drag0n report` on this run.")
@click.option("--report", "report_path", default=None, metavar="FILE",
              help="Write a Markdown report of the DAST findings to FILE.")
@click.option("--html", "html_path", default=None, metavar="FILE",
              help="Write an HTML report of the DAST findings to FILE.")
@click.option("--sarif", "sarif_path", default=None, metavar="FILE",
              help="Write a SARIF file of the DAST findings to FILE.")
@click.option("--lang", default="en", show_default=True, type=click.Choice(["en", "ar"]),
              help="Report language (en|ar).")
def dast_cmd(target: str, scope_path: str, depth: int, max_endpoints: int,
             max_requests: int, confirm_state_changing: bool,
             auth_cookie: str, auth_bearer: str, auth_headers,
             auth2_cookie: str, auth2_bearer: str, auth2_headers,
             headless: bool, seed_urls_cli, seed_urls_file: str,
             oob_mode: str, oob_collector: str, confirm_oob_exploit: bool,
             proxy_mode: str, db_path: str, run_dir_opt, report_path,
             html_path, sarif_path, lang: str, crawl_timeout: int) -> None:
    """Crawl TARGET and run non-destructive active checks (DAST B2.1+B2.2).

    Maps the attack surface, then runs reflected-XSS + error-based SQLi checks on
    its in-scope query parameters. Detection-only: inert XSS markers and an
    error-eliciting single quote — nothing that reads or changes data, no evasion.
    candidate→validated only on reproducible proof; blocked/errored probes are
    reported as inconclusive, never 'clean'."""
    from .adapters import katana
    from .dast.active import run_active_checks
    from .dast.blind import run_blind_sqli
    from .dast.http import identity_headers, make_sender

    sc = _load_scope(scope_path)

    # Authenticated scan (B2.4a): env vars take precedence to keep creds out of
    # shell history. Headers are passed to the crawler + sender, never logged.
    auth = identity_headers(
        cookie=os.getenv("DRAG0N_AUTH_COOKIE", auth_cookie),
        bearer=os.getenv("DRAG0N_AUTH_BEARER", auth_bearer),
        header_list=list(auth_headers),
    )
    authed = bool(auth)
    if authed:
        _hint = _jwt_claims_hint(os.getenv("DRAG0N_AUTH_BEARER", auth_bearer))
        if _hint:
            console.print(f"[dim]auth token claims: {_hint} — confirm this identity is "
                          f"meant for {target} (stale token?).[/]")
    auth2 = identity_headers(
        cookie=os.getenv("DRAG0N_AUTH2_COOKIE", auth2_cookie),
        bearer=os.getenv("DRAG0N_AUTH2_BEARER", auth2_bearer),
        header_list=list(auth2_headers),
    )

    # Seed endpoints: combine --seed-url (repeatable) with --seed-urls FILE.
    seed_urls = list(seed_urls_cli)
    if seed_urls_file:
        try:
            with open(seed_urls_file, encoding="utf-8") as fh:
                seed_urls.extend(fh.read().splitlines())
        except OSError as e:
            console.print(f"[yellow]--seed-urls:[/] could not read {seed_urls_file}: {e}")

    # state-changing requires BOTH the CLI flag AND the scope to allow it
    allow_sc = bool(confirm_state_changing and getattr(sc.exploitation, "allow_state_changing", False)) \
        if hasattr(sc, "exploitation") else False
    if confirm_state_changing and not allow_sc:
        console.print("[yellow]--confirm-state-changing ignored:[/] scope does not set "
                      "allow_state_changing. Testing safe methods only.")

    # OOB exploit tier (blind cmdi) requires BOTH the CLI flag AND scope allow_oob_exploit.
    allow_oob_exploit = bool(confirm_oob_exploit and getattr(sc.exploitation, "allow_oob_exploit", False)) \
        if hasattr(sc, "exploitation") else False
    if confirm_oob_exploit and not allow_oob_exploit:
        console.print("[yellow]--confirm-oob-exploit ignored:[/] scope does not set "
                      "allow_oob_exploit. OOB exploit tier (cmdi) stays off; SSRF still runs.")

    # --proxy auto: start the scope-enforcing proxy for this run (one command).
    import contextlib as _ctx
    import tempfile as _tmp
    if proxy_mode == "auto":
        from .autoproxy import scope_proxy_process
        _proxy_cm = scope_proxy_process(sc, _tmp.mkdtemp(prefix="drag0n-dast-"),
                                        on_event=lambda m: console.print(f"[dim]{m}[/]"))
    else:
        _proxy_cm = _ctx.nullcontext()
    with _proxy_cm:
        res = _execute_dast(target, sc, auth, authed, auth2, allow_sc,
                            depth, max_endpoints, max_requests, headless, seed_urls,
                            oob_mode, oob_collector, allow_oob_exploit,
                            crawl_timeout=crawl_timeout)

    # Persist DAST findings into the same store/report pipeline as `scan`. Previously
    # DAST results were console-only — they could not be stored, reported, correlated,
    # or fed to the remediation planner. Now they land in the db + a run-dir (so
    # `drag0n report` works on them) and, on request, a Markdown/HTML/SARIF report.
    findings = list(getattr(res, "findings", []) or [])
    if run_dir_opt:
        run_dir = Path(run_dir_opt)
    else:
        run_dir = Path("runs") / f"dast-{uuid.uuid4().hex[:12]}"
    run_id = run_dir.name
    (run_dir / "findings").mkdir(parents=True, exist_ok=True)
    store = FindingStore(db_path, run_dir=run_dir)
    try:
        for f in findings:
            f.run_id = run_id
            store.add(f)
        from .ledger import wire_findings
        wire_findings(run_dir, findings)
        console.print(f"[dim]stored {len(findings)} finding(s) in {db_path} "
                      f"(run_id={run_id}); run-dir {run_dir}[/]")
        if report_path:
            md = build_report(run_id, store, sc, artifacts_dir=str(run_dir), lang=lang)
            console.print(f"[green]Report written[/] -> {write_report(md, report_path)}")
        if html_path:
            html_doc = build_html(run_id, store, sc, artifacts_dir=str(run_dir), lang=lang)
            console.print(f"[green]HTML report written[/] -> {write_html(html_doc, html_path)}")
        if sarif_path:
            write_sarif(findings, sarif_path)
            console.print(f"[green]SARIF written[/] -> {sarif_path}")
    finally:
        store.close()


@main.command("tui")
@click.option("--runs-dir", "runs_dir", default="runs", show_default=True,
              help="Directory of run folders to browse.")
def tui_cmd(runs_dir: str) -> None:
    """Browse engagement runs in a terminal viewer (read-only, offline).

    Reuses the report model so the TUI matches the Markdown/HTML reports.
    Needs textual (pip install textual)."""
    from .tui import run_tui
    run_tui(runs_dir)


@main.command("exploit-proxy")
@click.option("--scope", "scope_path", default="scope.yaml", show_default=True,
              help="Path to engagement scope YAML file.")
@click.option("--host", default="127.0.0.1", show_default=True,
              help="Loopback bind address (remote binds are refused).")
@click.option("--port", default=8899, type=int, show_default=True,
              help="Local proxy port.")
def exploit_proxy_cmd(scope_path: str, host: str, port: int) -> None:
    """Start the loopback scope-enforcing egress proxy (no exploitation).

    Pin future exploit agents to this proxy; it refuses non-scoped hosts even
    if an action somehow bypasses the ActionBroker.
    """
    from .exploit.egress_proxy import ScopeProxy

    sc = _load_scope(scope_path)
    try:
        proxy = ScopeProxy(sc, host=host, port=port)
    except (ValueError, OSError) as e:
        err.print(f"[bold red]Cannot start egress proxy:[/] {e}")
        sys.exit(3)
    console.print(f"[green]Egress proxy[/] on http://{host}:{proxy.port} "
                  f"— scope: {sc.source_file}")
    console.print("[dim]Press Ctrl-C to stop. Set HTTP_PROXY/HTTPS_PROXY in the "
                  "agent container and block direct egress.[/]")
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        proxy.stop()


if __name__ == "__main__":
    main()
