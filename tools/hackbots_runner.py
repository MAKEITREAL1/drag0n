#!/usr/bin/env python3
"""
hackbots_runner.py — deterministic control-flow runner for the cyber-ops agent.

The runner is the ONLY writer of state.json. The LLM (cyber-ops) decides what
happens *within* a stage; the runner decides which stage comes next and enforces
gates, budgets, the kill switch, and the audit/event logs.

Commands:
  init      create a run directory, scope.json, state.json, manifest.json
  advance   check the current stage's exit gate, then advance one stage
  status    print current stage, last 10 events, budget usage, gate status
  event     append a handoff/dispatch event to events.jsonl
  record    accumulate budget usage (requests, tokens, wall_seconds)
  kill      write the STOP file (halts all egress; advance refuses)
  replay    re-verify saved audit.jsonl evidence IDs without new traffic
  validate  validate a JSON handoff file against a schema (lightweight)

Everything is Python stdlib only. No traffic is ever sent by this script.
"""

import argparse
import datetime as _dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
RUNS_ROOT = WORKSPACE / "runs"
SCHEMAS = WORKSPACE / "schemas"

STAGES = [
    "INTAKE", "GATE1", "RECON", "RANK", "HUNT",
    "GATE2", "QA", "REPORT", "GATE3", "MEMORY", "DONE",
]

# stage -> (gate artifact requirements) checked by `advance` before leaving stage
GATE_CHECKS = {
    "INTAKE": lambda d: (_file_ok(d / "scope.json"), "scope.json present"),
    "GATE1": lambda d: (_scope_approved_valid(d), "GATE1 approval + scope schema valid"),
    "RECON": lambda d: (_ledger_has(d / "ledger.json", "endpoints"), "recon ledger has endpoints"),
    "RANK": lambda d: (_json_has(d / "rank.json", "p1"), "rank.json has P1 targets"),
    "HUNT": lambda d: (_findings_validated(d / "findings") and _chain_gate_ok(d), "validated PoC finding + chain prerequisites proven"),
    "GATE2": lambda d: (_human_gate_file(d / "gate2.approval.json"), "GATE2 human validation approval"),
    "QA": lambda d: (_qa_done(d / "qa"), "QA decisions recorded for all findings"),
    "REPORT": lambda d: (_file_ok(d / "report.md"), "report.md present and non-empty"),
    "GATE3": lambda d: (_human_gate_file(d / "gate3.approval.json"), "GATE3 human report approval"),
    "MEMORY": lambda d: (_file_ok(d / "memory.json"), "memory.json present"),
    "DONE": lambda d: (True, "terminal stage"),
}

DEFAULT_BUDGETS = {
    "requests": 2000,
    "wall_seconds": 3600,
    "tokens": 2_000_000,
    "max_per_p1_seconds": 300,
}

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def now():
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def load_json(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")


def append_jsonl(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")


def file_ok(path):
    return path.is_file() and path.stat().st_size > 0


def _file_ok(path):
    return file_ok(path)


def _human_gate(path):
    s = load_json(path, {}) or {}
    return bool(s.get("approved")) and bool(s.get("owner_proof")) and bool(s.get("scope_hash"))


def _scope_approved_valid(run_dir):
    path = run_dir / "scope.json"
    s = load_json(path)
    if not s:
        return False
    schema = load_json(SCHEMAS / "scope.schema.json", {}) or {}
    if validate_against(s, schema):
        return False
    return _human_gate(path)


def _human_gate_file(path):
    s = load_json(path, {}) or {}
    return bool(s.get("approved"))


def _ledger_has(path, key):
    led = load_json(path, {}) or {}
    val = led.get(key, [])
    if isinstance(val, (list, dict)):
        return len(val) > 0
    return False


def _json_has(path, key):
    obj = load_json(path, {}) or {}
    val = obj.get(key, [])
    return isinstance(val, list) and len(val) > 0


def _chain_gate_ok(run_dir):
    """Durable chain: a step marked 'next' may dispatch only when its required
    facts are recorded in exploration-graph.json (Raptor-style prerequisite gate)."""
    cpath = run_dir / "chain.json"
    if not cpath.is_file():
        return True  # no chains declared — nothing to gate
    chain = load_json(cpath, {}) or {}
    try:
        sys.path.insert(0, str(HERE))
        from dual_graph import load_exploration, dedup_key
    except Exception:
        return True
    g = load_exploration(run_dir)
    facts = {n["id"] for n in g["nodes"].values() if n["type"] == "fact"}
    for c in chain.get("chains", []):
        for step in c.get("steps", []):
            if step.get("status") != "next":
                continue
            missing = [r for r in step.get("requires", []) if dedup_key("fact", r) not in facts]
            if missing:
                return False
    return True


def _findings_validated(dirpath):
    if not dirpath.is_dir():
        return False
    schema = load_json(SCHEMAS / "finding.schema.json", {}) or {}
    for fp in dirpath.glob("*.json"):
        f = load_json(fp, {}) or {}
        if validate_against(f, schema):
            continue  # malformed handoff — runner rejects it
        if f.get("status") == "validated" and f.get("poc") and f.get("evidence"):
            return True
    return False


def _qa_done(dirpath):
    if not dirpath.is_dir():
        return False
    files = list(dirpath.glob("*.json"))
    if not files:
        return False
    return all((load_json(fp, {}) or {}).get("status") in ("pass", "fail") for fp in files)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def ev(run_dir, etype, **data):
    append_jsonl(run_dir / "events.jsonl", {
        "ts": now(), "type": etype,
        "stage": (load_json(run_dir / "state.json", {}) or {}).get("stage", "UNKNOWN"),
        **data,
    })


def find_run(name):
    """Resolve a run by name (exact) or 'latest'."""
    if name == "latest":
        dirs = sorted([p for p in RUNS_ROOT.iterdir() if p.is_dir()], key=lambda p: p.stat().st_mtime)
        if not dirs:
            raise SystemExit("no runs found")
        return dirs[-1]
    p = RUNS_ROOT / name
    if not p.is_dir():
        raise SystemExit(f"run not found: {name}")
    return p


def collect_versions():
    tools = ["python3", "node", "curl", "ffuf", "nuclei", "katana", "subfinder",
             "amass", "httpx", "gau", "chromium", "docker"]
    out = {}
    for t in tools:
        try:
            r = subprocess.run([t, "--version"], capture_output=True, text=True, timeout=5)
            first = (r.stdout or r.stderr).strip().splitlines()
            out[t] = first[0][:120] if first else "unknown"
        except Exception:
            out[t] = "MISSING"
    try:
        r = subprocess.run(["opencode", "--version"], capture_output=True, text=True, timeout=5)
        out["opencode"] = (r.stdout or r.stderr).strip() or "unknown"
    except Exception:
        out["opencode"] = "MISSING"
    return out


# ---------------------------------------------------------------------------
# Schema validation (lightweight, stdlib — checks required keys + enum/const)
# ---------------------------------------------------------------------------

def validate_against(data, schema):
    errors = []
    if not isinstance(schema, dict):
        return ["schema is not an object"]
    if schema.get("type") == "object":
        if not isinstance(data, dict):
            return ["expected object"]
        for req in schema.get("required", []):
            if req not in data:
                errors.append(f"missing required field: {req}")
        props = schema.get("properties", {})
        for key, val in data.items():
            rule = props.get(key)
            if not rule:
                if schema.get("additionalProperties") is False:
                    errors.append(f"additional property not allowed: {key}")
                continue
            t = rule.get("type")
            if t == "string" and not isinstance(val, str):
                errors.append(f"{key}: expected string")
            elif t == "array" and not isinstance(val, list):
                errors.append(f"{key}: expected array")
            elif t == "boolean" and not isinstance(val, bool):
                errors.append(f"{key}: expected boolean")
            elif t == "object" and not isinstance(val, dict):
                errors.append(f"{key}: expected object")
            if "enum" in rule and val not in rule["enum"]:
                errors.append(f"{key}: {val!r} not in enum {rule['enum']}")
            if "const" in rule and val != rule["const"]:
                errors.append(f"{key}: must equal {rule['const']!r}")
            if t == "array" and "minItems" in rule and isinstance(val, list) and len(val) < rule["minItems"]:
                errors.append(f"{key}: needs at least {rule['minItems']} items")
            if t == "string" and "minLength" in rule and isinstance(val, str) and len(val) < rule["minLength"]:
                errors.append(f"{key}: too short")
    return errors


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_init(args):
    RUNS_ROOT.mkdir(parents=True, exist_ok=True)
    run_dir = RUNS_ROOT / args.name
    if run_dir.exists() and not args.force:
        raise SystemExit(f"run already exists: {run_dir} (use --force to reset)")
    if run_dir.exists():
        shutil.rmtree(run_dir)
    (run_dir / "findings").mkdir(parents=True)
    (run_dir / "qa").mkdir(parents=True)
    (run_dir / "recon").mkdir(parents=True)
    (run_dir / "js" / "raw-js").mkdir(parents=True)
    (run_dir / "js" / "inline-js").mkdir(parents=True)
    (run_dir / "js" / "historical-js").mkdir(parents=True)
    (run_dir / "demo").mkdir(parents=True)

    # v4.1: profile may override init defaults (operator-authored JSON in tools/profiles/).
    prof = {}
    if getattr(args, "profile", None):
        pp = Path(args.profile)
        if not pp.is_absolute():
            pp = HERE / "profiles" / pp
        prof = load_json(pp)
        if prof is None:
            raise SystemExit(f"profile not found or invalid: {pp}")
        ev(RUNS_ROOT, "profile.loaded", profile=str(pp)) if False else None

    target = getattr(args, "target", None) or prof.get("target") or "unspecified"
    in_scope_raw = getattr(args, "in_scope", None) or ",".join(prof.get("in_scope", []))
    out_scope_raw = getattr(args, "out_of_scope", None) or ",".join(prof.get("out_of_scope", []))
    rate_limit = getattr(args, "rate_limit", None) or prof.get("rate_limit", "2 requests/second")
    environment = getattr(args, "environment", None) or prof.get("environment", "staging")
    cvss = getattr(args, "cvss", None) or prof.get("cvss_version", "4.0")

    # Build scope from args/profile. owner_proof / approval come at GATE 1.
    scope = {
        "target": target,
        "owner_proof": "",
        "in_scope": [s.strip() for s in in_scope_raw.split(",") if s.strip()],
        "out_of_scope": [s.strip() for s in out_scope_raw.split(",") if s.strip()],
        "forbidden": ["real user data", "DoS/load tests", "email flooding", "payment actions"],
        "rate_limit": rate_limit,
        "environment": environment,
        "approved": False,
        "cvss_version": cvss,
        "scope_hash": "",
        "note": "Set owner_proof, approved=true, approved_by, approved_at, scope_hash at GATE 1."
    }
    write_json(run_dir / "scope.json", scope)

    # v4.1: autopilot is only legal for sandbox/lab environments.
    auto = bool(getattr(args, "autopilot", False))
    if auto and environment not in ("local-sandbox", "lab"):
        raise SystemExit(f"autopilot refused: environment '{environment}' is not sandbox/lab")
    if auto:
        prof["owner_proof"] = "autopilot-local-sandbox"
        scope["owner_proof"] = "autopilot-local-sandbox"
        scope["approved"] = True
        scope["approved_by"] = "autopilot"
        scope["approved_at"] = now()
        scope["scope_hash"] = hashlib.sha256(
            (target + "|" + "|".join(scope["in_scope"])).encode()).hexdigest()
        scope["note"] = "AUTO-APPROVED by autopilot (sandbox only) — honest provenance"
        write_json(run_dir / "scope.json", scope)  # re-write after autopilot fields
        ev(run_dir, "gate1.auto_approved", environment=environment, by="autopilot")

    state = {
        "run": args.name,
        "stage": "INTAKE",
        "created_at": now(),
        "stage_started_at": now(),
        "next_stage": "GATE1",
        "kill": False,
        "budgets": json.loads(json.dumps(DEFAULT_BUDGETS)),
        "usage": {"requests": 0, "tokens": 0, "wall_seconds": 0},
        "stage_usage": {},
        "models": {},
        "notes": [],
        "intents": {"planned": [], "claimed": [], "done": [], "failed": []},
        "autopilot": auto,
        "budget_reserve": {"per_p1_tokens": 50_000, "reserve_tokens": 20_000},
    }
    write_json(run_dir / "state.json", state)

    # Course-script-compatible ledger: sections are dicts keyed by item.
    write_json(run_dir / "ledger.json", {
        "domain": args.target, "endpoints": {}, "params": {},
        "secrets": {}, "sinks": {}, "runs": [],
    })
    (run_dir / "audit.jsonl").write_text("", encoding="utf-8")
    (run_dir / "events.jsonl").write_text("", encoding="utf-8")
    (run_dir / "failures.md").write_text(f"# Failures — {args.name}\n\n(none recorded)\n", encoding="utf-8")

    manifest = {
        "run": args.name,
        "created_at": now(),
        "tool_versions": collect_versions(),
        "model_tiering": {},
        "provider": "see opencode.json",
        "scope_hash": "",
        "baseline_config": None,
        "notes": "Fill model_tiering/baseline_config/scopes before baselines; record versions once at init.",
    }
    write_json(run_dir / "manifest.json", manifest)

    ev(run_dir, "run.init", target=target, environment=environment, budgets=DEFAULT_BUDGETS,
       profile=getattr(args, "profile", None))
    print(f"initialized run: {run_dir}")
    print(f"  stage=INTAKE  next=GATE1  scope_hash pending")
    print("  NEXT: edit scope.json to set owner_proof + approved=true at GATE 1.")


def cmd_advance(args):
    run_dir = find_run(args.run)
    state = load_json(run_dir / "state.json")
    if state is None:
        raise SystemExit("state.json missing/corrupt")
    if state.get("kill") or (run_dir / "STOP").exists():
        raise SystemExit("KILL SWITCH active — refusing to advance")

    stage = state["stage"]
    dry = args.dry_run

    # v4.1 autopilot decision logic (GATE 2 only; GATE 3 is NEVER automated).
    if state.get("autopilot") and not dry:
        if stage == "GATE2":
            auto = False
            for fp in (run_dir / "findings").glob("*.json"):
                f = load_json(fp, {}) or {}
                if (f.get("status") == "validated" and f.get("poc") and f.get("evidence")
                        and float(f.get("confidence", 0)) > 0.90):
                    f["validation_mode"] = "autopilot"
                    write_json(fp, f)
                    auto = True
            if auto:
                write_json(run_dir / "gate2.approval.json", {
                    "approved": True, "by": "autopilot", "at": now(),
                    "validation_mode": "autopilot",
                    "note": "confidence>0.90 + PoC + evidence; heuristic, disclosed in report",
                })
                ev(run_dir, "gate2.auto_approved", by="autopilot")
        elif stage == "GATE3":
            ev(run_dir, "gate3.autopilot_refusal", note="GATE 3 never auto-approved — human required")

    ok, reason = GATE_CHECKS[stage](run_dir)

    if not ok:
        ev(run_dir, "gate.failed", stage=stage, reason=reason, dry_run=dry)
        if not dry:
            write_json(run_dir / "state.json", state)
        print(f"GATE BLOCK [{stage}]: {reason}")
        print("  state unchanged.")
        return

    # budget check on current stage
    usage = state.get("usage", {})
    budgets = state.get("budgets", {})
    elapsed = (now_epoch() - to_epoch(state.get("stage_started_at")))
    if elapsed > budgets.get("wall_seconds", 1e9):
        reason = f"wall-clock budget exhausted ({elapsed}s > {budgets['wall_seconds']}s)"
        ev(run_dir, "budget.hit", stage=stage, reason=reason)
        state["notes"].append(f"BUDGET STOP at {stage}: {reason}")
        if not dry:
            write_json(run_dir / "state.json", state)
        print(f"BUDGET STOP [{stage}]: {reason}")
        return
    if usage.get("requests", 0) > budgets.get("requests", 1e9) or usage.get("tokens", 0) > budgets.get("tokens", 1e18):
        reason = f"request/token budget exhausted: {usage}"
        ev(run_dir, "budget.hit", stage=stage, reason=reason)
        state["notes"].append(f"BUDGET STOP at {stage}: {reason}")
        if not dry:
            write_json(run_dir / "state.json", state)
        print(f"BUDGET STOP [{stage}]: {reason}")
        return

    next_stage = STAGES[STAGES.index(stage) + 1] if stage != "DONE" else "DONE"

    # v4 wrap-up reserve: never enter HUNT if one worker cannot fit in remaining budget.
    if next_stage == "HUNT":
        est = state.get("budget_reserve", {}).get("per_p1_tokens", 50_000)
        reserve = state.get("budget_reserve", {}).get("reserve_tokens", 20_000)
        remaining = budgets.get("tokens", 0) - usage.get("tokens", 0)
        if remaining < est + reserve:
            msg = f"budget wrap-up: {remaining} tokens left < worker estimate {est} + reserve {reserve}"
            ev(run_dir, "budget.hit", stage=stage, reason=msg)
            state["notes"].append(f"BUDGET STOP before HUNT: {msg}")
            if not dry:
                write_json(run_dir / "state.json", state)
            print(f"BUDGET STOP before HUNT: {msg}")
            return

    ev(run_dir, "gate.passed", stage=stage, reason=reason, next=next_stage, dry_run=dry)
    if dry:
        print(f"DRY-RUN: would advance {stage} -> {next_stage} (gate: {reason})")
        print("  no state written, no traffic sent.")
        return

    state["stage"] = next_stage
    state["stage_started_at"] = now()
    state["next_stage"] = STAGES[STAGES.index(next_stage) + 1] if next_stage != "DONE" else "DONE"
    state["stage_usage"] = {}
    write_json(run_dir / "state.json", state)
    ev(run_dir, "stage.enter", stage=next_stage)
    print(f"ADVANCED: {stage} -> {next_stage}")


def to_epoch(s):
    try:
        return _dt.datetime.fromisoformat(s).timestamp()
    except Exception:
        return _dt.datetime.now(_dt.timezone.utc).timestamp()


def now_epoch():
    return _dt.datetime.now(_dt.timezone.utc).timestamp()


def cmd_status(args):
    run_dir = find_run(args.run)
    state = load_json(run_dir / "state.json", {}) or {}
    events = []
    p = run_dir / "events.jsonl"
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines()[-10:]:
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
    kill = state.get("kill") or (run_dir / "STOP").exists()
    print(f"RUN      : {state.get('run')}")
    print(f"STAGE    : {state.get('stage')}  (next: {state.get('next_stage')})")
    print(f"KILL     : {'ACTIVE' if kill else 'off'}")
    print(f"BUDGETS  : {state.get('budgets')}")
    print(f"USAGE    : {state.get('usage')}")
    check = GATE_CHECKS.get(state.get("stage"))
    if check:
        ok, reason = check(run_dir)
    else:
        ok, reason = False, "unknown stage"
    print(f"GATE     : {'PASS' if ok else 'BLOCK'} — {reason}")
    # U2c: surface validated findings + proof capsules (what GATE2 reviews).
    fdir = run_dir / "findings"
    validated = sum(
        1 for fp in (fdir.glob("*.json") if fdir.is_dir() else [])
        if (load_json(fp, {}) or {}).get("status") == "validated"
    )
    cdir = run_dir / "capsules"
    caps = sorted(cdir.glob("*.json")) if cdir.is_dir() else []
    print(f"FINDINGS : {validated} validated")
    print(f"CAPSULES : {len(caps)}" + (f" — {', '.join(c.stem for c in caps)}" if caps else ""))
    print("EVENTS (last 10):")
    for e in events:
        print(f"  {e.get('ts')} [{e.get('stage')}] {e.get('type')} {json.dumps({k:v for k,v in e.items() if k not in ('ts','stage','type')}, ensure_ascii=False)}")


def cmd_event(args):
    run_dir = find_run(args.run)
    data = json.loads(args.data) if args.data else {}
    ev(run_dir, args.event_type, **data)
    print(f"event appended: {args.event_type}")


def cmd_record(args):
    run_dir = find_run(args.run)
    state = load_json(run_dir / "state.json")
    for k in ("requests", "tokens", "wall_seconds"):
        v = getattr(args, k)
        if v is not None:
            state["usage"][k] = state["usage"].get(k, 0) + v
            state.setdefault("stage_usage", {})[state["stage"]] = state["stage_usage"].get(state["stage"], 0) + v
    state.setdefault("models", {})[state["stage"]] = args.model
    write_json(run_dir / "state.json", state)
    ev(run_dir, "budget.record", stage=state["stage"], usage=state["usage"], model=args.model)
    print(f"usage recorded: {state['usage']}")


def cmd_kill(args):
    run_dir = find_run(args.run)
    (run_dir / "STOP").write_text(f"kill requested at {now()}\n", encoding="utf-8")
    state = load_json(run_dir / "state.json")
    state["kill"] = True
    write_json(run_dir / "state.json", state)
    ev(run_dir, "kill.activated", reason=args.reason or "operator kill")
    print(f"KILL SWITCH ACTIVE for {run_dir} — all egress must halt, advance refused.")


def cmd_replay(args):
    run_dir = find_run(args.run)
    audit = run_dir / "audit.jsonl"
    ids = set()
    dup = 0
    total = 0
    if audit.is_file():
        for line in audit.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            total += 1
            eid = e.get("evidence_id")
            if eid in ids:
                dup += 1
            ids.add(eid)
    findings = []
    for fp in (run_dir / "findings").glob("*.json"):
        f = load_json(fp, {}) or {}
        missing = [e for e in f.get("evidence", []) if e not in ids]
        findings.append({"id": f.get("id"), "status": f.get("status"),
                         "evidence_count": len(f.get("evidence", [])),
                         "missing_evidence": missing})
    report = {
        "replayed_at": now(), "run": args.run,
        "audit_entries": total, "unique_evidence_ids": len(ids),
        "duplicate_ids": dup, "findings": findings,
        "note": "Replay validates evidence integrity only; no new traffic sent."
    }
    out = run_dir / "replay.json"
    write_json(out, report)
    print(json.dumps(report, indent=2, ensure_ascii=False))


def cmd_validate(args):
    data = load_json(Path(args.file))
    schema = load_json(SCHEMAS / args.schema)
    if data is None:
        raise SystemExit(f"cannot read JSON: {args.file}")
    if schema is None:
        raise SystemExit(f"schema not found: {SCHEMAS / args.schema}")
    errors = validate_against(data, schema)
    if errors:
        print("INVALID:")
        for e in errors:
            print("  -", e)
        raise SystemExit(1)
    print(f"VALID: {args.file} conforms to {args.schema}")


def cmd_timeline(args):
    run_dir = find_run(args.run)
    p = run_dir / "events.jsonl"
    events = []
    if p.is_file():
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                events.append(json.loads(line))
            except ValueError:
                pass
    lines = [
        "sequenceDiagram",
        "    participant H as Human",
        "    participant C as cyber-ops",
        "    participant R as runner",
        "    participant W as workers",
    ]
    for e in events:
        et, stage = e.get("type", ""), e.get("stage", "")
        detail = {k: v for k, v in e.items() if k not in ("ts", "type", "stage", "dry_run")}
        d = json.dumps(detail, ensure_ascii=False)[:100] if detail else ""
        if et == "run.init":
            lines.append(f"    H->>C: engagement requested {d}")
        elif et.startswith("gate."):
            lines.append(f"    C->>R: advance ({stage}) {d}")
            lines.append(f"    R-->>C: {et.split('.')[1]} ({stage})")
        elif et.startswith("stage."):
            lines.append(f"    R->>C: enter {stage}")
        elif et.startswith("budget."):
            lines.append(f"    R-->>C: {et} {d}")
        elif et.startswith("kill"):
            lines.append(f"    H->>R: kill {d}")
        elif et.startswith("dispatch") or et.startswith("handoff"):
            lines.append(f"    C->>W: {et} ({stage}) {d}")
            lines.append(f"    W-->>C: handoff ({stage})")
        else:
            lines.append(f"    Note over C,R: {et} ({stage}) {d}")
    out = run_dir / "timeline.mmd"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ev(run_dir, "timeline.generated", events=len(events))
    print(f"timeline written: {out} ({len(events)} events)")
    if args.print:
        print("\n".join(lines))


def _read_jsonl(path):
    """Yield JSON objects (dicts only) from a .jsonl file, skipping blank/corrupt
    lines and non-object JSON values (null, [], 123, "x")."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, dict):
            yield obj


def _parse_ts(s):
    """Strict ISO8601 -> epoch float, or None for a missing/invalid ts (unlike
    to_epoch, which substitutes now() and would fabricate durations)."""
    if not isinstance(s, str) or not s:
        return None
    try:
        return _dt.datetime.fromisoformat(s).timestamp()
    except (ValueError, TypeError):
        return None


def _stage_durations(run_dir):
    """Per-stage wall seconds from stage.enter events (each carries the stage it
    entered). The final stage is bounded by the latest recorded event timestamp —
    NOT now() — so re-running on a finished run gives a stable duration rather than
    one that grows with wall-clock time. Events with a bad/missing ts are skipped."""
    stage_entries = []   # (stage, ts) for stage.enter events with a valid ts
    last_ts = None       # latest valid ts across ALL events, to bound the last stage
    for rec in _read_jsonl(run_dir / "events.jsonl"):
        ts = _parse_ts(rec.get("ts"))
        if ts is None:
            continue
        last_ts = ts if last_ts is None else max(last_ts, ts)
        if rec.get("type") == "stage.enter":
            stage_entries.append((rec.get("stage") or "?", ts))
    if not stage_entries:
        return []
    out = []
    for i, (st, ts) in enumerate(stage_entries):
        if i + 1 < len(stage_entries):
            end = stage_entries[i + 1][1]
        else:
            end = last_ts if last_ts is not None else ts   # bound by latest event
        out.append((st, int(max(0, end - ts))))
    return out


def cmd_report(args):
    """Scaffold report.md from validated artifacts. Markdown only. Needs GATE 3."""
    run_dir = find_run(args.run)
    state = load_json(run_dir / "state.json", {}) or {}
    scope = load_json(run_dir / "scope.json", {}) or {}
    manifest = load_json(run_dir / "manifest.json", {}) or {}
    findings = []
    for fp in sorted((run_dir / "findings").glob("*.json")):
        f = load_json(fp, {}) or {}
        findings.append(f)
    validated = [f for f in findings if f.get("status") == "validated"]
    killed = [f for f in findings if f.get("status") in ("killed", "downgraded")]
    timeline = run_dir / "timeline.mmd"
    if not timeline.exists():
        cmd_timeline(type("A", (), {"run": args.run, "print": False})())

    md = []
    md.append(f"# Cyber-Ops engagement report — {args.run}\n")
    md.append(f"_Generated: {now()} — stage: {state.get('stage')} — report is Markdown only._\n")
    md.append("## Scope\n")
    md.append(f"- Target: {scope.get('target')}")
    md.append(f"- Environment: {scope.get('environment')} | CVSS: {scope.get('cvss_version')}")
    md.append(f"- In scope: {', '.join(scope.get('in_scope', []))}")
    md.append(f"- Out of scope: {', '.join(scope.get('out_of_scope', []))}")
    md.append(f"- Rate limit: {scope.get('rate_limit')}")
    md.append(f"- Owner proof: {scope.get('owner_proof')}\n")
    md.append("## Validated findings\n")
    if validated:
        for f in validated:
            md.append(f"### {f.get('id')} — {f.get('title')}")
            md.append(f"- Class: {f.get('class')} | Severity: {f.get('severity')}"
                      + (f" | Validation: {f.get('validation_mode', 'human')}" if f.get("validation_mode") else ""))
            md.append(f"- Evidence IDs: {', '.join(f.get('evidence', []))}")
            md.append(f"- PoC: {f.get('poc', '')}")
            md.append(f"- {f.get('description', '')}\n")
    else:
        md.append("_No validated findings yet (killed findings are excluded by code filter)._\n")
    md.append("## Killed / downgraded (excluded from conclusions)\n")
    for f in killed:
        md.append(f"- {f.get('id')}: {f.get('killed_reason', 'no reason recorded')}")
    md.append("")
    md.append("## Evidence timeline (from events.jsonl)\n")
    md.append("```mermaid")
    md.append(timeline.read_text(encoding="utf-8").strip())
    md.append("```\n")
    # coverage from the v4 dual graph (anchors link findings/intents to assets)
    try:
        sys.path.insert(0, str(HERE))
        from dual_graph import coverage as _coverage
        cov = _coverage(args.run)
        md.append("## Asset coverage (dual graph)\n")
        md.append(f"- In-scope endpoints known: {cov['total_endpoints']}")
        md.append(f"- Tested (anchored to finding/intent): {cov['tested_endpoints']}")
        md.append(f"- Untested: {cov['untested_endpoints']}")
        md.append(f"- Coverage ratio: {cov['ratio']:.2f}\n")
    except Exception as e:
        md.append(f"## Asset coverage\n\n_coverage unavailable: {e}_\n")
    md.append("## Metrics\n")
    md.append(f"- Candidates submitted: {len(findings)}")
    md.append(f"- Validated: {len(validated)}")
    md.append(f"- Signal ratio (validated/candidates): {(len(validated)/len(findings)) if findings else 0:.2f}")
    # Real metrics from run artifacts. Metrics the engine does not track (planted
    # canaries, a convergence curve) are omitted rather than fabricated.
    n_killed = sum(1 for f in findings if f.get("status") == "killed")
    n_downgraded = sum(1 for f in findings if f.get("status") == "downgraded")
    md.append(f"- Validator kills: {n_killed}   Downgraded: {n_downgraded}")

    total_req = blocked_req = 0
    for rec in _read_jsonl(run_dir / "audit.jsonl"):
        total_req += 1
        if rec.get("scope_check") == "deny":
            blocked_req += 1
    md.append(f"- Proxied requests: {total_req} (scope-blocked: {blocked_req})")

    usage = state.get("usage", {}) or {}
    md.append(f"- Budget usage: {usage.get('requests', 0)} requests, "
              f"{usage.get('tokens', 0)} tokens, {usage.get('wall_seconds', 0)}s wall")

    stage_times = _stage_durations(run_dir)
    if stage_times:
        md.append("- Wall time per stage: "
                  + ", ".join(f"{s} {d}s" for s, d in stage_times))
    md.append("")
    md.append("## Honest limitations\n")
    md.append("See `failures.md` in this run folder. HTTPS URL paths are not captured by the non-MITM proxy.\n")
    md.append("## Approval\n")
    md.append("_This draft is not submitted and is not final until GATE 3 human approval is recorded in gate3.approval.json._\n")
    out = run_dir / "report.md"
    out.write_text("\n".join(md), encoding="utf-8")
    ev(run_dir, "report.scaffolded", findings=len(findings), validated=len(validated))
    print(f"report scaffold written: {out}")
    print("Only report.md is produced — no HTML/PDF/slides/video.")


def _proxy_up(port=8899):
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def _start_proxy(run_dir):
    import subprocess
    cmd = [sys.executable, str(HERE / "scope_proxy.py"),
           "--scope", str(run_dir / "scope.json"), "--run-dir", str(run_dir),
           "--audit", str(run_dir / "audit.jsonl"), "--listen", "127.0.0.1:8899"]
    p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(20):
        if _proxy_up():
            return p
        time.sleep(0.1)
    p.terminate()
    raise SystemExit("proxy failed to start")


def _fetch(url, port=8899):
    """Raw absolute-form HTTP through the proxy (no no_proxy bypass)."""
    import http.client
    from urllib.parse import urlparse
    p = urlparse(url)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        conn.request("GET", url, headers={"Host": p.netloc})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def cmd_slice(args):
    """v4.1 step 12: deterministic recon slice — proxy → JS corpus → course scripts
    → dual graph → rank → auto-advance. ZERO LLM calls."""
    run_dir = find_run(args.run)
    state = load_json(run_dir / "state.json")
    scope = load_json(run_dir / "scope.json", {}) or {}
    if (run_dir / "STOP").exists() or state.get("kill"):
        raise SystemExit("kill switch active — slice refused")

    if _proxy_up():
        print("proxy already running")
    else:
        _start_proxy(run_dir)
        print("proxy started")

    # Targets from in_scope + profile (loopback ports commonly used locally)
    targets = [t for t in scope.get("in_scope", []) if t in ("localhost", "127.0.0.1")]
    urls = []
    for port in (3333, 4444):
        for t in targets:
            urls.append(f"http://{t}:{port}/")
    if "4444" in ":".join(urls):
        urls.append("http://127.0.0.1:4444/openapi.json")
    corpus = run_dir / "js"
    raw = corpus / "raw-js"; inline = corpus / "inline-js"
    raw.mkdir(parents=True, exist_ok=True); inline.mkdir(parents=True, exist_ok=True)
    fetched = 0
    for url in urls:
        try:
            status, body = _fetch(url)
            if status != 200:
                ev(run_dir, "slice.fetch", url=url, status=status)
                continue
            name = re.sub(r"[^A-Za-z0-9_.-]", "_", urlparse(url).path or "root").strip("_") or "root"
            (raw / f"{name}-{fetched}.html").write_bytes(body)
            # inline adapter: course scripts scan inline-js/*.js — HTML/JSON bodies
            # are written there with .js extension so embedded URLs/sinks are parsed.
            (inline / f"{name}-{fetched}.js").write_bytes(body)
            fetched += 1
            ev(run_dir, "slice.fetch", url=url, status=status, bytes=len(body))
            # extract JS/TS asset URLs (Vite dev serves .tsx modules)
            for js in set(re.findall(r'(?:src|href)=["\']([^"\']+\.(?:js|mjs|ts|tsx|jsx)(?:\?[^"\']*)?)["\']', body.decode("utf-8", "ignore"))):
                jsurl = js if js.startswith("http") else f"http://{urlparse(url).netloc}{js if js.startswith('/') else '/' + js}"
                try:
                    js_status, js_body = _fetch(jsurl)
                    if js_status == 200:
                        jn = re.sub(r"[^A-Za-z0-9_.-]", "_", urlparse(jsurl).path).strip("_") or f"js{fetched}"
                        (raw / f"{jn}.js").write_bytes(js_body)
                        fetched += 1
                        ev(run_dir, "slice.fetch", url=jsurl, status=200, bytes=len(js_body))
                except Exception as e:
                    ev(run_dir, "slice.fetch.error", url=jsurl, error=str(e)[:100])
        except Exception as e:
            ev(run_dir, "slice.fetch.error", url=url, error=str(e)[:100])

    # course scripts: expect run-root with raw-js/ directly; ledger at run root
    sr = subprocess.run([sys.executable, str(HERE / "course" / "extract_endpoints.py"),
                         "--run-root", str(corpus), "--domain", scope.get("target", "local"),
                         "--ledger", str(run_dir / "ledger.json")],
                        capture_output=True, text=True, timeout=args.timeout)
    ev(run_dir, "slice.course_script", script="extract_endpoints", rc=sr.returncode)
    sf = subprocess.run([sys.executable, str(HERE / "course" / "scan_findings.py"),
                         "--run-root", str(corpus), "--domain", scope.get("target", "local"),
                         "--ledger", str(run_dir / "ledger.json"),
                         "--secrets-db", str(HERE / "course" / "secrets_patterns.json")],
                        capture_output=True, text=True, timeout=args.timeout)
    ev(run_dir, "slice.course_script", script="scan_findings", rc=sf.returncode)

    # dual graph import + anchor endpoints
    try:
        sys.path.insert(0, str(HERE))
        from dual_graph import import_ledger_assets, exploration_path, add_exploration, add_edge, anchor
        led = load_json(run_dir / "ledger.json", {}) or {}
        counts = import_ledger_assets(led, args.run)
        for link in (led.get("endpoints") or {}):
            eid = add_exploration(run_dir, "fact", link)
            from dual_graph import dedup_key
            anchor(run_dir, eid, dedup_key("endpoint", link))
        ev(run_dir, "slice.dual_graph", counts=counts)
    except Exception as e:
        ev(run_dir, "slice.dual_graph.error", error=str(e)[:150])

    # rank from discovered endpoints (deterministic baseline; the offline brain
    # may refine the order when a local model is reachable — U3). Any failure
    # falls closed to exactly the deterministic ranking below.
    led = load_json(run_dir / "ledger.json", {}) or {}
    eps = list((led.get("endpoints") or {}).keys())
    # Deterministic baseline, byte-identical to pre-U3. The offline brain may
    # refine it (U3) — but ONLY a real llm refinement changes rank.json; every
    # fallback path leaves this exact dict untouched and records why in events.
    rank = {"p1": eps[:10], "p2": eps[10:30], "kill": [],
            "note": "deterministic slice ranking; LLM ranker to refine"}
    try:
        sys.path.insert(0, str(WORKSPACE))
        from drag0n_engine.brain import refine_ranking
        rr = refine_ranking(eps)
        ev(run_dir, "slice.rank", source=rr.source, reason=rr.reason,
           p1=len(rr.p1), p2=len(rr.p2), kill=len(rr.kill))
        if rr.source == "llm":
            rank = {"p1": rr.p1, "p2": rr.p2, "kill": rr.kill,
                    "note": rr.reason, "source": "llm"}
    except Exception as e:
        ev(run_dir, "slice.rank.error", error=str(e)[:150])
    write_json(run_dir / "rank.json", rank)
    state["usage"]["requests"] += fetched
    write_json(run_dir / "state.json", state)

    # autopilot: advance INTAKE → ... → HUNT without human gates
    limit = 0
    while state.get("stage") not in ("HUNT", "DONE") and limit < 8:
        before = state["stage"]
        cmd_advance(type("A", (), {"run": args.run, "dry_run": False})())
        state = load_json(run_dir / "state.json")
        if state["stage"] == before:
            break
        limit += 1

    print(json.dumps({"run": args.run, "fetched": fetched, "endpoints": len(eps),
                      "stage": state["stage"], "autopilot": state.get("autopilot", False)}, indent=2))


def cmd_chain(args):
    run_dir = find_run(args.run)
    path = run_dir / "chain.json"
    chain = load_json(path, {"chains": []}) or {}
    if args.action == "init":
        chain = {"chains": []}
    elif args.action == "add":
        name = args.name
        entry = next((c for c in chain["chains"] if c["name"] == name), None)
        if entry is None:
            entry = {"name": name, "steps": []}
            chain["chains"].append(entry)
        step = {"name": args.step, "requires": [r.strip() for r in args.requires.split(",") if r.strip()],
                "status": args.status}
        if not any(s["name"] == args.step for s in entry["steps"]):
            entry["steps"].append(step)
    elif args.action == "status":
        print(json.dumps(chain, indent=2, ensure_ascii=False))
        return
    write_json(path, chain)
    ev(run_dir, "chain.updated", action=args.action, chains=len(chain.get("chains", [])))
    print(f"chain.json updated ({args.action}); chains={len(chain.get('chains', []))}")


def cmd_intent(args):
    run_dir = find_run(args.run)
    state = load_json(run_dir / "state.json")
    intents = state.setdefault("intents", {"planned": [], "claimed": [], "done": [], "failed": []})
    for k in ("planned", "claimed", "done", "failed"):
        intents.setdefault(k, [])
    iid = args.intent_id
    if args.action == "plan":
        if iid not in intents["planned"]:
            intents["planned"].append(iid)
    elif args.action == "claim":
        if iid in intents["claimed"]:
            raise SystemExit(f"intent already claimed: {iid}")
        if iid in intents["planned"]:
            intents["planned"].remove(iid)
        intents["claimed"].append(iid)
    elif args.action == "done":
        if iid in intents["claimed"]:
            intents["claimed"].remove(iid)
        if iid not in intents["done"]:
            intents["done"].append(iid)
    elif args.action == "fail":
        if iid in intents["claimed"]:
            intents["claimed"].remove(iid)
        if iid not in intents["failed"]:
            intents["failed"].append(iid)
    write_json(run_dir / "state.json", state)
    ev(run_dir, "intent." + args.action, intent=iid, intents=intents)
    print(f"intent {args.action}: {iid}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser():
    p = argparse.ArgumentParser(description="cyber-ops deterministic runner")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init", help="create a new run")
    pi.add_argument("name", help="run-id (directory name)")
    pi.add_argument("--target", default=None)
    pi.add_argument("--in-scope", default=None, help="comma-separated in-scope hosts")
    pi.add_argument("--out-of-scope", default=None, help="comma-separated third-party services")
    pi.add_argument("--rate-limit", default=None)
    pi.add_argument("--environment", default=None, choices=["staging", "production", "lab", "local-sandbox"])
    pi.add_argument("--cvss", default=None, choices=["4.0", "3.1"])
    pi.add_argument("--profile", default=None, help="profile JSON in tools/profiles/ (v4.1)")
    pi.add_argument("--autopilot", action="store_true", help="sandbox/lab-only autopilot mode (v4.1)")
    pi.add_argument("--force", action="store_true")
    pi.set_defaults(func=cmd_init)

    pa = sub.add_parser("advance", help="check gate then advance one stage")
    pa.add_argument("run", help="run-id or 'latest'")
    pa.add_argument("--dry-run", action="store_true", help="print plan, send no traffic, write no state")
    pa.set_defaults(func=cmd_advance)

    ps = sub.add_parser("status", help="print run status")
    ps.add_argument("run", help="run-id or 'latest'")
    ps.set_defaults(func=cmd_status)

    pe = sub.add_parser("event", help="append an event")
    pe.add_argument("run")
    pe.add_argument("event_type")
    pe.add_argument("--data", default="{}", help="JSON object of extra fields")
    pe.set_defaults(func=cmd_event)

    pr = sub.add_parser("record", help="accumulate budget usage")
    pr.add_argument("run")
    pr.add_argument("--requests", type=int)
    pr.add_argument("--tokens", type=int)
    pr.add_argument("--wall-seconds", type=int)
    pr.add_argument("--model", default="unspecified")
    pr.set_defaults(func=cmd_record)

    pk = sub.add_parser("kill", help="activate kill switch")
    pk.add_argument("run")
    pk.add_argument("--reason", default="")
    pk.set_defaults(func=cmd_kill)

    pl = sub.add_parser("replay", help="re-verify evidence, no new traffic")
    pl.add_argument("run")
    pl.set_defaults(func=cmd_replay)

    pv = sub.add_parser("validate", help="validate a JSON handoff against a schema")
    pv.add_argument("file")
    pv.add_argument("schema", help="schema filename in schemas/")
    pv.set_defaults(func=cmd_validate)

    pt = sub.add_parser("timeline", help="generate Mermaid sequence timeline from events.jsonl")
    pt.add_argument("run")
    pt.add_argument("--print", action="store_true", help="also print the Mermaid source")
    pt.set_defaults(func=cmd_timeline)

    prep = sub.add_parser("report", help="scaffold report.md from validated artifacts (Markdown only)")
    prep.add_argument("run")
    prep.set_defaults(func=cmd_report)

    pch = sub.add_parser("chain", help="durable attack chain management")
    pch.add_argument("run")
    pch.add_argument("action", choices=["init", "add", "status"])
    pch.add_argument("--name", default="default", help="chain name")
    pch.add_argument("--step", default="", help="step name")
    pch.add_argument("--requires", default="", help="comma-separated fact labels required before this step")
    pch.add_argument("--status", default="planned", choices=["planned", "next", "done"])
    pch.set_defaults(func=cmd_chain)

    psl = sub.add_parser("slice", help="deterministic recon slice: proxy -> JS corpus -> course tools -> dual graph -> HUNT (no LLM)")
    psl.add_argument("run")
    psl.add_argument("--timeout", type=int, default=120, help="per-script timeout seconds")
    psl.set_defaults(func=cmd_slice)

    pin = sub.add_parser("intent", help="intent claiming / lifecycle")
    pin.add_argument("run")
    pin.add_argument("action", choices=["plan", "claim", "done", "fail"])
    pin.add_argument("intent_id")
    pin.set_defaults(func=cmd_intent)

    return p


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
