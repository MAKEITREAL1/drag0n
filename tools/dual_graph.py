#!/usr/bin/env python3
"""
dual_graph.py — v4 dual-graph model + course-ledger adapter.

Three artifacts per workspace/run:
  asset-graph.json       workspace-shared: root_domain/subdomain/ip/service/endpoint nodes,
                         parent containment, runner-computed dedup keys.
  exploration-graph.json per-run: goal/intent/fact/finding/hint nodes with
                         spawns/derived_from/yields/proves edges.
  anchors.json          exploration node <-> asset id links (powers coverage).

Course scripts keep reading/writing the flat ledger via `to_course_ledger()` /
`from_course_ledger()` — no upstream code is changed.
"""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent.parent
ASSET_GRAPH = WORKSPACE / "asset-graph.json"


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False)
        f.write("\n")


def dedup_key(kind, value):
    return f"{kind}:{hashlib.sha256(str(value).encode()).hexdigest()[:16]}"


def node(kind, value, **extra):
    return {"id": dedup_key(kind, value), "type": kind, "value": str(value),
            "first_seen": now(), **extra}


# ---------------------------------------------------------------------------
# Asset graph (shared across runs)
# ---------------------------------------------------------------------------

def load_asset_graph():
    g = load(ASSET_GRAPH, None)
    if g is None:
        g = {"nodes": {}, "edges": [], "updated_at": now()}
        save(ASSET_GRAPH, g)
    return g


def add_asset(kind, value, parent=None, evidence=None):
    """Add an observation; dedup by kind+value (runner-owned). Returns (node, is_new)."""
    g = load_asset_graph()
    key = dedup_key(kind, value)
    is_new = key not in g["nodes"]
    if is_new:
        g["nodes"][key] = node(kind, value, parent=dedup_key(parent[0], parent[1]) if parent else None,
                               evidence=evidence or [], runs=[])
    if parent:
        pkey = dedup_key(parent[0], parent[1])
        if pkey not in g["nodes"]:
            g["nodes"][pkey] = node(parent[0], parent[1])
        edge = {"source": pkey, "target": key, "relation": "contains"}
        if edge not in g["edges"]:
            g["edges"].append(edge)
    g["updated_at"] = now()
    save(ASSET_GRAPH, g)
    return g["nodes"][key], is_new


def import_ledger_assets(ledger, run_id):
    """Import ledger dict sections into the asset graph. Returns counts."""
    counts = {"endpoints": 0, "params": 0, "secrets": 0, "sinks": 0}
    imported = []
    for link in (ledger.get("endpoints") or {}):
        _, new = add_asset("endpoint", link, evidence=[f"ledger:{link}"])
        counts["endpoints"] += int(new); imported.append(dedup_key("endpoint", link))
    for key in (ledger.get("params") or {}):
        _, new = add_asset("param", key)
        counts["params"] += int(new); imported.append(dedup_key("param", key))
    for key in (ledger.get("secrets") or {}):
        _, new = add_asset("secret-ref", hashlib.sha256(key.encode()).hexdigest()[:16])
        counts["secrets"] += int(new); imported.append(dedup_key("secret-ref", hashlib.sha256(key.encode()).hexdigest()[:16]))
    for key in (ledger.get("sinks") or {}):
        _, new = add_asset("sink", key)
        counts["sinks"] += int(new); imported.append(dedup_key("sink", key))
    # record run provenance only on assets imported by THIS run
    g = load_asset_graph()
    for nid in imported:
        if nid in g["nodes"] and run_id not in g["nodes"][nid].get("runs", []):
            g["nodes"][nid]["runs"] = g["nodes"][nid].get("runs", []) + [run_id]
    g["updated_at"] = now()
    save(ASSET_GRAPH, g)
    return counts


def coverage(run_id=None):
    g = load_asset_graph()
    nodes = [n for n in g["nodes"].values() if n["type"] == "endpoint"]
    # an endpoint counts as tested if an anchor links a finding/intent to it
    all_anchors = []
    p = WORKSPACE / "runs"
    if p.is_dir():
        for rp in p.iterdir():
            if not rp.is_dir():
                continue
            if run_id and rp.name != run_id:
                continue
            all_anchors += load(rp / "anchors.json", {}).get("anchors", [])
    linked = {a.get("asset_id") for a in all_anchors}
    cov = {"total_endpoints": len(nodes), "tested_endpoints": sum(1 for n in nodes if n["id"] in linked),
           "untested_endpoints": sum(1 for n in nodes if n["id"] not in linked),
           "ratio": (sum(1 for n in nodes if n["id"] in linked) / len(nodes)) if nodes else 0.0}
    return cov


# ---------------------------------------------------------------------------
# Exploration graph (per run)
# ---------------------------------------------------------------------------

def exploration_path(run_dir):
    return Path(run_dir) / "exploration-graph.json"


def load_exploration(run_dir):
    p = exploration_path(run_dir)
    g = load(p, None)
    if g is None:
        g = {"nodes": {}, "edges": [], "updated_at": now()}
        save(p, g)
    return g


def add_exploration(run_dir, kind, value, **extra):
    g = load_exploration(run_dir)
    key = dedup_key(kind, value)
    if key not in g["nodes"]:
        g["nodes"][key] = node(kind, value, **extra)
    g["updated_at"] = now()
    save(exploration_path(run_dir), g)
    return key


def add_edge(run_dir, source, target, relation):
    g = load_exploration(run_dir)
    edge = {"source": source, "target": target, "relation": relation}
    if edge not in g["edges"]:
        g["edges"].append(edge)
    g["updated_at"] = now()
    save(exploration_path(run_dir), g)


def anchor(run_dir, exploration_id, asset_id):
    p = Path(run_dir) / "anchors.json"
    data = load(p, {"anchors": []})
    a = {"exploration_id": exploration_id, "asset_id": asset_id, "ts": now()}
    if a not in data["anchors"]:
        data["anchors"].append(a)
    save(p, data)


# ---------------------------------------------------------------------------
# Course-ledger adapter (course scripts -> dual graph and back)
# ---------------------------------------------------------------------------

def to_course_ledger(asset_graph, domain):
    """Render an asset graph back into the dict-section ledger course scripts expect."""
    led = {"domain": domain, "endpoints": {}, "params": {}, "secrets": {}, "sinks": {}, "runs": []}
    for n in asset_graph["nodes"].values():
        if n["type"] == "endpoint":
            led["endpoints"][n["value"]] = {"category": "from-asset-graph", "runs": n.get("runs", [])}
        elif n["type"] == "param":
            led["params"][n["value"]] = {"runs": n.get("runs", [])}
        elif n["type"] == "sink":
            led["sinks"][n["value"]] = {"runs": n.get("runs", [])}
    return led


def cmd_import(args):
    ledger_path = Path(args.ledger)
    run_dir = Path(args.run_dir)
    if not ledger_path.is_file():
        raise SystemExit(f"ledger not found: {ledger_path}")
    led = load(ledger_path, {})
    counts = import_ledger_assets(led, args.run_id or run_dir.name)
    # seed exploration nodes from findings
    fdir = run_dir / "findings"
    if fdir.is_dir():
        for fp in fdir.glob("*.json"):
            f = load(fp, {}) or {}
            fid = add_exploration(run_dir, "finding", f.get("id", fp.stem), status=f.get("status"))
            for ev in f.get("evidence", []):
                add_exploration(run_dir, "fact", ev)
                add_edge(run_dir, fid, dedup_key("fact", ev), "proves")
    print(json.dumps({"imported": counts, "coverage": coverage(args.run_id or run_dir.name)}, indent=2))


def cmd_coverage(args):
    print(json.dumps(coverage(args.run_id), indent=2))


def cmd_stats(args):
    g = load_asset_graph()
    by_type = {}
    for n in g["nodes"].values():
        by_type[n["type"]] = by_type.get(n["type"], 0) + 1
    print(json.dumps({"nodes": len(g["nodes"]), "edges": len(g["edges"]), "by_type": by_type}, indent=2))


def main():
    ap = argparse.ArgumentParser(description="dual-graph store and course-ledger adapter")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("import-ledger"); pi.add_argument("ledger"); pi.add_argument("run_dir")
    pi.add_argument("--run-id"); pi.set_defaults(func=cmd_import)
    pc = sub.add_parser("coverage"); pc.add_argument("--run-id"); pc.set_defaults(func=cmd_coverage)
    ps = sub.add_parser("stats"); ps.set_defaults(func=cmd_stats)
    args = ap.parse_args(); args.func(args)


if __name__ == "__main__":
    main()
