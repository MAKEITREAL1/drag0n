#!/usr/bin/env python3
"""
detectability_check.py — v4 Q5 self-validation metric.

Scans this run's own artifacts for the agentic-attack signatures documented by
ThreatDefence/agentic-attack-detections (opencode CLI process tree, AI model API
calls, interactsh/OOB domains, ARTEX-style user agents). This is a self-check,
NOT an evasion claim: the report states that our runs ARE detectable.

The full external rule repo is not cloned (no web access, operator approval
pending). This local subset runs offline; when the repo is approved, extend with
its Sigma/Suricata rules.
"""

import argparse
import json
import re
from pathlib import Path

PATTERNS = {
    "opencode-agent-cli": re.compile(r"\bopencode\b|@cyber-ops", re.I),
    "ai-model-api": re.compile(r"integrate\.api\.nvidia|api\.openai|api\.anthropic|/v1/chat/completions", re.I),
    "oob-testing-domain": re.compile(r"interactsh|burpcollaborator|dnslog\.cn", re.I),
    "artex-fingerprint": re.compile(r"artex-[a-z]+/1\.0|X-Artex-Auth", re.I),
    "scanner-user-agent": re.compile(r"(ffuf|nuclei|katana|sqlmap|nmap)/\d", re.I),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("run_dir")
    args = ap.parse_args()
    run = Path(args.run_dir)
    artifacts = ["state.json", "events.jsonl", "audit.jsonl", "ledger.json", "report.md"]
    blob = ""
    for name in artifacts:
        p = run / name
        if p.is_file():
            blob += "\n" + p.read_text(encoding="utf-8", errors="ignore")
    hits = {}
    for name, rx in PATTERNS.items():
        found = rx.findall(blob)
        hits[name] = len(found)
    report = {
        "run": run.name,
        "mode": "local subset (external ThreatDefence repo not cloned — approval pending)",
        "signatures_tripped": sum(1 for v in hits.values() if v),
        "signatures_total": len(PATTERNS),
        "hits": hits,
        "interpretation": "Detectability self-validation, not evasion. opencode/model-API traffic is expected and should be disclosed in report.md.",
    }
    out = run / "detectability.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
