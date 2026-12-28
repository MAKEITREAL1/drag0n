"""Run the drag0n web UI.

    python -m drag0n_engine.webui [--db drag0n_run.db] [--host 127.0.0.1] [--port 8787]

G1 is a read-only dashboard over the findings DB. G2 adds a human-triage overlay
(dispositions in a sidecar DB) behind a per-process token. Mutating endpoints are
refused on a non-loopback bind unless --allow-remote is given: a control plane on a
reachable interface is a CSRF / triage-tamper surface.
"""
from __future__ import annotations

import argparse
import ipaddress

import uvicorn

from .app import create_app


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost",)


def main() -> None:
    ap = argparse.ArgumentParser(prog="drag0n-webui", description="drag0n dashboard + triage")
    ap.add_argument("--db", default="drag0n_run.db", help="path to drag0n_run.db (read-only)")
    ap.add_argument("--triage-db", default=None,
                    help="sidecar DB for human dispositions (default: <db>_triage.db)")
    ap.add_argument("--audit", default=None,
                    help="scope-proxy audit.jsonl to tail on the live-traffic page "
                         "(read-only; a fixed path, never user-supplied at request time)")
    ap.add_argument("--host", default="127.0.0.1", help="bind host (loopback by default)")
    ap.add_argument("--port", type=int, default=8787, help="bind port")
    ap.add_argument("--allow-remote", action="store_true",
                    help="permit a non-loopback bind (DANGER: exposes the triage control plane)")
    args = ap.parse_args()

    if not _is_loopback(args.host) and not args.allow_remote:
        raise SystemExit(
            f"refusing to bind the control plane to non-loopback host {args.host!r} "
            "without --allow-remote (a reachable triage endpoint is a tamper surface)")

    app = create_app(args.db, triage_db_path=args.triage_db, audit_path=args.audit)
    token = app.state.launch_token
    print(f"drag0n web UI → http://{args.host}:{args.port}  [db: {args.db}]")
    print(f"triage token (needed to save dispositions): {token}")
    if args.audit:
        print(f"live traffic: tailing {args.audit}")
    if not _is_loopback(args.host):
        print("WARNING: bound to a non-loopback host — the triage control plane is reachable "
              "off this machine.")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
