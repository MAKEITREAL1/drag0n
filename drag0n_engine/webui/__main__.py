"""Run the drag0n web UI (G1, read-only).

    python -m drag0n_engine.webui [--db drag0n_run.db] [--host 127.0.0.1] [--port 8787]

Binds to loopback by default. This is the read-only dashboard; later a
``drag0n serve`` subcommand will wrap this (and G2's scan control).
"""
from __future__ import annotations

import argparse

import uvicorn

from .app import create_app


def main() -> None:
    ap = argparse.ArgumentParser(prog="drag0n-webui", description="drag0n read-only dashboard")
    ap.add_argument("--db", default="drag0n_run.db", help="path to drag0n_run.db (read-only)")
    ap.add_argument("--host", default="127.0.0.1", help="bind host (loopback by default)")
    ap.add_argument("--port", type=int, default=8787, help="bind port")
    args = ap.parse_args()
    app = create_app(args.db)
    print(f"drag0n web UI (read-only) → http://{args.host}:{args.port}  [db: {args.db}]")
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
