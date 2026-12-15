#!/usr/bin/env python3
"""Scope-enforcing SOCKS5 proxy — the network-layer gate for naabu.

naabu is a TCP port scanner; the HTTP scope_proxy can't carry raw port scans, so
naabu routes its CONNECT-mode scan through a SOCKS5 proxy instead. This is that
proxy: for every CONNECT it checks the destination host against the run's scope
(the SAME scope.json the HTTP proxy uses), allows or rejects it, logs the
decision to the run's audit.jsonl, and only then relays bytes. An out-of-scope
host is refused with SOCKS5 reply 0x02 (not allowed by ruleset) — a port scan can
never reach a host the engagement didn't authorize.

Stdlib only. Run it the same way as scope_proxy.py:

    python3 tools/socks5_scope_proxy.py --scope scope.json --run-dir runs/x \
        --audit runs/x/audit.jsonl --listen 127.0.0.1:1080

`drag0n scan --proxy auto` starts it for you and sets DRAG0N_SOCKS5_PROXY.
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import select
import socket
import socketserver
import struct
import sys
import threading
from pathlib import Path

# Reuse the HTTP proxy's Scope (same scope.json shape + host matching).
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from scope_proxy import Scope  # noqa: E402

_SOCKS5 = 0x05
_CONNECT = 0x01
# reply codes
_OK, _NOT_ALLOWED, _REFUSED, _CMD_UNSUPP, _ATYP_UNSUPP = 0x00, 0x02, 0x05, 0x07, 0x08

_counter_lock = threading.Lock()
_counter = 0

# When set, audit one line per accepted connection with the first bytes seen —
# useful to prove whether a client (e.g. naabu) is reaching the proxy at all.
_DEBUG = bool(os.getenv("DRAG0N_SOCKS5_DEBUG"))


class _ProtocolError(Exception):
    """A client reached us but could not complete the SOCKS5 handshake."""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat()


def _next_evidence_id() -> str:
    global _counter
    with _counter_lock:
        _counter += 1
        return f"ev-s5-{_counter:06d}"


class _Handler(socketserver.BaseRequestHandler):
    # set on the server
    scope: Scope = None           # type: ignore
    audit_path: str = ""
    audit_lock = threading.Lock()

    # ---- audit ----
    def _audit(self, host, port, decision, reason, status):
        if not self.audit_path:
            return
        rec = {"ts": _now(), "evidence_id": _next_evidence_id(), "proto": "socks5",
               "method": "CONNECT", "url": f"{host}:{port}", "host": host,
               "scope_check": decision, "scope_reason": reason, "status": status}
        try:
            with self.audit_lock, open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec) + "\n")
        except OSError:
            pass

    def _reply(self, code):
        # VER REP RSV ATYP(IPv4) BND.ADDR(0.0.0.0) BND.PORT(0)
        try:
            self.request.sendall(struct.pack("!BBBB", _SOCKS5, code, 0x00, 0x01)
                                 + socket.inet_aton("0.0.0.0") + struct.pack("!H", 0))
        except OSError:
            pass

    def _recvn(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.request.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("short read")
            buf += chunk
        return buf

    def handle(self):
        try:
            self._handle()
        except _ProtocolError as exc:
            # A client reached us but couldn't speak SOCKS5 — audit it so
            # "can't talk to the proxy" is visible instead of masquerading as a
            # clean scan with no open ports.
            try:
                self._audit("-", 0, "error", str(exc), 400)
            except OSError:
                pass
        except (ConnectionError, OSError):
            pass

    def _handle(self):
        # Peek (non-destructive) at the opening bytes so a malformed or absent
        # handshake is diagnosable — the one thing that tells us whether a client
        # like naabu is reaching us at all.
        try:
            peek = self.request.recv(16, socket.MSG_PEEK)
        except OSError:
            peek = b""
        if _DEBUG:
            self._audit("-", 0, "info", f"conn peek={peek[:12].hex() or 'empty'}", 100)
        if not peek:
            raise _ProtocolError("handshake: client sent no data")

        # --- greeting: VER NMETHODS METHODS... ---
        ver, nmethods = self._recvn(2)
        if ver != _SOCKS5:
            raise _ProtocolError(
                f"handshake: bad version {ver:#x} (peek={peek[:12].hex()})")
        self._recvn(nmethods)                       # ignore offered methods
        self.request.sendall(struct.pack("!BB", _SOCKS5, 0x00))   # no-auth

        # --- request: VER CMD RSV ATYP DST.ADDR DST.PORT ---
        ver, cmd, _rsv, atyp = self._recvn(4)
        if ver != _SOCKS5:
            raise _ProtocolError(f"request: bad version {ver:#x}")
        if cmd != _CONNECT:
            self._audit("-", 0, "error", f"unsupported cmd {cmd:#x}", 400)
            self._reply(_CMD_UNSUPP)
            return
        if atyp == 0x01:                            # IPv4
            host = socket.inet_ntoa(self._recvn(4))
        elif atyp == 0x03:                          # domain
            ln = self._recvn(1)[0]
            host = self._recvn(ln).decode("utf-8", "replace")
        elif atyp == 0x04:                          # IPv6
            host = socket.inet_ntop(socket.AF_INET6, self._recvn(16))
        else:
            self._audit("-", 0, "error", f"unsupported atyp {atyp:#x}", 400)
            self._reply(_ATYP_UNSUPP)
            return
        port = struct.unpack("!H", self._recvn(2))[0]

        # --- SCOPE GATE ---
        in_scope, reason = self.scope.check(host)
        if not in_scope:
            self._audit(host, port, "deny", reason, 403)
            self._reply(_NOT_ALLOWED)
            return

        # --- connect to the real target, then relay ---
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            self._audit(host, port, "allow", reason, 502)   # in scope, port not open
            self._reply(_REFUSED)
            return
        self._audit(host, port, "allow", reason, 200)
        self._reply(_OK)
        self._relay(self.request, upstream)

    @staticmethod
    def _relay(a, b):
        socks = [a, b]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 60)
                if not r:
                    break
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (b if s is a else a).sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


def main(argv=None):
    ap = argparse.ArgumentParser(description="scope-enforcing SOCKS5 proxy (naabu)")
    ap.add_argument("--scope", required=True)
    ap.add_argument("--run-dir", default=None)
    ap.add_argument("--audit", default=None)
    ap.add_argument("--listen", default="127.0.0.1:1080")
    args = ap.parse_args(argv)

    host, _, port = args.listen.rpartition(":")
    rd = Path(args.run_dir) if args.run_dir else Path(".")
    audit = args.audit or (str(rd / "audit.jsonl") if args.run_dir else "")
    scope = Scope(args.scope, rd, audit)

    _Handler.scope = scope
    _Handler.audit_path = audit

    srv = _Server((host or "127.0.0.1", int(port)), _Handler)
    print(f"socks5 scope proxy listening on {args.listen}", flush=True)
    print(f"  in_scope={scope.in_scope}  out_of_scope={scope.out_of_scope}", flush=True)
    print(f"  audit={audit}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
