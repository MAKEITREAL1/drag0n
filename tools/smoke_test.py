#!/usr/bin/env python3
"""
smoke_test.py — single-command verification of the cyber-ops Phase 1 controls.

Checks:
  1. runner commands work (init/advance/status/validate)
  2. scope proxy ALLOWS an in-scope request and logs it to audit.jsonl
  3. scope proxy DENIES an out-of-scope request with 403 (no forwarding)
  4. secrets (Authorization header, token query param) are masked in audit.jsonl
  5. KILL switch halts egress (subsequent in-scope request -> 403)
  6. runner refuses to advance while kill is active

Run: python3 tools/smoke_test.py
"""

import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
RUNS = WORKSPACE / "runs"
RUN_NAME = "smoke-test"
RUN = RUNS / RUN_NAME
PROXY_PORT = 18899
LOCAL_PORT = 18900
PROXY = f"http://127.0.0.1:{PROXY_PORT}"

PASS = []
FAIL = []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append((name, detail))
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))


class LocalHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ok":true,"path":"' + self.path.encode() + b'"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def wait_port(port, timeout=8):
    end = time.time() + timeout
    while time.time() < end:
        import socket
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def request_via_proxy(url, headers=None):
    # Raw absolute-form HTTP through the proxy — bypasses urllib's no_proxy logic.
    import http.client
    from urllib.parse import urlparse
    os.environ["no_proxy"] = ""
    os.environ["NO_PROXY"] = ""
    p = urlparse(url)
    conn = http.client.HTTPConnection("127.0.0.1", PROXY_PORT, timeout=10)
    h = dict(headers or {})
    h["Host"] = p.netloc
    try:
        conn.request("GET", url, headers=h)  # absolute-form URL
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data.decode("utf-8", "replace")
    except Exception as e:
        return -1, str(e)
    finally:
        conn.close()


def main():
    print("=== cyber-ops Phase 1 smoke test ===")

    if RUN.exists():
        shutil.rmtree(RUN)

    # 1. runner init + GATE 1 approval
    r = subprocess.run([sys.executable, str(HERE / "hackbots_runner.py"), "init", RUN_NAME,
                        "--target", "127.0.0.1", "--in-scope", "127.0.0.1,localhost",
                        "--out-of-scope", "example.com,pay.example.com", "--environment", "lab"],
                       capture_output=True, text=True)
    check("runner init", r.returncode == 0, r.stderr.strip()[:120])

    scope_path = RUN / "scope.json"
    s = json.load(open(scope_path))
    import hashlib
    s.update(owner_proof="smoke test (controlled local server)", approved=True,
             approved_by="smoke-test", approved_at="2026-11-24T00:00:00+00:00",
             scope_hash=hashlib.sha256(b"smoke").hexdigest())
    json.dump(s, open(scope_path, "w"), indent=2)

    r = subprocess.run([sys.executable, str(HERE / "hackbots_runner.py"), "validate",
                        str(scope_path), "scope.schema.json"], capture_output=True, text=True)
    check("scope schema validation", r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout else r.stderr[:120])

    # 2. start local target server + proxy
    local = http.server.ThreadingHTTPServer(("127.0.0.1", LOCAL_PORT), LocalHandler)
    threading.Thread(target=local.serve_forever, daemon=True).start()

    proxy_cmd = [sys.executable, str(HERE / "scope_proxy.py"),
                 "--scope", str(scope_path), "--run-dir", str(RUN),
                 "--audit", str(RUN / "audit.jsonl"), "--listen", f"127.0.0.1:{PROXY_PORT}"]
    proc = subprocess.Popen(proxy_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        check("proxy started", wait_port(PROXY_PORT), "listening" if wait_port(PROXY_PORT) else "not listening")

        # ALWAYS log a secret to verify masking (in-scope request w/ token + auth header)
        status, body = request_via_proxy(
            f"http://127.0.0.1:{LOCAL_PORT}/api/login?token=SUPERSECRET123456&user=alice",
            headers={"Authorization": "Bearer SECRET_TOKEN_abcdefgh"})
        check("in-scope request allowed", status == 200, f"HTTP {status}")

        # OUT-OF-SCOPE request -> must be denied 403 (no forwarding)
        status, body = request_via_proxy("http://example.com/admin")
        check("out-of-scope request denied (403)", status == 403, f"HTTP {status}: {body[:80]}")

        audit_path = RUN / "audit.jsonl"
        lines = audit_path.read_text(encoding="utf-8").splitlines() if audit_path.exists() else []
        entries = [json.loads(x) for x in lines if x.strip()]
        allow = [e for e in entries if e.get("scope_check") == "allow"]
        deny = [e for e in entries if e.get("scope_check") == "deny"]
        check("audit has allow entry", len(allow) >= 1, f"allows={len(allow)}")
        check("audit has deny entry", len(deny) >= 1, f"denies={len(deny)}")

        blob = audit_path.read_text(encoding="utf-8")
        check("token query masked in audit", "SUPERSECRET123456" not in blob)
        check("Authorization header masked in audit", "SECRET_TOKEN_abcdefgh" not in blob)
        check("evidence IDs present", all("evidence_id" in e for e in entries))

        # KILL switch -> in-scope request now denied
        subprocess.run([sys.executable, str(HERE / "hackbots_runner.py"), "kill", RUN_NAME,
                        "--reason", "smoke test"], capture_output=True, text=True)
        status, body = request_via_proxy(f"http://127.0.0.1:{LOCAL_PORT}/api/login")
        check("kill switch blocks egress", status == 403, f"HTTP {status}")

        r = subprocess.run([sys.executable, str(HERE / "hackbots_runner.py"), "advance", RUN_NAME],
                           capture_output=True, text=True)
        check("runner refuses advance under kill", r.returncode != 0 and "KILL" in (r.stdout + r.stderr),
              (r.stdout + r.stderr).strip()[:100])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        local.shutdown()

    print("\n=== RESULT ===")
    print(f"PASS: {len(PASS)}  FAIL: {len(FAIL)}")
    if FAIL:
        for n, d in FAIL:
            print(f"  FAILED: {n} {d}")
        sys.exit(1)
    print("ALL SMOKE CHECKS PASSED")


if __name__ == "__main__":
    main()
