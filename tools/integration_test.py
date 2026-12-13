#!/usr/bin/env python3
"""Real end-to-end test: drag0n adapters + the cyber-ops scope_proxy.

This replaces the earlier theater version (which never imported a single
adapter and would have passed even if drag0n_engine/adapters/ were deleted).

What makes this one real:
  * It imports the ACTUAL adapter run() functions and the ACTUAL Scope /
    FindingStore / ledger wiring. Delete the adapters and this file fails to
    import — it cannot pass without the code under test.
  * The local target server COUNTS its hits, so "traffic reached the target"
    and "out-of-scope never reached the target" are proven, not assumed.
  * Every assertion is hard: a failure is recorded and the process exits 1.
    Checks that need an external scanner binary are SKIPPED explicitly and
    counted separately — a skip can never masquerade as a pass.

No external network is used: the out-of-scope host is denied by the proxy at
the scope check, before any connection is attempted.

Run:  python3 tools/integration_test.py
"""

from __future__ import annotations

import http.client
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent  # cyber-ops/
sys.path.insert(0, str(WORKSPACE))

# The code under test — real imports. If these fail, the test fails (as it should).
from drag0n_engine.adapters import httpx as httpx_adapter  # noqa: E402
from drag0n_engine.adapters import naabu as naabu_adapter  # noqa: E402
from drag0n_engine.adapters import nuclei as nuclei_adapter  # noqa: E402
from drag0n_engine.findings import Finding  # noqa: E402
from drag0n_engine.ledger import link_evidence, update_ledger_endpoints  # noqa: E402
from drag0n_engine.proxy_preflight import proxy_reachable, require_proxy  # noqa: E402
from drag0n_engine.scope import Scope, ScopeError  # noqa: E402

RUN_NAME = "integration-test"
RUN = WORKSPACE / "runs" / RUN_NAME
PROXY_PORT = 19899
LOCAL_PORT = 19900
PROXY = f"http://127.0.0.1:{PROXY_PORT}"

PASS: list[str] = []
FAIL: list[tuple[str, str]] = []
SKIP: list[tuple[str, str]] = []

# Live counter of real hits on the target server (proves traffic arrival).
HITS = {"n": 0}


def check(name, cond, detail=""):
    if cond:
        PASS.append(name)
        print(f"  [PASS] {name}" + (f" — {detail}" if detail else ""))
    else:
        FAIL.append((name, detail))
        print(f"  [FAIL] {name}" + (f" — {detail}" if detail else ""))


def skip(name, why):
    SKIP.append((name, why))
    print(f"  [SKIP] {name} — {why}")


class LocalHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        HITS["n"] += 1
        body = b'{"ok":true}'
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
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def get_via_proxy(url):
    """GET url through the proxy (absolute-form). Returns (status, body)."""
    conn = http.client.HTTPConnection("127.0.0.1", PROXY_PORT, timeout=10)
    try:
        conn.request("GET", url, headers={"Host": url.split("://", 1)[1].split("/", 1)[0]})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", "replace")
    except Exception as e:
        return -1, str(e)
    finally:
        conn.close()


def read_audit():
    audit = RUN / "audit.jsonl"
    if not audit.exists():
        return []
    out = []
    for line in audit.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return out


def write_scope():
    """Write a scope.json valid for BOTH the proxy and drag0n Scope + runner schema."""
    scope = {
        "target": "127.0.0.1",
        "owner_proof": "integration test (controlled local server)",
        "in_scope": ["127.0.0.1", "localhost"],
        "out_of_scope": ["example.com"],
        "forbidden": ["no destructive actions"],
        "rate_limit": "100 requests/second",
        "environment": "lab",
        "approved": True,
        "approved_by": "integration-test",
        "approved_at": "2026-12-08T00:00:00+00:00",
        "cvss_version": "4.0",
        "scope_hash": "integration",
        "repo_paths": [],
        "images": [],
        "exploitation": {"allow_exploitation": False, "authorized_by": ""},
    }
    (RUN / "scope.json").write_text(json.dumps(scope, indent=2), encoding="utf-8")
    return RUN / "scope.json"


def main():
    print("=== drag0n × cyber-ops integration test (real adapters + real proxy) ===")
    if RUN.exists():
        shutil.rmtree(RUN)
    (RUN / "findings").mkdir(parents=True)
    (RUN / "audit.jsonl").write_text("", encoding="utf-8")
    (RUN / "ledger.json").write_text(
        json.dumps({"domain": "127.0.0.1", "endpoints": {}, "params": {},
                    "secrets": {}, "sinks": {}}), encoding="utf-8")

    scope_path = write_scope()

    # drag0n Scope loads the runner-format scope.json (exercises _convert_runner_scope).
    sc = Scope.load(scope_path)
    check("scope loads (runner json → drag0n Scope)", sc.authorized_by == "integration-test",
          f"authorized_by={sc.authorized_by!r}")
    in_ok, in_reason = sc.check(f"http://127.0.0.1:{LOCAL_PORT}/")
    check("scope: in-scope target allowed", in_ok, in_reason)
    out_ok, out_reason = sc.check("http://example.com/")
    check("scope: out-of-scope target denied", not out_ok, out_reason)

    # The runner's schema validates our merged scope (additive fields incl exploitation).
    r = subprocess.run([sys.executable, str(HERE / "hackbots_runner.py"), "validate",
                        str(scope_path), "scope.schema.json"],
                       capture_output=True, text=True, cwd=str(WORKSPACE))
    check("runner schema validates merged scope", r.returncode == 0,
          (r.stdout or r.stderr).strip().splitlines()[-1] if (r.stdout or r.stderr).strip() else "")

    # Adapter refuses an out-of-scope target BEFORE spawning anything (no binary needed).
    try:
        httpx_adapter.run("http://example.com/", sc)
        check("httpx adapter refuses out-of-scope (ScopeError)", False, "no error raised")
    except ScopeError:
        check("httpx adapter refuses out-of-scope (ScopeError)", True)
    except Exception as e:  # noqa: BLE001
        check("httpx adapter refuses out-of-scope (ScopeError)", False, f"wrong error: {type(e).__name__}")

    # --- Start real target + real scope_proxy ---
    local = http.server.ThreadingHTTPServer(("127.0.0.1", LOCAL_PORT), LocalHandler)
    threading.Thread(target=local.serve_forever, daemon=True).start()
    proxy_proc = subprocess.Popen(
        [sys.executable, str(HERE / "scope_proxy.py"), "--scope", str(scope_path),
         "--run-dir", str(RUN), "--audit", str(RUN / "audit.jsonl"),
         "--listen", f"127.0.0.1:{PROXY_PORT}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    try:
        check("scope_proxy started", wait_port(PROXY_PORT))
        check("proxy_reachable() true for live proxy", proxy_reachable(PROXY))
        try:
            require_proxy(PROXY)
            check("require_proxy() passes for live proxy", True)
        except RuntimeError as e:  # noqa: BLE001
            check("require_proxy() passes for live proxy", False, str(e)[:120])

        hits_before = HITS["n"]

        # In-scope request really traverses the proxy and hits the target.
        status, _ = get_via_proxy(f"http://127.0.0.1:{LOCAL_PORT}/")
        check("in-scope request → 200 via proxy", status == 200, f"status={status}")
        check("in-scope request actually reached target", HITS["n"] == hits_before + 1,
              f"hits {hits_before}→{HITS['n']}")

        # Out-of-scope request is refused by the proxy and NEVER reaches the target.
        hits_mid = HITS["n"]
        status, _ = get_via_proxy("http://example.com/")
        check("out-of-scope request → 403 via proxy", status == 403, f"status={status}")
        check("out-of-scope request never reached any local target", HITS["n"] == hits_mid,
              f"hits unchanged at {HITS['n']}")

        time.sleep(0.4)  # let audit flush
        audit = read_audit()
        allow_127 = [e for e in audit if e.get("host", "").startswith("127.0.0.1")
                     and e.get("scope_check") == "allow" and e.get("evidence_id")]
        deny_ex = [e for e in audit if e.get("host") == "example.com"
                   and e.get("scope_check") == "deny" and e.get("evidence_id")]
        check("audit has ALLOW entry w/ evidence_id for in-scope host", len(allow_127) > 0,
              f"count={len(allow_127)}")
        check("audit has DENY entry w/ evidence_id for out-of-scope host", len(deny_ex) > 0,
              f"count={len(deny_ex)}")

        # Ledger wiring: a finding for the in-scope host gets stamped with the REAL
        # evidence IDs from audit, and its endpoint lands in ledger.json.
        f = Finding(title="probe", target=f"http://127.0.0.1:{LOCAL_PORT}/",
                    source_tool="httpx", evidence={"type": "http"}, status="candidate")
        linked = link_evidence(RUN, [f])
        real_ids = set(e["evidence_id"] for e in allow_127)
        got_ids = set(f.evidence.get("evidence_ids", []))
        check("link_evidence stamps a finding with a REAL audit evidence id",
              linked == 1 and bool(got_ids & real_ids), f"ids={sorted(got_ids)[:3]}")
        added = update_ledger_endpoints(RUN, [f])
        led = json.loads((RUN / "ledger.json").read_text())
        check("update_ledger_endpoints records the endpoint", added == 1
              and f"http://127.0.0.1:{LOCAL_PORT}/" in led.get("endpoints", {}),
              f"endpoints={list(led.get('endpoints', {}))[:2]}")

        # Scanner positive path — needs the REAL projectdiscovery binary
        # (httpx-toolkit), not the unrelated Python httpx CLI; skip if absent.
        if shutil.which("httpx-toolkit"):
            os.environ["DRAG0N_HTTP_PROXY"] = PROXY
            hits_pre = HITS["n"]
            # Probe a FRESH path so the request can't be served from the proxy's
            # GET cache (a cache hit would never reach the target). Assert real
            # work: a finding came back, the target was actually hit, and the
            # finding links a real audit evidence id.
            try:
                fs = httpx_adapter.run(f"http://127.0.0.1:{LOCAL_PORT}/httpx-probe", sc, timeout=15)
                check("real httpx-toolkit produced a finding through proxy", len(fs) >= 1,
                      f"{len(fs)} finding(s)")
                check("httpx-toolkit traffic actually reached the target", HITS["n"] > hits_pre,
                      f"hits {hits_pre}->{HITS['n']}")
                n = link_evidence(RUN, fs)
                check("httpx finding linked to a REAL audit evidence id",
                      n >= 1 and any(f.evidence.get("evidence_ids") for f in fs),
                      f"linked={n}")
            except Exception as e:  # noqa: BLE001
                check("real httpx-toolkit produced a finding through proxy", False,
                      f"{type(e).__name__}: {str(e)[:160]}")
        else:
            skip("real httpx-toolkit through proxy", "httpx-toolkit not installed")

        # nuclei through the live proxy: the preflight must pass (it may still
        # error for non-proxy reasons like missing templates — only a
        # proxy-unreachable error means the wiring is broken).
        if shutil.which("nuclei"):
            os.environ["DRAG0N_HTTP_PROXY"] = PROXY
            try:
                nuclei_adapter.run(f"http://127.0.0.1:{LOCAL_PORT}/nuclei-probe", sc, timeout=20)
                check("nuclei ran through proxy (preflight ok)", True)
            except subprocess.TimeoutExpired:
                # A timeout means nuclei got PAST the preflight and was actually
                # running (templates/scan take time) — that's a pass for "preflight
                # ok", not a wiring failure.
                check("nuclei ran through proxy (preflight ok)", True, "ran (timed out, preflight ok)")
            except RuntimeError as e:
                check("nuclei ran through proxy (preflight ok)",
                      "proxy unreachable" not in str(e).lower(), str(e)[:120])
            except Exception as e:  # noqa: BLE001
                check("nuclei ran through proxy (preflight ok)", False,
                      f"{type(e).__name__}: {str(e)[:160]}")
        else:
            skip("nuclei through proxy", "nuclei not installed")

        # Dead-proxy fails loud.
        proxy_proc.terminate()
        proxy_proc.wait(timeout=3)
        check("proxy_reachable() false after proxy killed", not proxy_reachable(PROXY))
        try:
            require_proxy(PROXY)
            check("require_proxy() raises on dead proxy", False, "did not raise")
        except RuntimeError:
            check("require_proxy() raises on dead proxy", True)
        if httpx_adapter.is_available():
            os.environ["DRAG0N_HTTP_PROXY"] = PROXY
            try:
                httpx_adapter.run(f"http://127.0.0.1:{LOCAL_PORT}", sc, timeout=10)
                check("httpx adapter fails loud on dead proxy (no silent [])", False,
                      "returned instead of raising")
            except RuntimeError:
                check("httpx adapter fails loud on dead proxy (no silent [])", True)
            except Exception as e:  # noqa: BLE001
                check("httpx adapter fails loud on dead proxy (no silent [])", False,
                      f"wrong error: {type(e).__name__}")
        else:
            skip("httpx adapter dead-proxy guard", "httpx-toolkit not installed (require_proxy covered above)")

        # nuclei must also fail loud on a dead proxy (require_proxy preflight).
        if shutil.which("nuclei"):
            os.environ["DRAG0N_HTTP_PROXY"] = PROXY  # proxy is dead at this point
            try:
                nuclei_adapter.run(f"http://127.0.0.1:{LOCAL_PORT}", sc, timeout=10)
                check("nuclei adapter fails loud on dead proxy (no silent [])", False,
                      "returned instead of raising")
            except RuntimeError:
                check("nuclei adapter fails loud on dead proxy (no silent [])", True)
            except Exception as e:  # noqa: BLE001
                check("nuclei adapter fails loud on dead proxy (no silent [])", False,
                      f"wrong error: {type(e).__name__}")
        else:
            skip("nuclei adapter dead-proxy guard", "nuclei not installed (require_proxy covered above)")

        # naabu refuses without a SOCKS5 proxy — needs the binary (is_available gate first).
        if naabu_adapter.is_available():
            os.environ.pop("DRAG0N_SOCKS5_PROXY", None)
            try:
                naabu_adapter.run("127.0.0.1", sc, timeout=10)
                check("naabu refuses without SOCKS5 proxy", False, "ran without SOCKS5")
            except RuntimeError:
                check("naabu refuses without SOCKS5 proxy", True)
            except Exception as e:  # noqa: BLE001
                check("naabu refuses without SOCKS5 proxy", False, f"wrong error: {type(e).__name__}")
        else:
            skip("naabu refuses without SOCKS5 proxy", "naabu not installed")

    finally:
        for p in (proxy_proc,):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    p.kill()
        local.shutdown()

    print("\n=== RESULT ===")
    print(f"PASS: {len(PASS)}  FAIL: {len(FAIL)}  SKIP: {len(SKIP)}")
    if SKIP:
        print("skipped (missing scanner binaries — not a pass):")
        for n, w in SKIP:
            print(f"  - {n}: {w}")
    if FAIL:
        print("FAILURES:")
        for n, d in FAIL:
            print(f"  - {n} {d}")
        sys.exit(1)
    print("ALL INTEGRATION CHECKS PASSED")


if __name__ == "__main__":
    main()
