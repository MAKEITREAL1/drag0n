"""drag0n web UI (G1) — read-only dashboard, FastAPI.

Opens the run DB READ-ONLY (sqlite ``mode=ro`` URI) so the UI can never write or
migrate the operator's data. Everything rendered from a finding is HTML-escaped —
findings carry untrusted scanner/target output, exactly as the HTML report escapes
it. Secret values are never rendered (gitleaks/trivy already redact; we also only
surface an allowlist of safe evidence fields).
"""
from __future__ import annotations

import hmac
import html
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .triage import (DEFAULT_DISPOSITION, DISPOSITION_LABEL, DISPOSITIONS,
                     TriageStore)
from .launcher import ScanLauncher, ScanLaunchError, LAUNCHABLE_SUITES

# How each analyst disposition is shown — beside, never replacing, the engine tier.
# Deliberately NOT red: red belongs to the validated tier, and a human "confirm"
# of a candidate is triage, not proof, so it must never read as a validated badge.
_DISPOSITION_CSS = {
    "unreviewed": "#4b5563",
    "confirmed": "#2563eb",
    "dismissed": "#6b7280",
    "needs-info": "#7c3aed",
}

# ----- tiers: how a finding's trust level is shown (the honesty rails) ----------
# validated  -> red    : drag0n-confirmed, reproducible proof
# candidate  -> amber  : a lead, NOT proof — "confirm manually"
# coverage   -> grey   : a coverage/abstain note — NEVER "clean"
_TIER_CSS = {
    "validated": ("#b91c1c", "VALIDATED"),
    "candidate": ("#b45309", "candidate"),
    "coverage": ("#4b5563", "coverage / abstain"),
}


def _tier(status: str, ev: dict) -> str:
    if status == "validated":
        return "validated"
    if (ev or {}).get("type") == "coverage":
        return "coverage"
    return "candidate"


def _ro_conn(db_path: str) -> Optional[sqlite3.Connection]:
    """Read-only connection; None if the DB is missing/unreadable."""
    p = Path(db_path)
    if not p.exists():
        return None
    conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def _rows(db_path: str):
    conn = _ro_conn(db_path)
    if conn is None:
        return []
    try:
        rows = conn.execute("SELECT * FROM findings ORDER BY created_at").fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        try:
            d["evidence"] = json.loads(d.get("evidence") or "{}")
        except (ValueError, TypeError):
            d["evidence"] = {}
        out.append(d)
    return out


# ----- safe evidence rendering: an allowlist, never the raw blob --------------
_SAFE_EV_FIELDS = ("poc", "signature", "note", "param", "location", "verdict",
                   "coalesced_count", "static_excluded", "reason")


def _evidence_bits(ev: dict) -> list[str]:
    bits = []
    if ev.get("redacted") or ev.get("type") == "secret":
        bits.append("secret value redacted — not stored")
    for k in _SAFE_EV_FIELDS:
        if k in ev and ev[k] not in (None, "", []):
            bits.append(f"{k}: {ev[k]}")
    return bits


_PAGE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>drag0n — {title}</title>{head_extra}<style>
:root{{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
body{{margin:0;background:#0b0e14;color:#e5e7eb;line-height:1.5}}
header{{padding:16px 24px;border-bottom:1px solid #1f2937;display:flex;gap:16px;align-items:baseline}}
header b{{color:#f87171;font-size:1.25rem}} header a{{color:#93c5fd;text-decoration:none;font-size:.9rem}}
main{{padding:20px 24px;max-width:1100px}}
h2{{font-size:1.05rem;margin:22px 0 10px;border-bottom:1px solid #1f2937;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;font-size:.86rem;margin:8px 0}}
th,td{{border:1px solid #1f2937;padding:6px 9px;text-align:left;vertical-align:top}}
th{{background:#111827;font-weight:600}}
a{{color:#93c5fd}} code{{font-family:ui-monospace,Menlo,monospace;font-size:.82rem;color:#cbd5e1;word-break:break-all}}
.badge{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:.72rem;font-weight:700;color:#fff}}
.sev{{color:#9ca3af;font-size:.78rem}}
.note{{background:#111827;border:1px solid #1f2937;border-radius:6px;padding:10px 12px;margin:10px 0;font-size:.82rem;color:#9ca3af}}
.bits{{color:#9ca3af;font-size:.8rem}} .bits span{{display:block}}
.empty{{color:#6b7280;font-style:italic}}
form.tri{{display:flex;flex-direction:column;gap:4px;margin-top:6px}}
form.tri select,form.tri input,form.tri button{{font-size:.78rem;background:#0b0e14;color:#e5e7eb;border:1px solid #374151;border-radius:4px;padding:3px 6px}}
form.tri button{{background:#1f2937;cursor:pointer}}
.disp{{display:inline-block;padding:1px 8px;border-radius:999px;font-size:.7rem;font-weight:700;color:#fff}}
.kill{{background:#7f1d1d;border:1px solid #b91c1c;color:#fecaca;border-radius:6px;padding:8px 12px;margin:10px 0;font-weight:600}}
.tsum{{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}}
.tsum .badge{{font-size:.78rem}}
form.scan{{max-width:640px;display:flex;flex-direction:column;gap:10px;margin:14px 0}}
form.scan label{{font-size:.85rem;color:#cbd5e1}}
form.scan input[type=text]{{background:#0b0e14;color:#e5e7eb;border:1px solid #374151;border-radius:5px;padding:8px 10px;font-size:.9rem;width:100%}}
form.scan .row{{display:flex;gap:8px;align-items:center;font-size:.85rem;color:#cbd5e1}}
form.scan button{{align-self:flex-start;background:#b91c1c;color:#fff;border:none;border-radius:6px;padding:9px 18px;font-size:.9rem;font-weight:600;cursor:pointer}}
pre.log{{background:#000;border:1px solid #1f2937;border-radius:6px;padding:12px;overflow:auto;max-height:460px;font-size:.78rem;color:#cbd5e1;white-space:pre-wrap;word-break:break-all}}
code.cmd{{display:block;background:#000;border:1px solid #1f2937;border-radius:6px;padding:12px;color:#86efac;font-size:.82rem;white-space:pre-wrap;word-break:break-all;margin:8px 0}}
</style></head><body>
<header><b>🐉 drag0n</b><a href="/">runs</a><a href="/findings">all findings</a><a href="/traffic">live traffic</a><a href="/scan">scan</a>
<span style="margin-left:auto;color:#6b7280;font-size:.8rem">read-only · {dbname}</span></header>
<main>{body}</main></body></html>"""


def _esc(x) -> str:
    return html.escape(str(x if x is not None else ""))


def _triage_cell(finding_id: str, current: Optional[dict], token: str) -> str:
    """Disposition badge + an inline, no-JS form to change it. The badge shows the
    human disposition only; the engine tier is a separate column and is never
    overwritten here."""
    disp = (current or {}).get("disposition", DEFAULT_DISPOSITION)
    note = (current or {}).get("note", "") or ""
    color = _DISPOSITION_CSS.get(disp, "#4b5563")
    opts = "".join(
        f'<option value="{_esc(d)}"{" selected" if d == disp else ""}>'
        f'{_esc(DISPOSITION_LABEL[d])}</option>' for d in DISPOSITIONS)
    return (
        f'<span class="disp" style="background:{color}">{_esc(DISPOSITION_LABEL.get(disp, disp))}</span>'
        f'<form class="tri" method="post" action="/triage">'
        f'<input type="hidden" name="finding_id" value="{_esc(finding_id)}">'
        f'<input type="hidden" name="token" value="{_esc(token)}">'
        f'<select name="disposition">{opts}</select>'
        f'<input type="text" name="note" placeholder="note (optional)" value="{_esc(note)}">'
        f'<button type="submit">save</button></form>')


def _default_triage_path(db_path: str) -> str:
    p = Path(db_path)
    return str(p.with_name(p.stem + "_triage.db"))


# ----- live scope-proxy traffic: tail a CONFIGURED audit.jsonl ----------------
# The audit path is fixed at launch, never taken from a query param — a
# user-controlled path here would be an arbitrary-file-read hole in a security
# tool. We render only the scope decision fields, never the (masked) headers.
_TRAFFIC_CSS = {
    "allowed": ("#15803d", "allowed"),
    "blocked": ("#b91c1c", "blocked (out of scope)"),
    "throttled": ("#b45309", "throttled"),
    "error": ("#4b5563", "error"),
}
_AUDIT_TAIL_BYTES = 2_000_000  # only ever read the last ~2 MB of the log


def _read_audit_tail(path: Optional[str], limit: int = 200) -> Optional[list]:
    """Parse the last ``limit`` JSON lines of the configured audit log.

    Returns None when no audit path is configured, [] when it is configured but
    missing/unreadable, else the parsed entries (oldest first). Only the tail of a
    large file is read; malformed lines are skipped, never raised.
    """
    if not path:
        return None
    p = Path(path)
    if not p.exists():
        return []
    try:
        size = p.stat().st_size
        with open(p, "rb") as f:
            if size > _AUDIT_TAIL_BYTES:
                f.seek(size - _AUDIT_TAIL_BYTES)
                f.readline()  # drop the partial first line after the seek
            data = f.read()
    except OSError:
        return []
    out = []
    for ln in data.decode("utf-8", "replace").splitlines()[-limit:]:
        ln = ln.strip()
        if not ln:
            continue
        try:
            e = json.loads(ln)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append(e)
    return out


def _classify_traffic(entry: dict) -> str:
    """Map a scope-proxy audit entry to a traffic class. A rate-limit deny (429)
    is 'throttled', any other deny is 'blocked', so the operator sees scope hold."""
    decision = str(entry.get("scope_check") or "").lower()
    if decision == "allow":
        return "allowed"
    if decision == "error":
        return "error"
    # deny
    status = entry.get("status")
    reason = str(entry.get("scope_reason") or "").lower()
    if status == 429 or "rate" in reason:
        return "throttled"
    return "blocked"


def _audit_time(ts) -> str:
    """ISO-8601 UTC -> HH:MM:SS for compact display; pass anything else through."""
    s = str(ts or "")
    if "T" in s:
        return s.split("T", 1)[1].split("+", 1)[0].split(".", 1)[0]
    return s


def create_app(db_path: str = "drag0n_run.db", *, triage_db_path: Optional[str] = None,
               token: Optional[str] = None, audit_path: Optional[str] = None,
               scope_path: Optional[str] = None, enable_scan_launch: bool = False,
               runs_root: str = "runs") -> FastAPI:
    app = FastAPI(title="drag0n web UI", docs_url=None, redoc_url=None)
    dbname = _esc(Path(db_path).name)
    triage = TriageStore(triage_db_path or _default_triage_path(db_path))
    launcher = ScanLauncher(scope_path=scope_path, db_path=db_path, runs_root=runs_root)
    # Per-process token guarding every mutating request (CSRF defense for a local
    # tool). Generated if not supplied; __main__ reads it back to print on startup.
    launch_token = token or secrets.token_urlsafe(16)
    app.state.launch_token = launch_token
    app.state.triage = triage
    app.state.audit_path = audit_path
    app.state.launcher = launcher
    # Opt-in: the web tier only SPAWNS a scan when explicitly enabled. Off by
    # default, the /scan page vets the target and shows the exact command instead.
    app.state.enable_scan_launch = bool(enable_scan_launch)

    def page(title: str, body: str, head_extra: str = "") -> HTMLResponse:
        return HTMLResponse(_PAGE.format(title=_esc(title), dbname=dbname, body=body,
                                         head_extra=head_extra))

    def _token_ok(got: Optional[str]) -> bool:
        return bool(got) and hmac.compare_digest(str(got), launch_token)

    @app.get("/healthz")
    def healthz():
        return JSONResponse({"ok": True, "db_present": _ro_conn(db_path) is not None})

    @app.post("/triage")
    async def set_triage(request: Request,
                         finding_id: str = Form(...),
                         disposition: str = Form(...),
                         note: str = Form(""),
                         analyst: str = Form(""),
                         token: str = Form("")):
        # HITL + CSRF rail: a disposition is an explicit human action carrying the
        # page's token. A disposition is triage, never proof — it is stored in the
        # sidecar and never touches the finding's engine status/tier.
        if not _token_ok(token):
            return JSONResponse({"ok": False, "error": "bad or missing token"}, status_code=403)
        if disposition not in DISPOSITIONS:
            return JSONResponse({"ok": False, "error": "unknown disposition"}, status_code=400)
        try:
            triage.set(finding_id, disposition, note=note, analyst=analyst)
        except ValueError as e:
            return JSONResponse({"ok": False, "error": str(e)}, status_code=400)
        # Back to where the analyst was (same-origin referer only), else all findings.
        ref = request.headers.get("referer", "")
        base = str(request.base_url).rstrip("/")
        dest = ref if ref.startswith(base) else "/findings"
        return RedirectResponse(dest, status_code=303)

    @app.get("/", response_class=HTMLResponse)
    def index():
        rows = _rows(db_path)
        if not rows:
            return page("runs", '<div class="note">No runs found in the database yet. '
                        'Run a scan (or the self-test range), then refresh.</div>')
        runs: dict = {}
        for r in rows:
            rid = r.get("run_id") or "(unnamed)"
            g = runs.setdefault(rid, {"validated": 0, "candidate": 0, "coverage": 0, "total": 0})
            g[_tier(r["status"], r["evidence"])] += 1
            g["total"] += 1
        body = ["<h2>Runs</h2><table><tr><th>Run</th><th>Validated</th>"
                "<th>Candidate</th><th>Coverage/abstain</th><th>Total</th></tr>"]
        for rid, g in sorted(runs.items()):
            body.append(
                f'<tr><td><a href="/findings?run_id={_esc(rid)}">{_esc(rid)}</a></td>'
                f'<td><span class="badge" style="background:#b91c1c">{g["validated"]}</span></td>'
                f'<td><span class="badge" style="background:#b45309">{g["candidate"]}</span></td>'
                f'<td><span class="badge" style="background:#4b5563">{g["coverage"]}</span></td>'
                f'<td>{g["total"]}</td></tr>')
        body.append("</table>")
        body.append('<div class="note">Tiers are drag0n\'s trust model: '
                    '<b>validated</b> = reproducible proof; <b>candidate</b> = a lead, not proof; '
                    '<b>coverage/abstain</b> = what could not be conclusively tested — never "clean".</div>')
        return page("runs", "".join(body))

    @app.get("/findings", response_class=HTMLResponse)
    def findings(run_id: Optional[str] = None, status: Optional[str] = None):
        rows = _rows(db_path)
        if run_id:
            rows = [r for r in rows if (r.get("run_id") or "(unnamed)") == run_id]
        if status:
            rows = [r for r in rows if _tier(r["status"], r["evidence"]) == status]
        # order: validated, candidate, coverage
        order = {"validated": 0, "candidate": 1, "coverage": 2}
        rows.sort(key=lambda r: order.get(_tier(r["status"], r["evidence"]), 3))
        head = f"Findings{' — ' + _esc(run_id) if run_id else ''}"
        if not rows:
            return page(head, f'<h2>{head}</h2><div class="empty">No findings match.</div>')
        disps = triage.all()
        out = [f"<h2>{head} ({len(rows)})</h2>",
               "<table><tr><th>Tier</th><th>Finding</th><th>Target</th><th>Detail</th>"
               "<th>Disposition (human triage)</th></tr>"]
        for r in rows:
            ev = r["evidence"]
            tier = _tier(r["status"], ev)
            color, label = _TIER_CSS[tier]
            bits = _evidence_bits(ev)
            bits_html = ('<div class="bits">'
                         + "".join(f"<span><code>{_esc(b)}</code></span>" for b in bits)
                         + "</div>") if bits else ""
            out.append(
                f'<tr><td><span class="badge" style="background:{color}">{label}</span>'
                f'<div class="sev">{_esc(r["severity"])} · {_esc(r["source_tool"])}</div></td>'
                f'<td>{_esc(r["title"])}</td>'
                f'<td><code>{_esc(r["target"])}</code></td>'
                f'<td>{_esc(r.get("description") or "")}{bits_html}</td>'
                f'<td>{_triage_cell(r["id"], disps.get(r["id"]), launch_token)}</td></tr>')
        out.append("</table>")
        out.append('<div class="note">Disposition is <b>human triage</b>, kept in a '
                   'separate sidecar DB — it never changes a finding\'s tier. '
                   'Confirming a candidate leaves it a candidate; only reproducible '
                   'proof makes a finding <b>validated</b>.</div>')
        return page(head, "".join(out))

    @app.get("/traffic.json")
    def traffic_json(limit: int = 200):
        entries = _read_audit_tail(audit_path, max(1, min(limit, 1000)))
        if entries is None:
            return JSONResponse({"configured": False, "entries": []})
        rows = [{"ts": e.get("ts"), "method": e.get("method"), "host": e.get("host"),
                 "url": e.get("url"), "decision": _classify_traffic(e),
                 "reason": e.get("scope_reason"), "status": e.get("status"),
                 "evidence_id": e.get("evidence_id")} for e in entries]
        return JSONResponse({"configured": True, "count": len(rows), "entries": rows})

    @app.get("/traffic", response_class=HTMLResponse)
    def traffic(limit: int = 200):
        # read-only live tail of the CONFIGURED audit log; auto-refreshes (no JS).
        refresh = '<meta http-equiv="refresh" content="2">'
        entries = _read_audit_tail(audit_path, max(1, min(limit, 1000)))
        if entries is None:
            return page("live traffic",
                        '<h2>Live scope-proxy traffic</h2><div class="note">No audit log '
                        'configured. Start the UI with <code>--audit &lt;run&gt;/audit.jsonl</code> '
                        '(the scope proxy writes it during a scan) to watch requests here.</div>')
        counts = {"allowed": 0, "blocked": 0, "throttled": 0, "error": 0}
        for e in entries:
            counts[_classify_traffic(e)] += 1
        kill = any(e.get("kill_active") for e in entries[-25:])
        body = ['<h2>Live scope-proxy traffic</h2>',
                '<div class="note">Auto-refreshing every 2s · read-only tail of '
                f'<code>{_esc(Path(audit_path).name)}</code> · showing last {len(entries)} '
                'decision(s). This is what the scope proxy actually allowed or blocked — '
                'a <b>blocked</b> line is scope holding.</div>']
        if kill:
            body.append('<div class="kill">⛔ STOP kill switch is active — the proxy is '
                        'denying every request.</div>')
        body.append('<div class="tsum">')
        for cls in ("allowed", "blocked", "throttled", "error"):
            color, label = _TRAFFIC_CSS[cls]
            body.append(f'<span class="badge" style="background:{color}">{label}: {counts[cls]}</span>')
        body.append('</div>')
        if not entries:
            body.append('<div class="empty">No requests logged yet.</div>')
            return page("live traffic", "".join(body), head_extra=refresh)
        body.append("<table><tr><th>Time (UTC)</th><th>Decision</th><th>Method</th>"
                    "<th>Host / URL</th><th>Reason</th><th>Status</th></tr>")
        for e in reversed(entries):  # newest first
            cls = _classify_traffic(e)
            color, label = _TRAFFIC_CSS[cls]
            url = e.get("url") or e.get("host") or ""
            url = url if len(str(url)) <= 90 else str(url)[:90] + "…"
            body.append(
                f'<tr><td><code>{_esc(_audit_time(e.get("ts")))}</code></td>'
                f'<td><span class="badge" style="background:{color}">{label}</span></td>'
                f'<td>{_esc(e.get("method") or "")}</td>'
                f'<td><code>{_esc(url)}</code></td>'
                f'<td>{_esc(e.get("scope_reason") or "")}</td>'
                f'<td>{_esc(e.get("status"))}</td></tr>')
        body.append("</table>")
        return page("live traffic", "".join(body), head_extra=refresh)

    # ----- scan launch (G2 slice 3) -----------------------------------------
    def _scan_form(msg: str = "", msg_cls: str = "note") -> str:
        enabled = app.state.enable_scan_launch
        mode = ("Launching is <b>ENABLED</b> — submitting starts a scan."
                if enabled else
                "Launching is <b>off</b> (safe default) — submitting vets the target "
                "and shows you the exact command to run. Start the server with "
                "<code>--enable-scan-launch</code> to spawn scans from here.")
        scope_line = (f"scope: <code>{_esc(scope_path)}</code>" if scope_path
                      else "<b>no scope configured</b> — pass <code>--scope</code> to launch")
        parts = ["<h2>Launch a scan</h2>",
                 f'<div class="note">{mode}<br>{scope_line}</div>']
        if msg:
            parts.append(f'<div class="{msg_cls}">{msg}</div>')
        opts = "".join(f'<option value="{_esc(s)}">{_esc(s)}</option>' for s in LAUNCHABLE_SUITES)
        parts.append(
            '<form class="scan" method="post" action="/scan">'
            f'<input type="hidden" name="token" value="{_esc(launch_token)}">'
            '<label>Target (must be in scope)'
            '<input type="text" name="target" placeholder="http://127.0.0.1:5000" required></label>'
            f'<label>Suite <select name="suite">{opts}</select></label>'
            '<div class="row"><input type="checkbox" name="confirm" value="yes" required>'
            'I confirm this target is authorized and in scope.</div>'
            '<button type="submit">Vet / launch</button></form>')
        jobs = app.state.launcher.jobs()
        if jobs:
            parts.append("<h2>Scans</h2><table><tr><th>Job</th><th>Target</th>"
                         "<th>Status</th><th>Started</th></tr>")
            for j in jobs:
                parts.append(
                    f'<tr><td><a href="/scan/{_esc(j.id)}">{_esc(j.id)}</a></td>'
                    f'<td><code>{_esc(j.target)}</code></td>'
                    f'<td>{_esc(j.status)}</td>'
                    f'<td>{_esc(time.strftime("%H:%M:%S", time.gmtime(j.started_at)))} UTC</td></tr>')
            parts.append("</table>")
        return "".join(parts)

    @app.get("/scan", response_class=HTMLResponse)
    def scan_form():
        return page("scan", _scan_form())

    @app.post("/scan")
    def scan_launch(request: Request, target: str = Form(...), suite: str = Form("dast"),
                    confirm: str = Form(""), token: str = Form("")):
        if not _token_ok(token):
            return JSONResponse({"ok": False, "error": "bad or missing token"}, status_code=403)
        if confirm != "yes":
            return page("scan", _scan_form("You must tick the authorization box.", "kill"))
        if suite not in LAUNCHABLE_SUITES:
            return page("scan", _scan_form(f"Suite {_esc(suite)} is not launchable here.", "kill"))
        launcher = app.state.launcher
        ok, why = launcher.check_target(target)
        if not ok:
            # scope/shape refusal — no process, ever
            return page("scan", _scan_form(
                f"Refused: <code>{_esc(target)}</code> — {_esc(why)}", "kill"))
        if not app.state.enable_scan_launch:
            # safe default: show the vetted, argv-safe command to run manually
            import shlex
            cmd = " ".join(shlex.quote(a) for a in launcher.build_argv(target, suite))
            body = (f'<h2>Vetted — in scope ✓</h2>'
                    f'<div class="note"><code>{_esc(target)}</code> is in scope. '
                    'Launching is off, so run this exact command yourself:</div>'
                    f'<code class="cmd">{_esc(cmd)}</code>'
                    '<div class="note">Or restart the UI with <code>--enable-scan-launch</code> '
                    'to start it from here.</div><a href="/scan">← back</a>')
            return page("scan", body)
        try:
            job = launcher.launch(target, suite)
        except ScanLaunchError as e:
            return page("scan", _scan_form(f"Refused: {_esc(str(e))}", "kill"))
        return RedirectResponse(f"/scan/{job.id}", status_code=303)

    @app.get("/scan/{job_id}", response_class=HTMLResponse)
    def scan_job(job_id: str):
        job = app.state.launcher.get(job_id)
        if job is None:
            return page("scan", '<h2>Scan</h2><div class="empty">No such job.</div>'
                        '<a href="/scan">← back</a>')
        refresh = '<meta http-equiv="refresh" content="3">' if job.status == "running" else ""
        tail = app.state.launcher.log_tail(job)
        badge = {"running": "#b45309", "done": "#15803d", "failed": "#b91c1c"}.get(job.status, "#4b5563")
        body = [f'<h2>Scan {_esc(job.id)} '
                f'<span class="badge" style="background:{badge}">{_esc(job.status)}</span></h2>',
                f'<div class="note">target <code>{_esc(job.target)}</code> · suite '
                f'<code>{_esc(job.suite)}</code> · run dir <code>{_esc(job.run_dir)}</code>'
                + (f' · exit {job.returncode}' if job.returncode is not None else "")
                + ' · <a href="/findings">findings →</a></div>']
        if job.status == "running":
            body.append('<div class="note">Running — this page refreshes every 3s. '
                        'Findings appear on the dashboard as they are proven.</div>')
        body.append(f'<pre class="log">{_esc(tail) or "(no output yet)"}</pre>')
        body.append('<a href="/scan">← back</a>')
        return page(f"scan {job.id}", "".join(body), head_extra=refresh)

    return app
