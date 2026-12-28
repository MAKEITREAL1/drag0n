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
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .triage import (DEFAULT_DISPOSITION, DISPOSITION_LABEL, DISPOSITIONS,
                     TriageStore)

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
<title>drag0n — {title}</title><style>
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
</style></head><body>
<header><b>🐉 drag0n</b><a href="/">runs</a><a href="/findings">all findings</a>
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


def create_app(db_path: str = "drag0n_run.db", *, triage_db_path: Optional[str] = None,
               token: Optional[str] = None) -> FastAPI:
    app = FastAPI(title="drag0n web UI", docs_url=None, redoc_url=None)
    dbname = _esc(Path(db_path).name)
    triage = TriageStore(triage_db_path or _default_triage_path(db_path))
    # Per-process token guarding every mutating request (CSRF defense for a local
    # tool). Generated if not supplied; __main__ reads it back to print on startup.
    launch_token = token or secrets.token_urlsafe(16)
    app.state.launch_token = launch_token
    app.state.triage = triage

    def page(title: str, body: str) -> HTMLResponse:
        return HTMLResponse(_PAGE.format(title=_esc(title), dbname=dbname, body=body))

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

    return app
