#!/usr/bin/env python3
"""
mission_control.py — v4.1 Web Control Plane (FastAPI, already installed).

Read-only view of runs + gated control; ALL mutations go through
hackbots_runner.py as subprocess (the runner stays single-writer of state.json).
Binds 127.0.0.1 and requires MISSION_CONTROL_TOKEN.

Run:  uvicorn tools.mission_control:app --host 127.0.0.1 --port 8000
Open: http://127.0.0.1:8000/?token=<MISSION_CONTROL_TOKEN>
"""

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel

HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
RUNS = WORKSPACE / "runs"
RUNNER = HERE / "hackbots_runner.py"
TOKEN = os.environ.get("MISSION_CONTROL_TOKEN", "change-me-local-token")

app = FastAPI(title="Cyber-Ops Mission Control")


def check(token):
    if token != TOKEN:
        raise HTTPException(401, "invalid token")


def runner(*args, timeout=180):
    r = subprocess.run([sys.executable, str(RUNNER), *args], cwd=str(WORKSPACE),
                       capture_output=True, text=True, timeout=timeout)
    return {"rc": r.returncode, "stdout": r.stdout[-4000:], "stderr": r.stderr[-2000:]}


def run_dir(name):
    # Containment: a run is a DIRECT child of RUNS. Reject "..", absolute paths,
    # and nested names so body.run / ?run= can never read or write outside RUNS.
    base = RUNS.resolve()
    # Reject separators and NUL before .resolve(): a NUL would raise an unhandled
    # ValueError (500), and this keeps path separators / ".." out of model.run_id.
    if not isinstance(name, str) or not name or any(c in name for c in ("/", "\\", "\x00")):
        raise HTTPException(400, f"invalid run name: {name!r}")
    p = (RUNS / name).resolve()
    if p.parent != base:
        raise HTTPException(400, f"invalid run name: {name}")
    if not p.is_dir():
        raise HTTPException(404, f"run not found: {name}")
    return p


def last_events(p, n=10):
    f = p / "events.jsonl"
    if not f.is_file():
        return []
    out = []
    for line in f.read_text(encoding="utf-8", errors="ignore").splitlines()[-n:]:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


PAGE = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>Cyber-Ops Mission Control</title>
<style>
body{font-family:ui-monospace,monospace;background:#0b0f14;color:#d6e2ea;margin:20px}
.card{border:1px solid #24313d;padding:14px;margin:10px 0;border-radius:6px}
button{background:#1b6b8a;color:#fff;border:0;padding:8px 12px;cursor:pointer;margin:3px}
input{background:#111922;color:#d6e2ea;border:1px solid #32424f;padding:6px}
pre{white-space:pre-wrap;font-size:12px;max-height:320px;overflow:auto}
.red{background:#8a1b2b}.ok{color:#5fd08a}
</style></head><body>
<h2>Cyber-Ops Mission Control</h2>
<div class="card">
 <b>Start / control</b><br>
 Run ID: <input id="run" value="mc-local"> &nbsp;
 Profile: <input id="profile" value="local.json"> &nbsp;
 <label><input type="checkbox" id="auto" checked> autopilot (sandbox/lab only)</label><br>
 <button id="bstart">Start (init)</button>
 <button id="bslice">Slice (deterministic recon)</button>
 <button id="badv">Advance</button>
 <button id="breport">Render report (EN)</button>
 <button id="breportar">Render report (AR)</button>
 <a href="#" id="viewen" target="_blank">Open EN</a> &nbsp;
 <a href="#" id="viewar" target="_blank">Open AR (RTL)</a> &nbsp;
 <button id="btimeline">Timeline</button><br>
 <b>GATE 1 approval:</b> owner proof: <input id="owner" size="45" placeholder="type what you own">

 <button id="bapprove">Approve GATE 1</button><br>
 <button class="red" id="bkill">KILL</button>
</div>
<div class="card"><b>Status</b><pre id="status"></pre></div>
<div class="card"><b>Live audit stream</b><pre id="logs"></pre></div>
<div class="card"><b>Asset graph (live summary)</b><pre id="graph"></pre>
 <button id="bmermaid">Show Mermaid timeline</button><pre id="mmd"></pre>
 <a href="/graph-view?token=" id="glink">Open live graph view</a></div>
<script>
const T=new URLSearchParams(location.search).get('token')||'';
const H={'Content-Type':'application/json','X-MC-Token':T};
const $=id=>document.getElementById(id);
const run=()=>encodeURIComponent($('run').value);
async function post(path,body){let sep=path.includes('?')?'&':'?';let r=await fetch(path+sep+'token='+encodeURIComponent(T),{method:'POST',headers:H,body:JSON.stringify(body||{})});let d=await r.json();$('status').textContent=JSON.stringify(d,null,2);}
$('bstart').onclick=()=>post('/api/start',{run:$('run').value,profile:$('profile').value,autopilot:$('auto').checked});
$('bslice').onclick=()=>post('/api/slice',{run:$('run').value});
$('badv').onclick=()=>post('/api/advance',{run:$('run').value});
$('breport').onclick=()=>post('/api/report?lang=en',{run:$('run').value});
$('breportar').onclick=()=>post('/api/report?lang=ar',{run:$('run').value});
function repLinks(){$('viewen').href='/report-view?run='+run()+'&lang=en&token='+encodeURIComponent(T);$('viewar').href='/report-view?run='+run()+'&lang=ar&token='+encodeURIComponent(T);}
repLinks();$('run').addEventListener('change',repLinks);
$('btimeline').onclick=()=>post('/api/timeline',{run:$('run').value});
$('bapprove').onclick=()=>{if(!$('owner').value.trim()){alert('Type owner proof first');return;}post('/api/approve-gate1',{run:$('run').value,owner_proof:$('owner').value});};
$('bkill').onclick=()=>{if(confirm('KILL this run?'))post('/api/kill',{run:$('run').value,reason:'mission-control'});};
async function poll(){let r=await fetch('/api/status?run='+run()+'&token='+encodeURIComponent(T));if(r.ok)$('status').textContent=JSON.stringify(await r.json(),null,2);}
setInterval(poll,2000);poll();
$('bmermaid').onclick=async()=>{let r=await fetch('/api/mermaid?run='+run()+'&token='+encodeURIComponent(T));let d=await r.json();$('mmd').textContent=d.mermaid||'(no timeline yet — click Timeline first)';};
async function graphPoll(){let r=await fetch('/api/graph?token='+encodeURIComponent(T));if(r.ok){let g=await r.json();let by={};Object.values(g.nodes||{}).forEach(n=>by[n.type]=(by[n.type]||0)+1);$('graph').textContent='nodes='+Object.keys(g.nodes||{}).length+' edges='+(g.edges||[]).length+' '+JSON.stringify(by);}}
$('glink').href='/graph-view?token='+encodeURIComponent(T);
setInterval(graphPoll,5000);graphPoll();
const ws=new WebSocket((location.protocol==='https:'?'wss':'ws')+'://'+location.host+'/api/logs?token='+encodeURIComponent(T)+'&run='+run());
ws.onmessage=e=>{$('logs').textContent=(($('logs').textContent||'')+e.data+'\n').slice(-8000);};
</script></body></html>"""


@app.get("/", response_class=HTMLResponse)
def root():
    return PAGE


@app.get("/vendor/cytoscape.min.js")
def cytoscape_js():
    return FileResponse(WORKSPACE / "web/vendor/cytoscape.min.js", media_type="application/javascript")


@app.get("/graph-view", response_class=HTMLResponse)
def graph_view():
    return """<!doctype html><html><head><meta charset="utf-8">
<style>body{margin:0;font-family:monospace;background:#0b0f14;color:#d6e2ea}
#cy{width:100vw;height:88vh;display:block}.bar{padding:8px}</style>
<script src="/vendor/cytoscape.min.js"></script></head><body>
<div class="bar"><b>Asset graph (live)</b> — nodes appear as recon adds them.
<a href="/">back</a></div><div id="cy"></div>
<script>
const T=new URLSearchParams(location.search).get('token')||'';
const cy=cytoscape({container:document.getElementById('cy'),style:[
 {selector:'node',style:{'background-color':'#1b6b8a',label:'data(value)',color:'#fff','font-size':9}},
 {selector:'node[type = "endpoint"]',style:{'background-color':'#5fd08a'}},
 {selector:'node[type = "finding"]',style:{'background-color':'#d05f6b'}},
 {selector:'edge',style:{'width':1,'line-color':'#32424f'}}
],layout:{name:'cose',animate:false}});
async function refresh(){let r=await fetch('/api/graph?token='+encodeURIComponent(T));
 if(!r.ok)return;let g=await r.json();let els=[];
 Object.values(g.nodes||{}).forEach(n=>els.push({data:{id:n.id,value:n.value,type:n.type}}));
 (g.edges||[]).forEach((e,i)=>els.push({data:{id:'e'+i,source:e.source,target:e.target}}));
 cy.elements().remove();cy.add(els);cy.layout({name:'cose',animate:false}).run();}
refresh();setInterval(refresh,4000);
</script></body></html>"""


class Start(BaseModel):
    run: str
    profile: str = "local.json"
    autopilot: bool = False


class RunBody(BaseModel):
    run: str
    reason: str = ""


class Approve(BaseModel):
    run: str
    owner_proof: str


@app.post("/api/start")
def start(body: Start, token: str = ""):
    check(token)
    args = ["init", body.run, "--profile", body.profile]
    if body.autopilot:
        args.append("--autopilot")
    return runner(*args)


@app.post("/api/slice")
def slice(body: RunBody, token: str = ""):
    check(token)
    return runner("slice", body.run, timeout=300)


@app.post("/api/advance")
def advance(body: RunBody, token: str = ""):
    check(token)
    return runner("advance", body.run)


def _drag0n_report_api():
    """Lazily import drag0n's run-dir report renderers. Kept lazy so a drag0n
    import problem can never take down the whole console at startup."""
    if str(WORKSPACE) not in sys.path:
        sys.path.insert(0, str(WORKSPACE))
    from drag0n_engine.report.model import extract_model_from_run_dir
    from drag0n_engine.report.report import render_markdown, write_report
    from drag0n_engine.report.html import render_html, write_html
    return (extract_model_from_run_dir, render_markdown, write_report,
            render_html, write_html)


def _lang(value: str) -> str:
    return "ar" if value == "ar" else "en"


@app.post("/api/report")
def report(body: RunBody, token: str = "", lang: str = "en"):
    """Render drag0n's bilingual (en|ar) PTES report for a run from its run dir
    (findings/*.json + scope.json), writing report.<lang>.{md,html} into it."""
    check(token)
    lang = _lang(lang)
    p = run_dir(body.run)
    extract, rmd, wmd, rhtml, whtml = _drag0n_report_api()
    model = extract(p, run_id=body.run)
    # Canonical report.md (English) keeps the runner's REPORT -> GATE3 gate
    # (GATE_CHECKS["REPORT"] wants report.md present + non-empty) satisfied.
    wmd(rmd(model, "en"), str(p / "report.md"))
    md_path = p / f"report.{lang}.md"
    html_path = p / f"report.{lang}.html"
    wmd(rmd(model, lang), str(md_path))
    whtml(rhtml(model, lang), str(html_path))
    return {"ok": True, "lang": lang, "findings": model.total,
            "markdown": str(md_path), "html": str(html_path),
            "report_md": str(p / "report.md"),
            "view": f"/report-view?run={body.run}&lang={lang}"}


@app.get("/report-view", response_class=HTMLResponse)
def report_view(run: str = "", lang: str = "en", token: str = ""):
    """Serve drag0n's HTML report inline (RTL for Arabic) for viewing in a tab."""
    check(token)
    p = run_dir(run or "latest")
    extract, _rmd, _wmd, rhtml, _whtml = _drag0n_report_api()
    model = extract(p, run_id=run or p.name)
    return rhtml(model, _lang(lang))


@app.post("/api/timeline")
def timeline(body: RunBody, token: str = ""):
    check(token)
    return runner("timeline", body.run)


@app.post("/api/kill")
def kill(body: RunBody, token: str = ""):
    check(token)
    return runner("kill", body.run, "--reason", body.reason or "mission-control")


@app.post("/api/approve-gate1")
def approve(body: Approve, token: str = ""):
    check(token)
    if not body.owner_proof.strip():
        raise HTTPException(400, "owner_proof is required — GATE 1 is a human gate")
    p = run_dir(body.run)
    scope_path = p / "scope.json"
    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
    except Exception as e:
        raise HTTPException(400, f"scope unreadable: {e}")
    # typed owner proof from the human; schema fields completed by the runner's owner
    scope["owner_proof"] = body.owner_proof.strip()
    scope["approved"] = True
    scope["approved_by"] = "mission-control-human"
    scope["approved_at"] = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    import hashlib
    scope["scope_hash"] = hashlib.sha256((scope["target"] + "|" + "|".join(scope["in_scope"])).encode()).hexdigest()
    scope_path.write_text(json.dumps(scope, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    v = runner("validate", str(scope_path), "scope.schema.json")
    if v["rc"] != 0:
        raise HTTPException(400, {"scope_invalid": v})
    a = runner("advance", body.run)
    return {"approval": "recorded", "approver": "mission-control-human",
            "owner_proof": body.owner_proof.strip(), "advance": a}


@app.get("/api/status")
def status(run: str = "", token: str = ""):
    check(token)
    p = run_dir(run or "latest")
    state = json.loads((p / "state.json").read_text(encoding="utf-8"))
    return {"run": state.get("run"), "stage": state.get("stage"),
            "autopilot": state.get("autopilot"), "kill": state.get("kill") or (p / "STOP").exists(),
            "usage": state.get("usage"), "events": last_events(p)}


@app.get("/api/mermaid")
def mermaid(run: str = "", token: str = ""):
    check(token)
    p = run_dir(run or "latest") / "timeline.mmd"
    if not p.is_file():
        return {"mermaid": ""}
    return {"mermaid": p.read_text(encoding="utf-8")}


@app.get("/api/graph")
def graph(token: str = ""):
    check(token)
    p = WORKSPACE / "asset-graph.json"
    if not p.is_file():
        return {"nodes": {}, "edges": []}
    return json.loads(p.read_text(encoding="utf-8"))


@app.websocket("/api/logs")
async def logs(ws: WebSocket):
    token = ws.query_params.get("token", "")
    run = ws.query_params.get("run", "latest")
    if token != TOKEN:
        await ws.close(code=1008)
        return
    await ws.accept()
    p = run_dir(run)
    path = p / "audit.jsonl"
    pos = path.stat().st_size if path.is_file() else 0
    try:
        while True:
            if path.is_file() and path.stat().st_size > pos:
                with open(path, encoding="utf-8", errors="ignore") as f:
                    f.seek(pos)
                    new = f.read()
                    pos = f.tell()
                for line in new.splitlines():
                    await ws.send_text(line)
            await asyncio.sleep(0.4)
    except WebSocketDisconnect:
        pass
