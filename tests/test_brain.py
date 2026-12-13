"""U3: the offline brain refines ranking when it can, and falls closed otherwise.

Layers of proof:
  * the brain's parse/validate/assemble/fallback logic, via INJECTED fake routers
    (no model, no litellm) -- including agy's regression inputs (refusal/empty
    objects must NOT be accepted as a ranking);
  * secret redaction + untrusted-data framing on the way to the model, with a
    round-trip that maps the model's answer back to the real endpoints;
  * the REAL ``Router`` against a fake OpenAI-compatible ``/models`` endpoint, to
    prove reachability detection and fail-closed-on-unreachable (urllib only).

The real-model smoke (an actual Ollama answer) runs on the operator's box.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from drag0n_engine.brain import (
    _parse_ranking,
    deterministic_ranking,
    refine_ranking,
)
from drag0n_engine.router import Router, RouterConfig

EPS = [f"http://t.invalid/p{i}" for i in range(5)]


class _FakeConfig:
    def __init__(self, offline=True):
        self.offline = offline


class _FakeRouter:
    """Returns a fixed reply string; records whether complete() was called."""

    def __init__(self, *, offline=True, check=(True, "ok"), reply="", raises=None):
        self.config = _FakeConfig(offline)
        self._check = check
        self._reply = reply
        self._raises = raises
        self.completions = 0
        self.sent_messages = None

    def check_model(self, role="operator"):
        return self._check

    def complete(self, role, messages, **kw):
        self.completions += 1
        self.sent_messages = messages
        if self._raises is not None:
            raise self._raises
        return self._reply


class _EchoRouter(_FakeRouter):
    """Ranks whatever endpoints it is shown (all into p1), echoing them verbatim.

    Because the brain sends REDACTED endpoints, echoing lets a test prove the
    redaction round-trip without hardcoding the redacted form.
    """

    def complete(self, role, messages, **kw):
        self.completions += 1
        self.sent_messages = messages
        block = messages[-1]["content"]
        inner = block.split("<<DRAG0N_DATA_BEGIN>>")[1].split("<<DRAG0N_DATA_END>>")[0]
        shown = [ln.strip() for ln in inner.splitlines() if ln.strip()]
        return json.dumps({"p1": shown, "p2": [], "kill": []})


# ---- fallback branches ------------------------------------------------------

def test_empty_endpoints_is_deterministic():
    r = _FakeRouter(reply=json.dumps({"p1": [], "p2": [], "kill": []}))
    out = refine_ranking([], router=r)
    assert out.source == "deterministic"
    assert r.completions == 0


def test_online_mode_never_calls_model():
    r = _FakeRouter(offline=False, reply=json.dumps({"p1": EPS, "p2": [], "kill": []}))
    out = refine_ranking(EPS, router=r)
    assert out.source == "deterministic"
    assert "online mode" in out.reason
    assert r.completions == 0


def test_model_unreachable_falls_closed():
    r = _FakeRouter(check=(False, "Ollama not reachable"), reply="{}")
    out = refine_ranking(EPS, router=r)
    assert out.source == "deterministic"
    assert "model unavailable" in out.reason
    assert r.completions == 0


def test_model_error_falls_closed():
    r = _FakeRouter(raises=RuntimeError("spend cap"))
    out = refine_ranking(EPS, router=r)
    assert out.source == "deterministic"
    assert "model call failed" in out.reason


def test_garbage_output_falls_closed():
    r = _FakeRouter(reply="I think p1 should be the login page, definitely.")
    out = refine_ranking(EPS, router=r)
    assert out.source == "deterministic"


def test_hallucinated_endpoint_rejects_whole_response():
    reply = json.dumps({"p1": ["http://attacker.evil/injected"], "p2": EPS, "kill": []})
    r = _FakeRouter(reply=reply)
    out = refine_ranking(EPS, router=r)
    assert out.source == "deterministic"
    assert "hallucinated" in out.reason


# ---- agy regression: refusal / empty / "kill everything" must fall closed ---

def test_refusal_and_empty_objects_fall_closed():
    bad_replies = [
        "{}",
        '{"error": "model overloaded"}',
        '{"message": "I cannot assist with security testing"}',
        '{"p1": null}',
        '{"p1": [], "p2": [], "kill": []}',
        json.dumps({"p1": [], "p2": [], "kill": EPS}),   # "kill everything" injection
    ]
    for reply in bad_replies:
        r = _FakeRouter(reply=reply)
        out = refine_ranking(EPS, router=r)
        assert out.source == "deterministic", f"should have fallen closed on: {reply}"
        # a deterministic result always has a usable p1 (the runner's RANK gate needs it)
        assert out.p1 == EPS[:10]


def test_good_model_output_refines():
    reply = json.dumps({"p1": [EPS[4], EPS[3]], "p2": [EPS[2]], "kill": [EPS[0]]})
    r = _FakeRouter(reply=reply)
    out = refine_ranking(EPS, router=r)
    assert out.source == "llm"
    assert out.p1 == [EPS[4], EPS[3]]
    assert out.kill == [EPS[0]]
    assert EPS[1] in out.p2                         # omitted -> appended to p2
    allbuckets = out.p1 + out.p2 + out.kill
    assert sorted(allbuckets) == sorted(EPS)        # every endpoint present once
    assert len(allbuckets) == len(set(allbuckets))


def test_dedup_keeps_highest_priority_bucket():
    reply = json.dumps({"p1": [EPS[0]], "p2": [EPS[0], EPS[1]], "kill": [EPS[1]]})
    r = _FakeRouter(reply=reply)
    out = refine_ranking(EPS, router=r)
    assert out.source == "llm"
    assert out.p1 == [EPS[0]]
    assert EPS[1] in out.p2 and EPS[1] not in out.kill   # first (higher) bucket wins
    assert out.p1.count(EPS[0]) == 1


def test_omitted_endpoints_appended_in_input_order():
    # Model only ranks the last endpoint; the rest must follow in INPUT order.
    reply = json.dumps({"p1": [EPS[4]], "p2": [], "kill": []})
    r = _FakeRouter(reply=reply)
    out = refine_ranking(EPS, router=r)
    assert out.source == "llm"
    assert out.p1 == [EPS[4]]
    assert out.p2 == [EPS[0], EPS[1], EPS[2], EPS[3]]    # deterministic, input order


# ---- secret redaction + untrusted-data framing ------------------------------

def test_secret_redacted_before_send_and_mapped_back():
    secret_ep = "http://t.invalid/login?token=SUPERSECRETTOKEN99999"
    eps = [secret_ep, "http://t.invalid/admin"]
    r = _EchoRouter()
    out = refine_ranking(eps, router=r)

    sent = r.sent_messages[-1]["content"]
    assert "SUPERSECRETTOKEN99999" not in sent          # secret never leaves
    assert "<<DRAG0N_DATA_BEGIN>>" in sent               # framed as untrusted data
    assert "<<DRAG0N_DATA_END>>" in sent
    # the model ranked the redacted form; the result restores the REAL endpoint
    assert out.source == "llm"
    assert secret_ep in (out.p1 + out.p2 + out.kill)


# ---- _parse_ranking unit guards ---------------------------------------------

def test_parse_rejects_non_ranking_and_bad_shapes():
    allowed = set(EPS)
    assert _parse_ranking("{}", allowed) is None                       # no ranking keys
    assert _parse_ranking('{"error": "x"}', allowed) is None           # refusal object
    assert _parse_ranking('{"p1": "not-a-list"}', allowed) is None     # wrong shape
    assert _parse_ranking(json.dumps({"p1": [123]}), allowed) is None  # non-string
    assert _parse_ranking("not json at all", allowed) is None
    # a real ranking parses (no coverage/dedup at this layer)
    p1, p2, kill = _parse_ranking(json.dumps({"p1": [EPS[0]]}), allowed)
    assert p1 == [EPS[0]] and p2 == [] and kill == []


# ---- real Router against a fake OpenAI-compatible endpoint (urllib only) -----

class _ModelsHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path.rstrip("/").endswith("/models"):
            body = json.dumps({"data": [{"id": "llama3.1"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *a):
        pass


def test_real_router_reachable(monkeypatch):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _ModelsHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        monkeypatch.setenv("DRAG0N_OFFLINE", "1")
        monkeypatch.setenv("DRAG0N_OFFLINE_API_BASE", base)
        monkeypatch.setenv("DRAG0N_OFFLINE_MODEL", "llama3.1")
        r = Router(RouterConfig.from_env())
        ok, _ = r.check_model("planner")
        assert ok is True
    finally:
        srv.shutdown()


def test_real_router_unreachable_falls_closed(monkeypatch):
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setenv("DRAG0N_OFFLINE_API_BASE", "http://127.0.0.1:1")
    out = refine_ranking(EPS)
    assert out.source == "deterministic"
    assert "model unavailable" in out.reason
