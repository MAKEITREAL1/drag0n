"""Out-of-band SSRF detection (B2.5a) — mock + built-in collector, correlate, runner."""

import time as _time
import urllib.request
from urllib.parse import parse_qs, urlparse

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import oob
from drag0n_engine.dast.http import Resp


def test_mock_client_canary_unique_and_fire_by_host():
    c = oob.MockOOBClient()
    a, b = c.new_canary(), c.new_canary()
    assert a.id != b.id and a.host.endswith("oob.test.invalid") and a.url.startswith("http://")
    c.fire(a.host)                      # target contacted the canary (by host)
    assert c.poll() == {a.id}


def test_correlate_maps_fired_to_validated_findings():
    m = {"cid1": ("https://ex.invalid/fetch?u=1", "u", "ssrf")}
    out = oob.correlate(m, {"cid1"})
    assert len(out) == 1
    f = out[0]
    assert f.status == "validated" and f.evidence["type"] == "dast-oob-ssrf"
    assert f.cwe == "CWE-918" and f.evidence["canary"] == "cid1"
    assert f.evidence.get("poc") and f.evidence.get("evidence_ids")


def test_correlate_ignores_unmapped_fired():
    # a callback we can't attribute (stale / not ours) is dropped, never a finding
    assert oob.correlate({"cid1": ("u", "p", "ssrf")}, {"someone-else"}) == []


def _pt(url="https://ex.invalid/fetch?u=1"):
    return [InjectionPoint("GET", url, "u", "query")]


def test_run_ssrf_oob_validated_on_callback():
    client = oob.MockOOBClient()

    def fake(method, url, **kw):
        # a vulnerable server fetches the injected URL -> the canary fires
        val = parse_qs(urlparse(url).query).get("u", [""])[0]
        host = urlparse(val).netloc
        if host:
            client.fire(host)
        return Resp(status=200, body="ok", url=url)

    res = oob.run_ssrf_oob(_pt(), None, fake, client, settle=0)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-oob-ssrf"]
    assert hits and hits[0].status == "validated" and hits[0].evidence.get("canary")


def test_run_ssrf_oob_no_callback_is_not_clean():
    def fake(method, url, **kw):
        return Resp(status=200, body="ok", url=url)   # server never fetches the canary
    res = oob.run_ssrf_oob(_pt(), None, fake, oob.MockOOBClient(), settle=0)
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-oob-ssrf"]
    assert res.tested == 1    # injected + abstained — recorded, NOT counted clean


def test_run_ssrf_oob_blocked_is_inconclusive():
    def fake(method, url, **kw):
        return Resp(url=url, ok=False, error="blocked")
    res = oob.run_ssrf_oob(_pt(), None, fake, oob.MockOOBClient(), settle=0)
    assert res.inconclusive >= 1


def test_cmdi_oob_disabled_by_default_sends_nothing():
    """The exploit tier MUST stay off unless explicitly enabled — no payloads sent."""
    calls = []

    def fake(method, url, **kw):
        calls.append(url)
        return Resp(status=200, body="ok", url=url)
    res = oob.run_cmdi_oob(_pt(), None, fake, oob.MockOOBClient(), settle=0)  # allow_oob_exploit defaults False
    assert calls == []                       # NOTHING was sent
    assert res.tested == 0
    cov = [f for f in res.findings if f.evidence.get("stage") == "oob-cmdi"]
    assert cov and cov[0].evidence.get("enabled") is False


def test_cmdi_oob_validated_on_callback_when_enabled():
    client = oob.MockOOBClient()

    def fake(method, url, **kw):
        # a vulnerable server executes the injected command -> canary host is contacted
        for host in client._by_host:
            if host in url:
                client.fire(host)
        return Resp(status=200, body="ok", url=url)
    res = oob.run_cmdi_oob(_pt(), None, fake, client, allow_oob_exploit=True, settle=0)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-oob-cmdi"]
    assert hits and hits[0].status == "validated" and hits[0].cwe == "CWE-78"


def test_builtin_http_collector_catches_real_callback():
    """The self-contained collector records a real HTTP hit to a canary URL — the
    offline path (no DNS, no interactsh)."""
    col = oob.BuiltinHTTPCollector(bind_host="127.0.0.1", port=0)
    try:
        c = col.new_canary()
        assert c.url.startswith("http://127.0.0.1:")
        urllib.request.urlopen(c.url, timeout=3).read()   # target fetches the canary
        _time.sleep(0.1)
        assert c.id in col.poll()
    finally:
        col.close()


def test_builtin_collector_ssrf_end_to_end():
    """run_ssrf_oob + the REAL collector: a sender that actually fetches the injected
    canary (a vulnerable SSRF) yields a validated finding — fully offline."""
    col = oob.BuiltinHTTPCollector(bind_host="127.0.0.1", port=0)
    try:
        def fetching_send(method, url, **kw):
            val = parse_qs(urlparse(url).query).get("u", [""])[0]
            if val.startswith("http://127.0.0.1:"):
                try:
                    urllib.request.urlopen(val, timeout=3).read()   # the SSRF fires
                except Exception:
                    pass
            return Resp(status=200, body="ok", url=url)
        pts = [InjectionPoint("GET", "https://ex.invalid/fetch?u=1", "u", "query")]
        res = oob.run_ssrf_oob(pts, None, fetching_send, col, settle=0.4)
        hits = [f for f in res.findings if f.evidence.get("type") == "dast-oob-ssrf"]
        assert hits and hits[0].status == "validated"
    finally:
        col.close()


def test_run_ssrf_oob_skips_state_changing():
    pts = [InjectionPoint("POST", "https://ex.invalid/import", "url", "body")]
    calls = []

    def fake(method, url, **kw):
        calls.append(url)
        return Resp(status=200, body="x", url=url)
    res = oob.run_ssrf_oob(pts, None, fake, oob.MockOOBClient(), settle=0)
    assert res.skipped_state_changing == 1 and calls == []
