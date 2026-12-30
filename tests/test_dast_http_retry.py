"""drag0n Enhancement #3 — DAST sender connection-reuse robustness.

Proves: a transient transport drop (reset / remote-disconnect) is retried on a
fresh connection for idempotent methods; a TIMEOUT is never retried (its elapsed
time is signal for blind-SQLi); state-changing methods are never silently re-sent;
a real HTTP error status is not retried; retries are bounded and configurable.
"""
import http.client
import io
import socket
import urllib.error

import pytest

from drag0n_engine.dast import http as http_mod
from drag0n_engine.dast.http import make_sender, _is_transient


class _FakeResp:
    def __init__(self, status=200, body=b"ok", headers=None):
        self.status, self._body, self.headers = status, body, headers or {}

    def read(self, n=None):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _FakeOpener:
    """Raise the queued exceptions in order, then return a response."""
    def __init__(self, errors, resp=None):
        self._errors = list(errors)
        self.calls = 0
        self._resp = resp or _FakeResp()

    def open(self, req, timeout=None):
        self.calls += 1
        if self._errors:
            raise self._errors.pop(0)
        return self._resp


class _Scope:
    class limits:
        rate_limit_per_host = 1000   # tiny pacing interval

    def check(self, url):
        return (True, "ok")


@pytest.fixture(autouse=True)
def _no_backoff_sleep(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *a, **k: None)


# ---- classifier --------------------------------------------------------------
def test_is_transient_classification():
    assert _is_transient(ConnectionResetError()) is True
    assert _is_transient(http.client.RemoteDisconnected("boom")) is True
    assert _is_transient(urllib.error.URLError(ConnectionResetError())) is True
    # a timeout is NOT retryable — timing is the blind-SQLi signal
    assert _is_transient(socket.timeout()) is False
    assert _is_transient(TimeoutError()) is False
    assert _is_transient(urllib.error.URLError(socket.timeout())) is False
    assert _is_transient(ValueError("nope")) is False


# ---- retry behaviour ---------------------------------------------------------
def test_retries_transient_then_succeeds(monkeypatch):
    monkeypatch.setenv("DRAG0N_DAST_RETRIES", "2")
    op = _FakeOpener([ConnectionResetError()], resp=_FakeResp(status=200, body=b"hi"))
    send = make_sender(_Scope(), opener=op)
    r = send("GET", "http://127.0.0.1/x")
    assert r.ok is True and r.status == 200 and op.calls == 2


def test_retries_bounded_then_abstains(monkeypatch):
    monkeypatch.setenv("DRAG0N_DAST_RETRIES", "2")
    op = _FakeOpener([ConnectionResetError(), ConnectionResetError(), ConnectionResetError()])
    send = make_sender(_Scope(), opener=op)
    r = send("GET", "http://127.0.0.1/x")
    assert r.ok is False and op.calls == 3          # 1 try + 2 retries
    assert "retr" in r.error                          # notes the retries


def test_timeout_is_not_retried(monkeypatch):
    monkeypatch.setenv("DRAG0N_DAST_RETRIES", "2")
    op = _FakeOpener([socket.timeout("slow")])
    send = make_sender(_Scope(), opener=op)
    r = send("GET", "http://127.0.0.1/x")
    assert r.ok is False and op.calls == 1            # no retry on timeout


def test_state_changing_method_not_retried(monkeypatch):
    monkeypatch.setenv("DRAG0N_DAST_RETRIES", "2")
    op = _FakeOpener([ConnectionResetError(), _FakeResp()])
    send = make_sender(_Scope(), opener=op)
    r = send("POST", "http://127.0.0.1/x", allow_state_changing=True)
    assert r.ok is False and op.calls == 1            # never silently re-send a POST


def test_http_error_status_is_a_response_not_a_retry(monkeypatch):
    monkeypatch.setenv("DRAG0N_DAST_RETRIES", "2")
    err = urllib.error.HTTPError("http://127.0.0.1/x", 500, "err", {}, io.BytesIO(b"oops"))
    op = _FakeOpener([err])
    send = make_sender(_Scope(), opener=op)
    r = send("GET", "http://127.0.0.1/x")
    assert r.ok is True and r.status == 500 and op.calls == 1


def test_retries_disabled_by_env(monkeypatch):
    monkeypatch.setenv("DRAG0N_DAST_RETRIES", "0")
    op = _FakeOpener([ConnectionResetError()])
    send = make_sender(_Scope(), opener=op)
    r = send("GET", "http://127.0.0.1/x")
    assert r.ok is False and op.calls == 1
