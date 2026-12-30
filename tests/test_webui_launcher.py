"""drag0n G2 slice 3 — scan launcher unit tests (no real process spawned).

Proves the launch rails: shape validation (no leading '-', no whitespace), scope
gating via the real Scope.check, argv-safety (a list, target as one element),
one-scan-at-a-time, and fail-closed when scope is missing/unauthorized.
"""
import pytest

from drag0n_engine.webui.launcher import (ScanLauncher, ScanLaunchError,
                                          validate_target)

_VALID_SCOPE = """engagement: "test"
authorized: true
authorized_by: "owner"
authorized_date: "2026-12-30"
targets:
  domains: ["localhost"]
  ip_ranges: ["127.0.0.1/32"]
limits:
  rate_limit_per_host: 50
"""


def _scope(tmp_path, text=_VALID_SCOPE):
    p = tmp_path / "scope.yaml"
    p.write_text(text)
    return str(p)


class _FakeProc:
    """Default: never finishes (poll None). done_after=N: running for N-1 polls,
    then returns the exit code."""
    def __init__(self, rc=0, done_after=None):
        self.rc, self._n, self._done_after = rc, 0, done_after

    def poll(self):
        self._n += 1
        if self._done_after is None:
            return None
        return self.rc if self._n >= self._done_after else None


def _launcher(tmp_path, scope=None, **proc_kw):
    spawned = []

    def fake_spawn(argv, log_path, cwd):
        spawned.append((argv, log_path, cwd))
        return _FakeProc(**proc_kw)

    L = ScanLauncher(scope_path=scope if scope is not None else _scope(tmp_path),
                     db_path="drag0n_run.db", workdir=str(tmp_path), spawn=fake_spawn)
    L._spawned = spawned
    return L


# ---- shape validation --------------------------------------------------------
def test_validate_target_rejects_dash_empty_whitespace():
    assert validate_target("-rf")[0] is False
    assert validate_target("")[0] is False
    assert validate_target("http://x ; rm -rf /")[0] is False
    assert validate_target("http://127.0.0.1:5000")[0] is True


# ---- scope gating ------------------------------------------------------------
def test_check_target_in_and_out_of_scope(tmp_path):
    L = _launcher(tmp_path)
    assert L.check_target("http://127.0.0.1:5000")[0] is True
    assert L.check_target("http://evil.example/x")[0] is False


def test_check_target_fails_closed_without_scope(tmp_path):
    L = ScanLauncher(scope_path=None, db_path="x.db", workdir=str(tmp_path))
    assert L.check_target("http://127.0.0.1:5000")[0] is False


def test_check_target_fails_closed_on_unauthorized_scope(tmp_path):
    bad = _scope(tmp_path, _VALID_SCOPE.replace("authorized: true", "authorized: false"))
    L = ScanLauncher(scope_path=bad, db_path="x.db", workdir=str(tmp_path))
    assert L.check_target("http://127.0.0.1:5000")[0] is False


# ---- argv safety -------------------------------------------------------------
def test_build_argv_is_a_safe_list(tmp_path):
    L = _launcher(tmp_path)
    argv = L.build_argv("http://127.0.0.1:5000")
    assert isinstance(argv, list)
    assert argv[1:5] == ["-m", "drag0n_engine.cli", "dast", "http://127.0.0.1:5000"]
    assert "--proxy" in argv and "auto" in argv and "--scope" in argv
    # the target is a single element — never concatenated into a command string
    assert argv.count("http://127.0.0.1:5000") == 1


# ---- launch ------------------------------------------------------------------
def test_launch_refuses_out_of_scope_without_spawning(tmp_path):
    L = _launcher(tmp_path)
    with pytest.raises(ScanLaunchError):
        L.launch("http://evil.example/x")
    assert L._spawned == []            # no process was ever created


def test_launch_refuses_leading_dash(tmp_path):
    L = _launcher(tmp_path)
    with pytest.raises(ScanLaunchError):
        L.launch("--db=/etc/shadow")
    assert L._spawned == []


def test_launch_in_scope_spawns_and_tracks(tmp_path):
    L = _launcher(tmp_path, done_after=1)   # first poll shows it exited 0
    job = L.launch("http://127.0.0.1:5000")
    assert job.status == "running" and len(L._spawned) == 1
    # argv passed to spawn is the safe list
    assert L._spawned[0][0][3] == "dast"
    # second poll flips it to done
    assert L.get(job.id).status == "done"


def test_one_scan_at_a_time(tmp_path):
    L = _launcher(tmp_path)              # FakeProc stays running (poll None)
    L.launch("http://127.0.0.1:5000")
    with pytest.raises(ScanLaunchError):
        L.launch("http://localhost:5000")
    assert len(L._spawned) == 1         # the second launch never spawned
