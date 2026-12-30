"""drag0n G2 slice 3 — scope-gated scan launcher.

Turning a browser click into a running scan is the same decision as running the
scan from the CLI, so every §1 rail is enforced here, before a process is ever
created:

* **Scope-gated.** The target is validated with the SAME ``Scope.check`` the
  engine and proxy use. Out of scope → refused, no process.
* **Argv-safe.** The scan is spawned from an argv *list*, never a shell; the
  target is one list element and can never be interpolated into a command line.
  A target that could be read as a flag (leading ``-``) is refused outright.
* **Bounded.** One scan at a time — a second launch while one runs is refused,
  so the endpoint can't be turned into a fork bomb.
* **Opt-in.** The web app only calls :meth:`ScanLauncher.launch` when the server
  was started with ``--enable-scan-launch``; otherwise it only ever calls
  :meth:`build_argv` to show the vetted command. The spawn function is injectable
  so tests exercise every rail without creating a process.

The spawned scan is the trusted engine itself (``drag0n dast``), run through the
scope proxy (``--proxy auto``) — so scope is enforced a second time at the network
layer — and writing into the dashboard's DB so findings appear as they land.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from ..scope import Scope, ScopeError

# Only the live-target suite is launchable from the browser; source/image scans
# take a path/image (a different input surface) and stay CLI-only for now.
LAUNCHABLE_SUITES = ("dast",)


def validate_target(target: str) -> tuple[bool, str]:
    """Shape checks that must pass before scope is even consulted. Rejects an
    empty target, anything with whitespace/control chars, and — critically — a
    leading ``-`` that argparse could read as a flag."""
    t = (target or "").strip()
    if not t:
        return False, "empty target"
    if t.startswith("-"):
        return False, "target may not start with '-' (would be read as a flag)"
    if any(ord(c) < 0x20 or c.isspace() for c in t):
        return False, "target contains whitespace or control characters"
    return True, "ok"


@dataclass
class ScanJob:
    id: str
    target: str
    suite: str
    argv: list
    run_dir: str
    log_path: str
    status: str = "running"            # running | done | failed
    returncode: Optional[int] = None
    started_at: float = field(default_factory=time.time)
    finished_at: Optional[float] = None
    _proc: object = field(default=None, repr=False)

    def public(self) -> dict:
        return {"id": self.id, "target": self.target, "suite": self.suite,
                "status": self.status, "returncode": self.returncode,
                "run_dir": self.run_dir, "started_at": self.started_at,
                "finished_at": self.finished_at}


class ScanLaunchError(Exception):
    """Raised when a launch is refused (out of scope, already running, …)."""


class ScanLauncher:
    def __init__(self, *, scope_path: Optional[str], db_path: str,
                 workdir: Optional[str] = None, python: Optional[str] = None,
                 runs_root: str = "runs",
                 spawn: Optional[Callable] = None):
        self.scope_path = scope_path
        self.db_path = db_path
        self.workdir = workdir or os.getcwd()
        self.python = python or sys.executable
        self.runs_root = runs_root
        self._spawn = spawn or self._real_spawn
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()
        self._scope: Optional[Scope] = None

    # ----- validation -------------------------------------------------------
    def _load_scope(self) -> Scope:
        if self._scope is None:
            if not self.scope_path:
                raise ScanLaunchError("no scope configured; launch needs --scope")
            try:
                self._scope = Scope.load(self.scope_path)
            except (ScopeError, OSError, ValueError) as e:
                raise ScanLaunchError(f"could not load scope: {e}")
        return self._scope

    def check_target(self, target: str) -> tuple[bool, str]:
        """Shape-check then scope-check a target. Never spawns."""
        ok, why = validate_target(target)
        if not ok:
            return False, why
        try:
            scope = self._load_scope()
        except ScanLaunchError as e:
            return False, str(e)
        return scope.check(target)  # the exact engine/proxy scope decision

    def build_argv(self, target: str, suite: str = "dast", run_dir: Optional[str] = None) -> list:
        """The exact, argv-safe command — used both to spawn and to SHOW the
        operator the vetted command when launching is disabled."""
        if suite not in LAUNCHABLE_SUITES:
            raise ScanLaunchError(f"suite {suite!r} is not launchable from the UI")
        run_dir = run_dir or os.path.join(self.runs_root, f"webui-{int(time.time())}")
        return [self.python, "-m", "drag0n_engine.cli", suite, target,
                "--scope", str(self.scope_path), "--db", str(self.db_path),
                "--proxy", "auto", "--run-dir", run_dir]

    # ----- launch -----------------------------------------------------------
    def running(self) -> bool:
        with self._lock:
            return any(self._poll(j) == "running" for j in self._jobs.values())

    def launch(self, target: str, suite: str = "dast") -> ScanJob:
        ok, why = self.check_target(target)
        if not ok:
            raise ScanLaunchError(f"refused: {why}")
        with self._lock:
            if any(self._poll(j) == "running" for j in self._jobs.values()):
                raise ScanLaunchError("a scan is already running; wait for it to finish")
            job_id = f"{int(time.time())}-{len(self._jobs) + 1}"
            run_dir = os.path.join(self.runs_root, f"webui-{job_id}")
            os.makedirs(os.path.join(self.workdir, run_dir), exist_ok=True)
            log_path = os.path.join(run_dir, "scan.log")
            argv = self.build_argv(target, suite, run_dir=run_dir)
            proc = self._spawn(argv, os.path.join(self.workdir, log_path), self.workdir)
            job = ScanJob(id=job_id, target=target, suite=suite, argv=argv,
                          run_dir=run_dir, log_path=log_path, _proc=proc)
            self._jobs[job_id] = job
            return job

    def _real_spawn(self, argv: list, log_path: str, cwd: str):
        # argv LIST, no shell, no stdin. stdout+stderr → the run's scan.log.
        lf = open(log_path, "wb")
        return subprocess.Popen(argv, stdout=lf, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, cwd=cwd)

    def _poll(self, job: ScanJob) -> str:
        if job.status != "running":
            return job.status
        proc = job._proc
        rc = proc.poll() if proc is not None else 0
        if rc is None:
            return "running"
        job.returncode = rc
        job.finished_at = time.time()
        job.status = "done" if rc == 0 else "failed"
        return job.status

    def get(self, job_id: str) -> Optional[ScanJob]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is not None:
                self._poll(job)
            return job

    def jobs(self) -> list:
        with self._lock:
            for j in self._jobs.values():
                self._poll(j)
            return sorted(self._jobs.values(), key=lambda j: j.started_at, reverse=True)

    def log_tail(self, job: ScanJob, max_bytes: int = 20000) -> str:
        p = os.path.join(self.workdir, job.log_path)
        try:
            size = os.path.getsize(p)
            with open(p, "rb") as f:
                if size > max_bytes:
                    f.seek(size - max_bytes)
                data = f.read()
        except OSError:
            return ""
        return data.decode("utf-8", "replace")
