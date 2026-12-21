"""syft adapter (SBOM generation) — L3.

syft (Anchore) generates a CycloneDX / SPDX SBOM for a container image or a
directory. It writes an artifact file — it does NOT produce Findings. Callers
use its output for supply-chain tooling.

For image targets: ``syft  -o cyclonedx-json=<path>``
For code targets:  ``syft dir:<path> -o cyclonedx-json=<path>``

Override the binary with ``DRAG0N_SYFT_BIN``.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from ..findings import Finding
from ..scope import Scope, ScopeError


def _binary() -> str:
    return os.getenv("DRAG0N_SYFT_BIN", "syft")


def is_available() -> bool:
    return shutil.which(_binary()) is not None


def run(
    target: str,
    scope: Scope,
    sbom_path: Optional[str] = None,
    timeout: int = 900,
    extra_args: Optional[list[str]] = None,
    artifacts_dir: Optional[str] = None,
    excludes: Optional[list[str]] = None,
) -> list[Finding]:
    """Generate an SBOM artifact at ``sbom_path``. Always returns [] Findings.

    Raises ScopeError if refused, or a clear error if syft can't run.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"syft refused '{target}': {reason}")

    if sbom_path is None:
        raise RuntimeError("syft requires sbom_path (set --sbom PATH on scan)")

    # Scope-check the raw target (a filesystem path or an image ref); only the
    # binary command gets the "dir:" prefix for code targets.
    if target.startswith("image:"):
        target_arg = target[len("image:"):]
    else:
        target_arg = f"dir:{target}"

    out_path = Path(sbom_path)
    cmd = [_binary(), target_arg, "-o", f"cyclonedx-json={out_path}"]
    # Exclude byproduct/dep dirs (dir targets only) so the SBOM reflects the
    # project's OWN components, not an installed virtualenv's transitive packages.
    # syft's --exclude ignores the filter for image/registry scans.
    if not target.startswith("image:"):
        for name in (excludes or []):
            cmd += ["--exclude", f"./**/{name}/**"]
    if extra_args:
        cmd += extra_args

    env = os.environ.copy()
    # Never phone home for an app-version check on startup (pure telemetry).
    env["SYFT_CHECK_FOR_APP_UPDATE"] = "false"

    proc = subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False,
        stdin=subprocess.DEVNULL, env=env,
    )

    if proc.returncode != 0 or not out_path.exists():
        raise RuntimeError(
            f"syft failed (exit {proc.returncode}) generating SBOM: "
            f"{(proc.stderr or proc.stdout or '').strip()[:500]}"
        )

    # SBOM is an artifact, not a Finding. Return empty; the CLI records the path.
    return []
