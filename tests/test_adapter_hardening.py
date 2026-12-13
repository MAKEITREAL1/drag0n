"""U3: adapter network-hardening — no scanner phones home or leaks telemetry.

These pin the flags/env that keep the external scanners quiet (no phone-home /
telemetry) and, offline, fully air-gapped. Each test captures the REAL command
line (and env, where relevant) the adapter builds, via a faked ``subprocess.run``.

Scope note: this covers telemetry/phone-home and offline network-off. Whether an
SCA tool's *functional* infra traffic (image-registry / DB pulls in ONLINE mode)
should be forced through the scope proxy is a separate policy question — those
pulls are infrastructure (the artifact under analysis), not target traffic.
"""
from __future__ import annotations

import subprocess

from drag0n_engine.adapters import grype, naabu, nuclei, semgrep, syft, trivy


class _Capture:
    """Stand in for subprocess.run: record argv + env, return a benign result."""

    def __init__(self, stdout: str = ""):
        self.cmd = None
        self.env = None
        self._stdout = stdout

    def __call__(self, cmd, *a, **k):
        self.cmd = cmd
        self.env = k.get("env")
        return subprocess.CompletedProcess(args=cmd, returncode=0,
                                           stdout=self._stdout, stderr="")


# ---- web-facing scanners: no phone-home, internal traffic via the proxy ------

def test_nuclei_no_phonehome_and_internal_through_proxy(scope, monkeypatch):
    cap = _Capture(stdout="")
    monkeypatch.setattr(subprocess, "run", cap)
    nuclei.run("https://example.invalid", scope)
    assert "-duc" in cap.cmd             # no engine/template update check
    assert "-proxy-internal" in cap.cmd  # nuclei's own internal traffic via the proxy
    assert "-ni" in cap.cmd              # no interactsh phone-home
    assert "-proxy" in cap.cmd           # scan traffic still scope-proxied


def test_naabu_disables_update_check(scope, monkeypatch):
    cap = _Capture(stdout="")
    monkeypatch.setattr(naabu, "is_available", lambda: True)
    monkeypatch.setattr(subprocess, "run", cap)
    naabu.run("example.invalid", scope)
    assert "-duc" in cap.cmd
    assert "-proxy" in cap.cmd


# ---- SCA scanners: kill the app-update / telemetry phone-home ---------------

def test_grype_disables_app_update_phonehome(scope, monkeypatch, tmp_path):
    cap = _Capture(stdout='{"matches": []}')
    monkeypatch.setattr(subprocess, "run", cap)
    grype.run("image:alpine:3.10", scope, artifacts_dir=str(tmp_path))
    assert cap.env is not None
    assert cap.env.get("GRYPE_CHECK_FOR_APP_UPDATE") == "false"


def test_syft_disables_app_update_phonehome(scope, monkeypatch, tmp_path):
    cap = _Capture(stdout="")
    monkeypatch.setattr(subprocess, "run", cap)
    try:
        syft.run("image:alpine:3.10", scope, sbom_path=str(tmp_path / "sbom.json"))
    except RuntimeError:
        pass  # the faked run writes no SBOM; we only need the captured env
    assert cap.env is not None
    assert cap.env.get("SYFT_CHECK_FOR_APP_UPDATE") == "false"


def test_semgrep_disables_metrics(scope, monkeypatch, tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: []\n")
    cap = _Capture(stdout='{"results": [], "errors": []}')
    monkeypatch.setattr(subprocess, "run", cap)
    semgrep.run(str(tmp_path), scope, config=str(rules))
    assert "--metrics=off" in cap.cmd


# ---- trivy: version phone-home always off; functional network off offline ----

def test_trivy_image_version_check_off_and_offline_network_off(scope, monkeypatch, tmp_path):
    monkeypatch.setattr(trivy, "db_present", lambda: True)

    cap_off = _Capture(stdout='{"Results": []}')
    monkeypatch.setattr(subprocess, "run", cap_off)
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    trivy.run("image:alpine:3.10", scope, mode="image", artifacts_dir=str(tmp_path / "a"))
    assert "--skip-version-check" in cap_off.cmd      # telemetry off (always)
    assert "--skip-db-update" in cap_off.cmd
    assert "--skip-java-db-update" in cap_off.cmd
    assert "--offline-scan" in cap_off.cmd            # no external API calls offline

    cap_on = _Capture(stdout='{"Results": []}')
    monkeypatch.setattr(subprocess, "run", cap_on)
    monkeypatch.delenv("DRAG0N_OFFLINE", raising=False)
    trivy.run("image:alpine:3.10", scope, mode="image", artifacts_dir=str(tmp_path / "b"))
    assert "--skip-version-check" in cap_on.cmd       # telemetry still off online
    assert "--skip-db-update" not in cap_on.cmd       # but a fresh DB is allowed online
    assert "--offline-scan" not in cap_on.cmd


def test_trivy_config_offline_skips_check_update(scope, monkeypatch, tmp_path):
    monkeypatch.setattr(trivy, "db_present", lambda: True)
    cap = _Capture(stdout='{"Results": []}')
    monkeypatch.setattr(subprocess, "run", cap)
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    trivy.run(str(tmp_path), scope, mode="config", artifacts_dir=str(tmp_path / "c"))
    assert "--skip-version-check" in cap.cmd
    assert "--skip-check-update" in cap.cmd
