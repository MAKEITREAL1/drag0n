"""syft adapter tests — fake binary writes an SBOM artifact, returns no Findings."""

import pytest

from drag0n_engine.adapters import syft
from drag0n_engine.scope import ScopeError
from tests.conftest import make_fake_binary


def _fake_syft(tmp_path, should_fail=False):
    if should_fail:
        body = "echo 'syft exploded' >&2\nexit 1"
    else:
        # syft CLI: syft <image> -o cyclonedx-json=<path> ; find that path in args
        body = (
            "out=\"\"; "
            "for a in \"$@\"; do case \"$a\" in cyclonedx-json=*) out=\"${a#cyclonedx-json=}\";; esac; done; "
            "echo '{\"bomFormat\":\"cyclonedx\"}' > \"$out\""
        )
    return make_fake_binary(tmp_path, "syft", body)


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_SYFT_BIN", _fake_syft(tmp_path))
    with pytest.raises(ScopeError):
        syft.run("image:evil/img:latest", scope, sbom_path=str(tmp_path / "sbom.json"))


def test_writes_sbom_returns_no_findings(scope, monkeypatch, tmp_path):
    sbom = tmp_path / "sbom.json"
    monkeypatch.setenv("DRAG0N_SYFT_BIN", _fake_syft(tmp_path))
    findings = syft.run("image:alpine:3.10", scope, sbom_path=str(sbom))
    assert findings == []
    assert sbom.exists()
    assert sbom.read_text().strip() == '{"bomFormat":"cyclonedx"}'


def test_requires_sbom_path(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_SYFT_BIN", _fake_syft(tmp_path))
    with pytest.raises(RuntimeError):
        syft.run("image:alpine:3.10", scope, sbom_path=None)


def test_syft_failure_raises(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_SYFT_BIN", _fake_syft(tmp_path, should_fail=True))
    with pytest.raises(RuntimeError):
        syft.run("image:alpine:3.10", scope, sbom_path=str(tmp_path / "sbom.json"))
