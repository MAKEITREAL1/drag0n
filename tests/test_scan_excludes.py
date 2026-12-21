"""Byproduct/dep-dir exclusion for code/path scans.

drag0n must not re-ingest its own output (drag0n_run_artifacts/, circular, holds
prior secrets) or catalog an installed virtualenv as the project's deps. The
file-scanners get a conservative exclude list; it's disclosed and overridable.
"""

from drag0n_engine.adapters import semgrep, syft, trivy
from drag0n_engine.orchestrator import supervisor as sup
from drag0n_engine.orchestrator.supervisor import (
    _DEFAULT_PATH_EXCLUDES, _compute_path_excludes,
)
from drag0n_engine.scope import Scope
from tests.conftest import make_fake_binary


def _scope(tmp_path, root):
    p = tmp_path / "scope.yaml"
    p.write_text(
        "engagement: t\nauthorized: true\nauthorized_by: t\n"
        f"targets:\n  repo_paths:\n    - {root}\n"
    )
    return Scope.load(p)


def _recording_binary(tmp_path, name, argv_out, tail):
    body = f'printf "%s\\n" "$@" > {argv_out}\n{tail}\n'
    return make_fake_binary(tmp_path, name, body)


# --- policy helper ------------------------------------------------------------

def test_default_excludes_are_byproducts_not_source():
    # the entries must be drag0n output / installed deps / caches — never source
    assert "drag0n_run_artifacts" in _DEFAULT_PATH_EXCLUDES
    assert ".venv" in _DEFAULT_PATH_EXCLUDES and "venv" in _DEFAULT_PATH_EXCLUDES
    # must NOT blanket-exclude anything that is commonly a user's own source/tests
    for src in ("src", "lib", "app", "tools", "tests", "test"):
        assert src not in _DEFAULT_PATH_EXCLUDES


def test_compute_adds_live_artifacts_dir():
    ex = _compute_path_excludes("my_custom_artifacts", None)
    assert "my_custom_artifacts" in ex
    assert "drag0n_run_artifacts" in ex  # defaults still present


# --- per-adapter flag injection (fake binary records argv) --------------------

def test_trivy_fs_passes_skip_dirs(tmp_path, monkeypatch):
    argv = tmp_path / "argv.txt"
    monkeypatch.setenv(
        "DRAG0N_TRIVY_BIN",
        _recording_binary(tmp_path, "trivy", argv, "echo '{\"Results\":[]}'"),
    )
    root = tmp_path / "proj"; root.mkdir()
    trivy.run(str(root), _scope(tmp_path, root), mode="fs",
              artifacts_dir=str(tmp_path), excludes=["drag0n_run_artifacts", ".venv"])
    args = argv.read_text().splitlines()
    assert "--skip-dirs" in args
    assert "**/drag0n_run_artifacts" in args and "**/.venv" in args


def test_trivy_image_mode_ignores_excludes(tmp_path, monkeypatch):
    argv = tmp_path / "argv.txt"
    monkeypatch.setenv(
        "DRAG0N_TRIVY_BIN",
        _recording_binary(tmp_path, "trivy", argv, "echo '{\"Results\":[]}'"),
    )
    # image scope
    p = tmp_path / "s.yaml"
    p.write_text("engagement: t\nauthorized: true\nauthorized_by: t\n"
                 "targets:\n  images:\n    - alpine:*\n")
    trivy.run("image:alpine:3.10", Scope.load(p), mode="image",
              artifacts_dir=str(tmp_path), excludes=["drag0n_run_artifacts"])
    args = argv.read_text().splitlines()
    assert "--skip-dirs" not in args  # skip-dirs is meaningless for an image


def test_syft_dir_passes_exclude(tmp_path, monkeypatch):
    argv = tmp_path / "argv.txt"
    tail = ('out=""; for a in "$@"; do case "$a" in cyclonedx-json=*) '
            'out="${a#cyclonedx-json=}";; esac; done; '
            'echo \'{"bomFormat":"cyclonedx","components":[]}\' > "$out"')
    monkeypatch.setenv("DRAG0N_SYFT_BIN",
                       _recording_binary(tmp_path, "syft", argv, tail))
    root = tmp_path / "proj"; root.mkdir()
    syft.run(str(root), _scope(tmp_path, root),
             sbom_path=str(tmp_path / "sbom.json"), excludes=[".venv", "node_modules"])
    args = argv.read_text().splitlines()
    assert "--exclude" in args
    assert "./**/.venv/**" in args and "./**/node_modules/**" in args


def test_semgrep_passes_exclude(tmp_path, monkeypatch):
    argv = tmp_path / "argv.txt"
    monkeypatch.setenv(
        "DRAG0N_SEMGREP_BIN",
        _recording_binary(tmp_path, "semgrep", argv,
                          "echo '{\"results\":[],\"errors\":[]}'"),
    )
    root = tmp_path / "proj"; root.mkdir()
    semgrep.run(str(root), _scope(tmp_path, root), excludes=["drag0n_run_artifacts", ".venv"])
    args = argv.read_text().splitlines()
    assert "--exclude" in args
    assert "drag0n_run_artifacts" in args and ".venv" in args


# --- supervisor wiring --------------------------------------------------------

def _capture_dispatch(monkeypatch):
    captured: dict = {}
    def fake(tool, target, scope, **opts):
        captured[tool] = opts
        return []
    monkeypatch.setattr(sup, "_dispatch", fake)
    return captured


def test_supervise_wires_excludes_for_code_target(tmp_path, monkeypatch):
    root = tmp_path / "proj"; root.mkdir()
    (root / "a.py").write_text("x = 1\n")
    captured = _capture_dispatch(monkeypatch)
    sup.supervise(str(root), _scope(tmp_path, root), sbom=True,
                  tool_opts={"syft": {"sbom_path": str(tmp_path / "s.json")}})
    # the three file-scanners get the exclude list...
    for tool in ("semgrep", "trivy", "syft"):
        assert "excludes" in captured[tool], tool
        assert "drag0n_run_artifacts" in captured[tool]["excludes"]
        assert ".venv" in captured[tool]["excludes"]


def test_supervise_respects_no_default_excludes(tmp_path, monkeypatch):
    root = tmp_path / "proj"; root.mkdir()
    (root / "a.py").write_text("x = 1\n")
    captured = _capture_dispatch(monkeypatch)
    sup.supervise(str(root), _scope(tmp_path, root), apply_default_excludes=False)
    for tool in ("semgrep", "trivy"):
        assert "excludes" not in captured.get(tool, {})
