"""Tests for `drag0n init` — hermetic (tmp_path, no network, no real binaries)."""

import sys

from click.testing import CliRunner

from drag0n_engine.cli import main
from drag0n_engine.scope import Scope


def _invoke_init(monkeypatch, tmp_path, args):
    monkeypatch.chdir(tmp_path)
    return CliRunner().invoke(main, ["init", *args])


def test_init_creates_scope_yaml_that_passes_the_loader(monkeypatch, tmp_path):
    """Scaffold with flags; the result must pass Scope.load."""
    result = _invoke_init(
        monkeypatch, tmp_path,
        ["--name", "My project", "--authorized-by", "You",
         "--target", "example.invalid", "--target", "localhost"],
    )
    assert result.exit_code == 0, result.output

    scope = tmp_path / "scope.yaml"
    assert scope.exists()

    # The scaffolded file must pass the scope loader (authorized: true +
    # authorized_by set). This is the whole point of init.
    sc = Scope.load(str(scope))
    assert sc.engagement == "My project"
    assert sc.authorized_by == "You"
    assert sc.domains == ["example.invalid", "localhost"]

    # Raw file should be sane YAML with authorization flipped on.
    text = scope.read_text()
    assert "engagement: My project" in text
    assert "authorized: true" in text
    assert "authorized_by: You" in text


def test_init_default_name_uses_directory(monkeypatch, tmp_path):
    """Without --name the engagement defaults to '<directory> engagement'."""
    result = _invoke_init(monkeypatch, tmp_path, ["--authorized-by", "You"])
    assert result.exit_code == 0, result.output
    sc = Scope.load(str(tmp_path / "scope.yaml"))
    assert sc.engagement == f"{tmp_path.name} engagement"


def test_init_refuses_to_overwrite_without_force(monkeypatch, tmp_path):
    """Existing scope.yaml must not be clobbered unless --force."""
    scope = tmp_path / "scope.yaml"
    scope.write_text("engagement: existing\nauthorized: true\nauthorized_by: old\n")

    result = _invoke_init(monkeypatch, tmp_path,
                          ["--name", "New", "--authorized-by", "You"])
    assert result.exit_code != 0, result.output
    assert "Refusing to overwrite" in result.output

    # File untouched.
    assert scope.read_text() == "engagement: existing\nauthorized: true\nauthorized_by: old\n"


def test_init_force_overwrites(monkeypatch, tmp_path):
    """--force replaces an existing scope.yaml."""
    scope = tmp_path / "scope.yaml"
    scope.write_text("engagement: existing\nauthorized: true\nauthorized_by: old\n")

    result = _invoke_init(monkeypatch, tmp_path,
                          ["--force", "--name", "New", "--authorized-by", "You",
                           "--target", "example.invalid"])
    assert result.exit_code == 0, result.output

    sc = Scope.load(str(scope))
    assert sc.engagement == "New"
    assert sc.authorized_by == "You"
    assert sc.domains == ["example.invalid"]


def test_init_requires_authorized_by_non_interactive(monkeypatch, tmp_path):
    """Non-interactive runs must not silently proceed without --authorized-by."""
    monkeypatch.chdir(tmp_path)

    class _NonTtyStdin:
        def isatty(self) -> bool:
            return False

    monkeypatch.setattr(sys, "stdin", _NonTtyStdin())
    result = _invoke_init(monkeypatch, tmp_path, ["--name", "New"])
    assert result.exit_code != 0, result.output
    assert "--authorized-by is required" in result.output
    assert not (tmp_path / "scope.yaml").exists()


# ---------------------------------------------------------------------------
# --target auto-classification
# ---------------------------------------------------------------------------

def _loaded_scope(tmp_path):
    return Scope.load(str(tmp_path / "scope.yaml"))


def test_init_classifies_repo_path_to_repo_paths(monkeypatch, tmp_path):
    """A filesystem path target lands in repo_paths, not domains."""
    monkeypatch.chdir(tmp_path)
    result = _invoke_init(monkeypatch, tmp_path,
                          ["--name", "N", "--authorized-by", "You",
                           "--target", "./"])
    assert result.exit_code == 0, result.output
    sc = _loaded_scope(tmp_path)
    assert sc.repo_paths == ["./"]
    assert sc.domains == []


def test_init_classifies_ip_cidr_to_ip_ranges(monkeypatch, tmp_path):
    """An IP/CIDR target lands in ip_ranges, not domains."""
    result = _invoke_init(monkeypatch, tmp_path,
                          ["--name", "N", "--authorized-by", "You",
                           "--target", "127.0.0.1/32",
                           "--target", "10.0.0.0/24"])
    assert result.exit_code == 0, result.output
    sc = _loaded_scope(tmp_path)
    assert sc.ip_ranges == ["127.0.0.1/32", "10.0.0.0/24"]
    assert sc.domains == []


def test_init_classifies_domain_to_domains(monkeypatch, tmp_path):
    """A plain domain target lands in domains."""
    result = _invoke_init(monkeypatch, tmp_path,
                          ["--name", "N", "--authorized-by", "You",
                           "--target", "example.invalid",
                           "--target", "localhost"])
    assert result.exit_code == 0, result.output
    sc = _loaded_scope(tmp_path)
    assert sc.domains == ["example.invalid", "localhost"]
    assert sc.ip_ranges == []
    assert sc.repo_paths == []


def test_init_classifies_image_ref_to_images(monkeypatch, tmp_path):
    """An image: target lands in images (prefix stripped)."""
    result = _invoke_init(monkeypatch, tmp_path,
                          ["--name", "N", "--authorized-by", "You",
                           "--target", "image:example/lab:1.0"])
    assert result.exit_code == 0, result.output
    sc = _loaded_scope(tmp_path)
    assert sc.images == ["example/lab:1.0"]
    assert sc.domains == []
