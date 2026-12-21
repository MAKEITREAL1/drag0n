"""Target classification: the bare-hostname footgun must stay closed."""

from drag0n_engine.orchestrator.supervisor import _has_python, plan
from drag0n_engine.scope import looks_like_path


def test_bare_tokens_are_never_paths():
    # No separator -> always a host, even if a same-named file exists in CWD.
    assert looks_like_path("localhost") is False
    assert looks_like_path("example.invalid") is False
    assert looks_like_path("api.example.invalid") is False


def test_explicit_paths_are_paths():
    assert looks_like_path("./src") is True
    assert looks_like_path("../x") is True
    assert looks_like_path("/etc/passwd") is True
    assert looks_like_path(".") is True


def test_urls_are_never_paths():
    assert looks_like_path("https://example.invalid/x") is False
    assert looks_like_path("http://localhost:8080") is False


def test_marker_prefixed_paths_need_no_fs(tmp_path):
    # A leading /, ./, ../ or ~ makes it a path whether or not it exists.
    assert looks_like_path(str(tmp_path / "nope" / "missing")) is True  # absolute
    assert looks_like_path("./does/not/exist") is True


def test_relative_separator_token_consults_fs(tmp_path, monkeypatch):
    # A relative token WITH a separator but no marker falls back to existence.
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "mod.py").write_text("x = 1\n")
    monkeypatch.chdir(tmp_path)
    assert looks_like_path("pkg/mod.py") is True    # exists
    assert looks_like_path("pkg/missing.py") is False  # does not exist


def test_bare_host_routes_to_web_not_code():
    assert plan("localhost").kind == "web"       # not misrouted to semgrep
    assert plan("example.invalid").kind == "web"


def test_deep_adds_vulnhuntr_only_when_asked():
    # code targets: semgrep + trivy + gitleaks by default; vulnhuntr only with --deep
    assert plan("./src").tools == ["semgrep", "trivy", "gitleaks"]
    assert plan("./src", deep=True).tools == ["semgrep", "trivy", "gitleaks", "vulnhuntr"]
    # web targets get portscan + httpx probe + banner + nuclei, never vulnhuntr or trivy
    assert plan("example.invalid", deep=True).tools == ["portscan", "httpx", "banner", "nuclei"]


def test_image_routes_to_container_tools():
    assert plan("image:alpine:3.10").kind == "image"
    assert plan("image:alpine:3.10").tools == ["trivy", "grype"]
    assert plan("image:example/lab:latest", sbom=True).tools == ["trivy", "grype", "syft"]
    # image targets are never web or code
    assert plan("image:alpine:3.10", deep=True).tools == ["trivy", "grype"]


def test_code_target_sbom_adds_syft():
    assert plan("/tmp/repo", sbom=True).tools == ["semgrep", "trivy", "gitleaks", "syft"]
    assert plan("/tmp/repo", sbom=False).tools == ["semgrep", "trivy", "gitleaks"]


def test_has_python_detection(tmp_path):
    assert _has_python(str(tmp_path)) is False
    (tmp_path / "app.py").write_text("x = 1\n")
    assert _has_python(str(tmp_path)) is True
