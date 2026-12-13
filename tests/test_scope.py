"""Phase 0 acceptance tests: the scope gate refuses what it should."""

import textwrap
from pathlib import Path

import pytest

from drag0n_engine.scope import Scope, ScopeError


def _write(tmp_path: Path, body: str) -> Path:
    p = tmp_path / "scope.yaml"
    p.write_text(textwrap.dedent(body))
    return p


GOOD = """
engagement: test
authorized: true
authorized_by: tester
targets:
  domains: ["example.invalid", "localhost"]
  allow_subdomains: true
  ip_ranges: ["127.0.0.1/32"]
  repo_paths: ["./"]
  images:
    - "example/lab:*"
    - "alpine:3.10"
"""


def test_unauthorized_scope_refuses_to_load(tmp_path):
    p = _write(tmp_path, GOOD.replace("authorized: true", "authorized: false"))
    with pytest.raises(ScopeError):
        Scope.load(p)


def test_missing_authorized_by_refuses(tmp_path):
    p = _write(tmp_path, GOOD.replace("authorized_by: tester", 'authorized_by: ""'))
    with pytest.raises(ScopeError):
        Scope.load(p)


def test_in_scope_targets(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    assert sc.check("https://example.invalid/login")[0] is True
    assert sc.check("api.example.invalid")[0] is True          # subdomain
    assert sc.check("127.0.0.1")[0] is True


def test_out_of_scope_targets(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    assert sc.check("https://google.com")[0] is False
    assert sc.check("8.8.8.8")[0] is False
    assert sc.check("notexample.invalid")[0] is False          # not a real subdomain


def test_image_in_scope_exact(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    assert sc.check("image:alpine:3.10")[0] is True


def test_image_in_scope_wildcard_tag(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    assert sc.check("image:example/lab:latest")[0] is True
    assert sc.check("image:example/lab:prod-123")[0] is True


def test_image_out_of_scope(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    assert sc.check("image:alpine:3.11")[0] is False     # right repo, wrong tag
    assert sc.check("image:evil/img:latest")[0] is False  # unknown repo


def test_image_target_is_not_a_path(tmp_path):
    # "image:example/lab:latest" contains colons but no path separator and must be
    # treated as an image, not misrouted to semgrep.
    from drag0n_engine.scope import looks_like_path
    from drag0n_engine.orchestrator.supervisor import plan
    assert looks_like_path("image:example/lab:latest") is False
    assert plan("image:example/lab:latest").kind == "image"
    assert plan("image:example/lab:latest").tools == ["trivy", "grype"]


def test_image_registry_with_port(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD.replace('images:\n    - "example/lab:*"', 'images:\n    - "registry.local:5000/example/lab:*"')))
    assert sc.check("image:registry.local:5000/example/lab:1.0")[0] is True
    assert sc.check("image:registry.local:5000/example/lab:2.0")[0] is True
    assert sc.check("image:registry.local:5000/other:latest")[0] is False


def test_image_digest_ref(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD.replace('images:\n    - "example/lab:*"', 'images:\n    - "alpine@sha256:451eee8bedcb2f029756dc3e9d73bab0e7943c1ac55cff3a4861c52a0fdd3e98"')))
    assert sc.check("image:alpine@sha256:451eee8bedcb2f029756dc3e9d73bab0e7943c1ac55cff3a4861c52a0fdd3e98")[0] is True
    assert sc.check("image:alpine@sha256:deadbeef")[0] is False


def test_image_no_tag_means_latest(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    assert sc.check("image:example/lab")[0] is True          # -> example/lab:latest, matches wildcard


def test_image_docker_hub_normalization(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD.replace('images:\n    - "example/lab:*"', 'images:\n    - "alpine:3.10"')))
    assert sc.check("image:alpine:3.10")[0] is True
    assert sc.check("image:library/alpine:3.10")[0] is True
    assert sc.check("image:docker.io/library/alpine:3.10")[0] is True
    assert sc.check("image:alpine:3.11")[0] is False      # right repo, wrong tag


def test_exploitation_defaults_are_all_off(tmp_path):
    sc = Scope.load(_write(tmp_path, GOOD))
    exp = sc.exploitation
    assert exp.allow_exploitation is False
    assert exp.authorized_by == ""
    assert exp.authorized_date == ""
    assert exp.allow_state_changing is False
    assert exp.approved_state_changing_actions == []
    assert exp.max_requests == 500
    assert exp.max_duration_seconds == 600


def test_exploitation_block_is_parsed(tmp_path):
    body = GOOD + """
exploitation:
  allow_exploitation: true
  authorized_by: "owner"
  authorized_date: "2026-12-04"
  allow_state_changing: true
  approved_state_changing_actions: ["write-1"]
  max_requests: 12
  max_duration_seconds: 34
"""
    exp = Scope.load(_write(tmp_path, body)).exploitation
    assert exp.allow_exploitation is True
    assert exp.authorized_by == "owner"
    assert exp.authorized_date == "2026-12-04"
    assert exp.allow_state_changing is True
    assert exp.approved_state_changing_actions == ["write-1"]
    assert exp.max_requests == 12
    assert exp.max_duration_seconds == 34
