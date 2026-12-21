"""Base-image EOL detection (Phase D) — pure, offline, tag-based."""

from datetime import date

from drag0n_engine import base_image_eol as eol


def test_parse_ref_strips_registry_and_variant():
    assert eol._parse_ref("image:docker.io/library/node:14-alpine") == ("node", "14")
    assert eol._parse_ref("python:3.6-slim") == ("python", "3.6")
    assert eol._parse_ref("image:debian:bullseye-slim") == ("debian", "11")  # codename → version
    assert eol._parse_ref("image:myapp:latest")[1] in (None,)  # unknown tag -> no version


def test_eol_image_flagged_high():
    f = eol.check("image:node:14", today=date(2026, 12, 22))
    assert f is not None and f.severity == "high" and f.cwe == "CWE-1104"
    assert f.evidence["status"] == "eol" and f.evidence["days_past_eol"] > 0
    assert f.evidence["image"] == "node" and f.evidence["version"] == "14"


def test_near_eol_flagged_medium():
    # debian 11 EOL 2026-08-31; from 2026-06-01 that's ~91 days out → near-eol
    f = eol.check("image:debian:11", today=date(2026, 6, 1))
    assert f is not None and f.severity == "medium"
    assert f.evidence["status"] == "near-eol" and 0 < f.evidence["days_to_eol"] <= 120


def test_supported_image_is_none():
    assert eol.check("image:python:3.12", today=date(2026, 12, 22)) is None   # EOL 2028
    assert eol.check("image:ubuntu:24.04", today=date(2026, 12, 22)) is None  # EOL 2029


def test_unknown_image_is_none():
    assert eol.check("image:myapp:latest", today=date(2026, 12, 22)) is None
    assert eol.check("image:some-internal/app:v1.2", today=date(2026, 12, 22)) is None


def test_codename_and_variant_resolve():
    # debian:buster = debian 10, EOL 2024-06-30 → EOL from 2026
    f = eol.check("image:debian:buster", today=date(2026, 12, 22))
    assert f is not None and f.evidence["version"] == "10" and f.severity == "high"
    # python:3.6-slim → python 3.6, long EOL
    g = eol.check("image:python:3.6-slim", today=date(2026, 12, 22))
    assert g is not None and g.evidence["version"] == "3.6"
