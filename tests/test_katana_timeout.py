"""A crawl that exceeds its time budget must salvage the partial surface katana
streamed (not discard it), stay usable if anything was mapped, and disclose the
timeout clearly — never report a failed/partial crawl as a clean result."""

import json
import subprocess

from drag0n_engine.adapters import katana
from drag0n_engine.scope import Scope


def _scope(tmp_path):
    p = tmp_path / "s.yaml"
    p.write_text("engagement: t\nauthorized: true\nauthorized_by: t\n"
                 "targets:\n  domains:\n    - example.com\n")
    return Scope.load(p)


def _line(url):
    return json.dumps({"request": {"endpoint": url, "method": "GET"}})


import pytest


@pytest.fixture(autouse=True)
def _katana_available(monkeypatch):
    # pretend the katana binary exists so crawl() reaches subprocess.run
    monkeypatch.setattr(katana, "is_available", lambda: True)


def test_partial_crawl_salvaged_on_timeout(tmp_path, monkeypatch):
    partial = "\n".join([_line("https://example.com/a?x=1"),
                         _line("https://example.com/b?y=2")])

    def fake_run(*a, **k):
        raise subprocess.TimeoutExpired(cmd="katana", timeout=k.get("timeout", 600),
                                        output=partial)
    monkeypatch.setattr(katana.subprocess, "run", fake_run)

    res = katana.crawl("https://example.com", _scope(tmp_path))
    assert res.ok is True                 # partial surface is still testable
    assert res.reached == 2               # both streamed endpoints salvaged
    assert any("timed out" in f.title.lower() and "partial" in f.title.lower()
               for f in res.findings)


def test_timeout_with_no_output_is_honest_gap(tmp_path, monkeypatch):
    def fake_run(*a, **k):
        raise subprocess.TimeoutExpired(cmd="katana", timeout=k.get("timeout", 600),
                                        output="")
    monkeypatch.setattr(katana.subprocess, "run", fake_run)

    res = katana.crawl("https://example.com", _scope(tmp_path))
    assert res.ok is False                # nothing mapped -> coverage gap
    assert res.reached == 0
    assert any("timed out" in f.title.lower() for f in res.findings)


def test_launch_failure_surfaces_full_reason(tmp_path, monkeypatch):
    def fake_run(*a, **k):
        raise FileNotFoundError("katana: command not found — some long diagnostic text " * 5)
    monkeypatch.setattr(katana.subprocess, "run", fake_run)

    res = katana.crawl("https://example.com", _scope(tmp_path))
    assert res.ok is False
    # reason is kept long enough to be useful (old code truncated to 160)
    reason = next(f.evidence.get("reason", "") for f in res.findings)
    assert len(reason) > 160
