"""U5b: Mission Control serves drag0n's bilingual report.

Exercises the console's /api/report (renders report.<lang>.{md,html} into the
run dir) and /report-view (serves the RTL Arabic HTML inline) via FastAPI's
TestClient against a synthetic runner run dir. Skipped where FastAPI is not
installed (it is a console-only dependency)."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from drag0n_engine.findings import Finding  # noqa: E402
from drag0n_engine.report import i18n  # noqa: E402


def _seed(runs: Path, name: str = "r1") -> Path:
    rd = runs / name
    (rd / "findings").mkdir(parents=True)
    f = Finding(title="SQL injection", target="http://shop.invalid/login",
                source_tool="nuclei", evidence={"type": "http", "class": "injection"},
                cwe="CWE-89", severity="critical", confidence=0.9, status="candidate",
                remediation="Use parameterized queries.", run_id=name,
                description="Login form concatenates input into SQL.")
    (rd / "findings" / f"{f.id.upper()}.json").write_text(
        json.dumps(f.to_runner_dict()), encoding="utf-8")
    (rd / "scope.json").write_text(
        json.dumps({"engagement": "متجر الاختبار", "target": "shop.invalid",
                    "in_scope": ["shop.invalid"]}), encoding="utf-8")
    return rd


def _mc(monkeypatch, tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
    import mission_control as mc
    monkeypatch.setattr(mc, "TOKEN", "t")
    monkeypatch.setattr(mc, "RUNS", tmp_path / "runs")
    return mc


def test_api_report_renders_bilingual(monkeypatch, tmp_path):
    mc = _mc(monkeypatch, tmp_path)
    rd = _seed(tmp_path / "runs")
    client = TestClient(mc.app)
    r = client.post("/api/report?token=t&lang=ar", json={"run": "r1"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["lang"] == "ar" and body["findings"] == 1
    assert (rd / "report.ar.md").exists()
    html = (rd / "report.ar.html").read_text(encoding="utf-8")
    assert '<html lang="ar" dir="rtl">' in html
    assert "CWE-89" in html                       # identifier verbatim


def test_report_view_rtl_and_token_enforced(monkeypatch, tmp_path):
    mc = _mc(monkeypatch, tmp_path)
    _seed(tmp_path / "runs")
    client = TestClient(mc.app)
    # Token is enforced.
    assert client.get("/report-view?run=r1&lang=ar&token=bad").status_code == 401
    # Arabic view is RTL + localized; identifiers verbatim.
    r = client.get("/report-view?run=r1&lang=ar&token=t")
    assert r.status_code == 200
    assert '<html lang="ar" dir="rtl">' in r.text
    assert i18n.SEVERITY_AR["critical"] in r.text
    assert "CWE-89" in r.text
    # English view is LTR.
    en = client.get("/report-view?run=r1&lang=en&token=t")
    assert '<html lang="en" dir="ltr">' in en.text


def test_run_name_traversal_is_rejected(monkeypatch, tmp_path):
    """body.run / ?run= can never escape RUNS (no .., no absolute, no nesting)."""
    mc = _mc(monkeypatch, tmp_path)
    (tmp_path / "runs").mkdir()
    client = TestClient(mc.app)
    # URL-safe payloads: rejected on both the POST body and the GET query.
    for bad in ("../../tmp", "/tmp", "a/b", ".."):
        assert client.post("/api/report?token=t&lang=en",
                           json={"run": bad}).status_code == 400, bad
        assert client.get(f"/report-view?run={bad}&lang=en&token=t").status_code == 400, bad
    # String-but-bad (separator / NUL) reaches run_dir: clean 400, never a 500.
    for bad in ("r1\x00", "r1\\sub"):
        assert client.post("/api/report?token=t&lang=en",
                           json={"run": bad}).status_code == 400, bad
    # Non-string body is rejected by request-model validation (422), never a 500.
    for bad in (12345, None):
        assert client.post("/api/report?token=t&lang=en",
                           json={"run": bad}).status_code in (400, 422), bad


def test_api_report_writes_canonical_report_md(monkeypatch, tmp_path):
    """report.md (EN canonical) is written so the runner's REPORT->GATE3 gate
    (needs report.md present + non-empty) still passes."""
    mc = _mc(monkeypatch, tmp_path)
    rd = _seed(tmp_path / "runs")
    client = TestClient(mc.app)
    r = client.post("/api/report?token=t&lang=ar", json={"run": "r1"})
    assert r.status_code == 200
    md = rd / "report.md"
    assert md.exists()
    text = md.read_text(encoding="utf-8")
    assert text.strip() and "# drag0n Scan Report" in text   # non-empty, English


def test_page_post_handles_paths_with_existing_query(monkeypatch, tmp_path):
    """Guard the UI double-'?' regression: post() must pick & vs ? correctly."""
    mc = _mc(monkeypatch, tmp_path)
    assert "path.includes('?')?'&':'?'" in mc.PAGE
