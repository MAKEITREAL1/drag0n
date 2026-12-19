"""Tests for the httpx adapter — hermetic (fake binary, no network)."""

import json
import shutil
from unittest.mock import patch

import pytest

from drag0n_engine.adapters import httpx
from drag0n_engine.scope import ScopeError
from tests.conftest import make_fake_binary

# A realistic httpx -json line using real projectdiscovery httpx keys:
#   final_url / url, status_code / status-code, title, webserver, tech,
#   tls.issuer_cn / tls.subject_cn (with hyphen-spelling fallbacks).
_HTTPX_LINE = {
    "final_url": "https://example.invalid",
    "url": "https://example.invalid",
    "scheme": "https",
    "host": "example.invalid",
    "port": 443,
    "path": "/",
    "method": "GET",
    "status_code": 200,
    "status_line": "200 OK",
    "content_type": "text/html",
    "content_length": 1256,
    "webserver": "nginx",
    "tech": ["Nginx:1.24.0", "PHP:7.4"],
    "title": "Example Domain",
    "tls": {
        "issuer_cn": "R3",
        "subject_cn": "example.invalid",
    },
    "request": "GET / HTTP/1.1",
}


def _fake_httpx(tmp_path):
    body = f"echo '{json.dumps(_HTTPX_LINE)}'\n"
    return make_fake_binary(tmp_path, "httpx", body)


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx(tmp_path))
    with pytest.raises(ScopeError):
        httpx.run("https://google.com", scope)


def test_parses_jsonl_into_findings(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx(tmp_path))
    findings = httpx.run("https://example.invalid", scope)
    assert len(findings) == 1

    f = findings[0]
    assert f.title == "Example Domain"
    assert f.target == "https://example.invalid"
    assert f.source_tool == "httpx"
    assert f.severity == "informational"
    assert f.confidence == 0.8
    assert f.status == "candidate"

    e = f.evidence
    assert e["type"] == "http"
    assert e["url"] == "https://example.invalid"
    assert e["status_code"] == 200
    assert e["webserver"] == "nginx"
    assert e["tech"] == ["Nginx:1.24.0", "PHP:7.4"]
    assert e["tls"]["issuer_cn"] == "R3"
    assert e["tls"]["subject_cn"] == "example.invalid"
    assert "nginx" in f.description


def test_parses_hyphen_spelled_keys(scope, monkeypatch, tmp_path):
    """Real httpx versions may emit hyphen-spelled keys; adapter tolerates both."""
    hyphen_line = dict(_HTTPX_LINE)
    hyphen_line["status-code"] = 200
    hyphen_line.pop("status_code", None)
    hyphen_line["tls"] = {
        "issuer-dn": "CN=Example-CA,O=Example",
        "subject-dn": "CN=example.invalid",
    }
    monkeypatch.setenv(
        "DRAG0N_HTTPX_BIN",
        make_fake_binary(tmp_path, "httpx", f"echo '{json.dumps(hyphen_line)}'\n"),
    )
    findings = httpx.run("https://example.invalid", scope)
    assert len(findings) == 1
    e = findings[0].evidence
    assert e["status_code"] == 200
    assert e["tls"]["issuer_cn"] == "CN=Example-CA,O=Example"
    assert e["tls"]["subject_cn"] == "CN=example.invalid"


def test_uses_final_url_when_present(scope, monkeypatch, tmp_path):
    """The ``final_url`` field (newer httpx) takes precedence over ``url``."""
    line = dict(_HTTPX_LINE)
    line["url"] = "http://example.invalid"   # redirect source
    line["final_url"] = "https://example.invalid"  # final destination
    monkeypatch.setenv(
        "DRAG0N_HTTPX_BIN",
        make_fake_binary(tmp_path, "httpx", f"echo '{json.dumps(line)}'\n"),
    )
    findings = httpx.run("http://example.invalid", scope)
    assert len(findings) == 1
    assert findings[0].target == "https://example.invalid"
    assert findings[0].evidence["url"] == "https://example.invalid"


def test_skips_gracefully_when_binary_absent(scope, monkeypatch, tmp_path):
    """Guaranteed-nonexistent binary path -> empty findings, no crash."""
    missing = str(tmp_path / "definitely-not-httpx")
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", missing)
    findings = httpx.run("https://example.invalid", scope)
    assert findings == []


def test_nonzero_exit_with_no_output_raises(scope, monkeypatch, tmp_path):
    """Non-zero exit with nothing parsed raises RuntimeError (not silent 0 findings)."""
    # Fake httpx that exits 1 with no output.
    failing = tmp_path / "httpx-fail"
    failing.write_text("#!/usr/bin/env bash\nexit 1\n")
    failing.chmod(0o755)
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", str(failing))

    with pytest.raises(RuntimeError) as excinfo:
        httpx.run("https://example.invalid", scope)
    assert "exit 1" in str(excinfo.value)


def test_nonzero_exit_but_parsed_output_does_not_raise(scope, monkeypatch, tmp_path):
    """Non-zero exit with parseable output returns findings (httpx exit 1 = vulns found)."""
    # Fake httpx that emits valid JSON but exits 1.
    noisy = tmp_path / "httpx-noisy"
    noisy.write_text(
        "#!/usr/bin/env bash\n"
        f"echo '{json.dumps(_HTTPX_LINE)}'\n"
        "exit 1\n"
    )
    noisy.chmod(0o755)
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", str(noisy))

    findings = httpx.run("https://example.invalid", scope)
    assert len(findings) == 1


def test_binary_resolution_prefers_httpx_toolkit(monkeypatch):
    """Binary resolution prefers httpx-toolkit on PATH, else httpx."""
    monkeypatch.delenv("DRAG0N_HTTPX_BIN", raising=False)

    # httpx-toolkit on PATH -> preferred.
    with patch.object(shutil, "which", side_effect=lambda name: "/usr/bin/httpx-toolkit" if name == "httpx-toolkit" else None):
        assert httpx._binary() == "httpx-toolkit"

    # httpx-toolkit not on PATH -> fall back to httpx.
    with patch.object(shutil, "which", side_effect=lambda name: "/usr/bin/httpx" if name == "httpx" else None):
        assert httpx._binary() == "httpx"

    # Neither on PATH -> falls back to "httpx" string (which won't resolve).
    with patch.object(shutil, "which", side_effect=lambda name: None):
        assert httpx._binary() == "httpx"


def test_binary_resolution_respects_env_override(monkeypatch):
    """DRAG0N_HTTPX_BIN overrides PATH-based resolution."""
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", "/custom/httpx")
    assert httpx._binary() == "/custom/httpx"


def test_python_httpx_detection_raises(scope, monkeypatch, tmp_path):
    """A binary that behaves like the Python httpx CLI raises a clear RuntimeError."""
    fake = tmp_path / "httpx"
    fake.write_text(
        "#!/usr/bin/env bash\n"
        'echo "Usage: httpx [OPTIONS] URL" >&2\n'
        'echo "Error: No such option: -u" >&2\n'
        "exit 1\n"
    )
    fake.chmod(0o755)
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", str(fake))

    with pytest.raises(RuntimeError) as excinfo:
        httpx.run("https://example.invalid", scope)
    err = str(excinfo.value)
    assert "Python httpx CLI" in err, err
    assert "DRAG0N_HTTPX_BIN" in err, err


# --- B1.1: cert-SAN discovery + favicon fingerprinting -----------------------

import json as _json  # noqa: E402  (local alias; module already imports json)

from drag0n_engine.adapters import favicon as _favicon  # noqa: E402

# A probe line carrying SANs (mixed spellings) and a favicon hash.
_SAN_LINE = {
    "url": "https://example.invalid",
    "final_url": "https://example.invalid",
    "scheme": "https", "host": "example.invalid", "port": 443, "path": "/",
    "status_code": 200, "title": "Example", "webserver": "nginx",
    "favicon": "116323821",
    "tls": {
        "issuer_cn": "R3",
        "subject_cn": "example.invalid",
        # own host + two in-scope subdomains (one DNS:-prefixed), one
        # out-of-scope name, one wildcard.
        "subject_an": [
            "example.invalid",
            "mail.example.invalid",
            "DNS:api.example.invalid",
            "other-domain.invalid",
            "*.example.invalid",
        ],
    },
}


def _fake_httpx_line(tmp_path, line):
    return make_fake_binary(tmp_path, "httpx", f"echo '{_json.dumps(line)}'\n")


def test_extract_sans_pure():
    """SAN extraction normalises DNS: prefixes, case, trailing dots, dedupes."""
    tls = {"subject_an": ["DNS:Mail.Example.invalid.", "mail.example.invalid",
                          "*.Example.Invalid", "bad", "bad"]}
    sans = httpx._extract_sans(tls)
    assert sans == ["mail.example.invalid", "*.example.invalid", "bad"]
    assert httpx._extract_sans({}) == []
    assert httpx._extract_sans({"san": "solo.example.invalid"}) == ["solo.example.invalid"]


def test_san_evidence_recorded(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx_line(tmp_path, _SAN_LINE))
    findings = httpx.run("https://example.invalid", scope)
    http = [f for f in findings if f.evidence.get("type") == "http"][0]
    assert http.evidence["tls"]["san"] == [
        "example.invalid", "mail.example.invalid", "api.example.invalid",
        "other-domain.invalid", "*.example.invalid",
    ]
    assert http.evidence["favicon_hash"] == "116323821"


def test_san_findings_scope_gated(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx_line(tmp_path, _SAN_LINE))
    findings = httpx.run("https://example.invalid", scope)
    sans = [f for f in findings if f.evidence.get("type") == "cert-san"]

    by_host = {f.evidence["san"]: f for f in sans}
    # own host is skipped; the other four are reported.
    assert set(by_host) == {
        "mail.example.invalid", "api.example.invalid",
        "other-domain.invalid", "*.example.invalid",
    }

    # in-scope subdomains -> candidate hosts, explicitly not yet scanned.
    for h in ("mail.example.invalid", "api.example.invalid"):
        f = by_host[h]
        assert f.evidence["in_scope"] is True
        assert f.evidence["scanned"] is False
        assert "in scope" in f.title.lower()

    # out-of-scope SAN -> observed, honestly NOT scanned.
    oos = by_host["other-domain.invalid"]
    assert oos.evidence["in_scope"] is False
    assert oos.evidence["scanned"] is False
    assert "not scanned" in oos.title.lower()
    assert "did NOT probe" in oos.description

    # wildcard -> observed, not enumerable.
    wc = by_host["*.example.invalid"]
    assert wc.evidence["wildcard"] is True
    assert wc.evidence["scanned"] is False


def test_favicon_fingerprint_match(scope, monkeypatch, tmp_path):
    """With a signature injected, the favicon hash yields a candidate hint."""
    sig = tmp_path / "favsigs.json"
    sig.write_text(_json.dumps({
        "116323821": {"name": "AcmePanel", "note": "default admin icon.",
                      "source": "test-fixture"},
    }), encoding="utf-8")
    monkeypatch.setenv("DRAG0N_FAVICON_SIGS", str(sig))
    _favicon._load_map.cache_clear()
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx_line(tmp_path, _SAN_LINE))
    try:
        findings = httpx.run("https://example.invalid", scope)
        fp = [f for f in findings if f.evidence.get("type") == "favicon-fp"]
        assert len(fp) == 1
        assert fp[0].evidence["name"] == "AcmePanel"
        assert fp[0].status == "candidate"
        assert "corroborate" in fp[0].description.lower()
    finally:
        _favicon._load_map.cache_clear()


def test_favicon_no_match_is_abstain(scope, monkeypatch, tmp_path):
    """No signature match -> hash recorded, but no fingerprint finding invented."""
    monkeypatch.delenv("DRAG0N_FAVICON_SIGS", raising=False)
    _favicon._load_map.cache_clear()
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx_line(tmp_path, _SAN_LINE))
    try:
        findings = httpx.run("https://example.invalid", scope)
        assert [f for f in findings if f.evidence.get("type") == "favicon-fp"] == []
        http = [f for f in findings if f.evidence.get("type") == "http"][0]
        assert http.evidence["favicon_hash"] == "116323821"  # still recorded
    finally:
        _favicon._load_map.cache_clear()


# --- B1.2a: discover_sans recon primitive -----------------------------------

def test_discover_sans_returns_in_scope_hosts(scope, monkeypatch, tmp_path):
    """Lean recon returns in-scope, non-wildcard SANs minus the probed host."""
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx_line(tmp_path, _SAN_LINE))
    hosts = httpx.discover_sans("https://example.invalid", scope)
    # example.invalid (self), other-domain.invalid (oos), *.example.invalid
    # (wildcard) are all excluded; the two in-scope subdomains remain.
    assert hosts == ["mail.example.invalid", "api.example.invalid"]


def test_discover_sans_refuses_out_of_scope_seed(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", _fake_httpx_line(tmp_path, _SAN_LINE))
    with pytest.raises(ScopeError):
        httpx.discover_sans("https://google.com", scope)


def test_discover_sans_empty_when_binary_absent(scope, monkeypatch, tmp_path):
    """Missing binary -> [] (best-effort recon never aborts the scan)."""
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", str(tmp_path / "nope-httpx"))
    assert httpx.discover_sans("https://example.invalid", scope) == []
