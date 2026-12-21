import json
import os
import stat

from drag0n_engine.findings import FindingStore
from drag0n_engine.orchestrator.supervisor import plan, supervise
from tests.conftest import make_fake_binary

_LINE = {
    "template-id": "t1",
    "info": {"name": "Finding One", "severity": "high"},
    "matched-at": "https://example.invalid",
}


def _write_py_bin(tmp_path, name, body):
    b = tmp_path / name
    b.write_text("#!/usr/bin/env python3\n" + body)
    b.chmod(stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
    return str(b)


def _stdout_bin(tmp_path, name, text):
    return _write_py_bin(tmp_path, name, f"import sys; sys.stdout.write({text!r})\n")


def test_plan_routes_by_target_kind(tmp_path):
    assert plan("https://example.invalid").kind == "web"
    assert plan("https://example.invalid").tools == ["portscan", "httpx", "banner", "nuclei"]
    assert plan("http://example.invalid").kind == "web"
    assert plan("example.invalid").kind == "web"
    assert plan("127.0.0.1").kind == "web"            # bare IP routes to web
    assert plan("127.0.0.1").tools == ["portscan", "httpx", "banner", "nuclei"]
    assert plan(str(tmp_path)).kind == "code"
    assert plan(str(tmp_path)).tools == ["semgrep", "trivy", "gitleaks"]


def test_plan_routes_image_to_container_tools(tmp_path):
    assert plan("image:alpine:3.10").kind == "image"
    assert plan("image:alpine:3.10").tools == ["trivy", "grype"]
    assert plan("image:example/lab:latest", sbom=True).tools == [
        "trivy", "grype", "syft",
    ]


def test_supervise_stores_web_findings(scope, monkeypatch, tmp_path):
    fake_naabu = make_fake_binary(tmp_path, "naabu", "echo '{}'\n")
    fake_httpx = make_fake_binary(tmp_path, "httpx", "echo '{}'\n")
    fake_nuclei = make_fake_binary(tmp_path, "nuclei", f"echo '{json.dumps(_LINE)}'\n")
    monkeypatch.setenv("DRAG0N_NAABU_BIN", fake_naabu)
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", fake_httpx)
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", fake_nuclei)

    store = FindingStore(tmp_path / "run.db")
    events = []
    findings, errors = supervise(
        "https://example.invalid", scope, on_event=events.append,
        tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})

    assert len(findings) == 1
    assert findings[0].title == "Finding One"
    assert store.count() == 0                 # not stored yet — L4 pipeline stores
    assert any("nuclei" in e for e in events)  # loop emitted progress
    assert not errors
    store.close()


def test_httpx_finding_store_round_trip(scope, tmp_path):
    """An httpx Finding round-trips through FindingStore unchanged."""
    from drag0n_engine.adapters.httpx import _to_finding

    f = _to_finding(
        {
            "final_url": "https://example.invalid",
            "status_code": 200,
            "webserver": "nginx",
            "tech": ["Nginx:1.24.0"],
            "title": "Example Domain",
        },
        "https://example.invalid",
    )
    assert f is not None
    store = FindingStore(tmp_path / "run.db")
    store.add(f)
    stored = store.all()
    assert len(stored) == 1
    assert stored[0].title == f.title
    assert stored[0].source_tool == "httpx"
    assert stored[0].evidence["webserver"] == "nginx"
    assert stored[0].evidence["tech"] == ["Nginx:1.24.0"]
    store.close()


def test_naabu_finding_store_round_trip(scope, tmp_path):
    """A naabu Finding round-trips through FindingStore unchanged."""
    from drag0n_engine.adapters.naabu import _to_finding

    f = _to_finding(
        {
            "host": "example.invalid",
            "ip": "93.184.216.34",
            "port": 443,
            "protocol": "tcp",
            "name": "https",
            "product": "nginx",
            "version": "1.24.0",
        },
        "https://example.invalid",
    )
    assert f is not None
    store = FindingStore(tmp_path / "run.db")
    store.add(f)
    stored = store.all()
    assert len(stored) == 1
    assert stored[0].title == f.title
    assert stored[0].source_tool == "naabu"
    assert stored[0].evidence["port"] == 443
    assert stored[0].evidence["service_name"] == "https"
    assert stored[0].evidence["service_product"] == "nginx"
    assert stored[0].evidence["service_version"] == "1.24.0"
    store.close()


def test_supervise_web_plan_runs_naabu_then_httpx_then_nuclei(scope, monkeypatch, tmp_path):
    naabu_line = {
        "host": "example.invalid",
        "port": 443,
        "protocol": "tcp",
        "name": "https",
    }
    httpx_line = {
        "final_url": "https://example.invalid",
        "status_code": 200,
        "webserver": "nginx",
        "tech": ["Nginx:1.24.0"],
        "title": "Example Domain",
    }
    nuclei_line = {
        "template-id": "t1",
        "info": {"name": "Finding One", "severity": "high"},
        "matched-at": "https://example.invalid",
    }
    fake_naabu = make_fake_binary(tmp_path, "naabu", f"echo '{json.dumps(naabu_line)}'\n")
    fake_httpx = make_fake_binary(tmp_path, "httpx", f"echo '{json.dumps(httpx_line)}'\n")
    fake_nuclei = make_fake_binary(tmp_path, "nuclei", f"echo '{json.dumps(nuclei_line)}'\n")
    monkeypatch.setenv("DRAG0N_NAABU_BIN", fake_naabu)
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", fake_httpx)
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", fake_nuclei)

    events = []
    # portscan + banner need a live scope proxy; inject a probe/fetch so this
    # test (about portscan/httpx/nuclei ordering) needs no network.
    findings, errors = supervise(
        "https://example.invalid", scope, on_event=events.append,
        tool_opts={
            "portscan": {"probe": lambda proxy, host, port, timeout:
                         "open" if port == 443 else "closed", "ports": [443]},
            "banner": {"fetch": lambda *a, **k: (404, None, "")}})

    assert not errors, errors
    titles = [f.title for f in findings]
    assert "Open port 443/tcp on example.invalid" in titles   # from portscan
    assert "Example Domain" in titles                         # from httpx
    assert "Finding One" in titles                            # from nuclei
    # portscan runs before httpx runs before nuclei (plan order)
    portscan_events = [e for e in events if e.startswith("running portscan")]
    httpx_events = [e for e in events if e.startswith("running httpx")]
    nuclei_events = [e for e in events if e.startswith("running nuclei")]
    assert portscan_events and httpx_events and nuclei_events
    assert events.index(portscan_events[0]) < events.index(httpx_events[0])
    assert events.index(httpx_events[0]) < events.index(nuclei_events[0])


def test_supervise_dedupe_trivy_grype_max_severity(scope, monkeypatch, tmp_path):
    trivy_json = {
        "SchemaVersion": 2,
        "ArtifactName": "alpine:3.10",
        "Results": [{
            "Class": "os-pkgs", "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2021-36159", "PkgName": "apk-tools",
                "InstalledVersion": "2.10.6-r0", "FixedVersion": "2.10.7-r0",
                "Severity": "CRITICAL", "Title": "apk-tools vuln", "CweIDs": ["CWE-125"],
            }],
        }],
    }
    grype_json = {
        "matches": [{
            "vulnerability": {
                "id": "CVE-2021-36159", "severity": "high",
                "cwes": [{"cwe": "CWE-125"}],
                "fix": {"versions": ["2.10.7-r0"]},
            },
            "artifact": {"name": "apk-tools", "version": "2.10.6-r0"},
        }],
    }
    monkeypatch.setenv("DRAG0N_TRIVY_BIN", _stdout_bin(tmp_path, "trivy", json.dumps(trivy_json)))
    monkeypatch.setenv("DRAG0N_GRYPE_BIN", _stdout_bin(tmp_path, "grype", json.dumps(grype_json)))

    store = FindingStore(tmp_path / "run.db")
    findings, errors = supervise("image:alpine:3.10", scope,
                                 artifacts_dir=str(tmp_path / "artifacts"))

    # supervise no longer dedupes — that's the L4 pipeline's job.
    assert len(findings) == 2
    assert not errors
    store.close()


def test_supervise_fills_status_dict(scope, monkeypatch, tmp_path):
    """supervise() reports coverage (kind/planned/ran/errors) into the status
    out-param, so the caller can persist it for the report's coverage block."""
    fake_naabu = make_fake_binary(tmp_path, "naabu", "echo '{}'\n")
    fake_httpx = make_fake_binary(tmp_path, "httpx", "echo '{}'\n")
    fake_nuclei = make_fake_binary(tmp_path, "nuclei", f"echo '{json.dumps(_LINE)}'\n")
    monkeypatch.setenv("DRAG0N_NAABU_BIN", fake_naabu)
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", fake_httpx)
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", fake_nuclei)

    status: dict = {}
    findings, errors = supervise(
        "https://example.invalid", scope, status=status,
        tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})
    assert not errors
    assert set(status["planned"]) == {"portscan", "httpx", "banner", "nuclei"}
    assert set(status["ran"]) == {"portscan", "httpx", "banner", "nuclei"}
    assert status["errors"] == []
    assert status["kind"]


def test_supervise_subdomain_prepass_expands_probe_set(scope, monkeypatch, tmp_path):
    """With enum_subdomains=True on a web target, supervise discovers in-scope
    subdomains (passive, injected resolver) and probes them too."""
    from drag0n_engine.adapters import subdomains as _subs

    # offline: no crt.sh. Fake resolver: apex + one real subdomain resolve.
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    resolvable = {"example.invalid", "portal.example.invalid"}
    monkeypatch.setattr(
        _subs, "_default_resolver",
        lambda host, timeout: ["203.0.113.9"] if host in resolvable else [],
    )

    # Fake web tools that just echo one nuclei-style line so each "runs".
    fake = make_fake_binary(tmp_path, "httpx",
                            f"echo '{json.dumps({'url': 'x', 'host': 'h'})}'\n")
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", fake)
    monkeypatch.setenv("DRAG0N_NAABU_BIN",
                       make_fake_binary(tmp_path, "naabu", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN",
                       make_fake_binary(tmp_path, "nuclei", "echo '{}'\n"))

    events, status = [], {}
    findings, errors = supervise("https://example.invalid", scope,
                                 on_event=events.append, status=status,
                                 enum_subdomains=True,
                                 tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})

    assert not errors, errors
    # the discovered subdomain is reported as an informational finding
    assert any(f.source_tool == "subdomains" and "portal.example.invalid" in f.target
               for f in findings)
    # coverage discloses the recon pre-pass
    assert "subdomains" in status["planned"]
    assert "subdomains" in status["ran"]
    # httpx was invoked against the discovered subdomain, not only the apex
    assert any("portal.example.invalid" in e for e in events
               if e.startswith("running httpx"))


def test_supervise_no_subdomains_by_default(scope, monkeypatch, tmp_path):
    """Default (enum_subdomains=False) keeps the single-target behavior and the
    existing coverage shape — no 'subdomains' entry, no DNS."""
    monkeypatch.setattr(
        "drag0n_engine.adapters.subdomains._default_resolver",
        lambda host, timeout: (_ for _ in ()).throw(AssertionError("DNS touched")),
    )
    monkeypatch.setenv("DRAG0N_NAABU_BIN",
                       make_fake_binary(tmp_path, "naabu", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_HTTPX_BIN",
                       make_fake_binary(tmp_path, "httpx", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN",
                       make_fake_binary(tmp_path, "nuclei", "echo '{}'\n"))
    status: dict = {}
    _f, errors = supervise(
        "https://example.invalid", scope, status=status,
        tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})
    assert not errors
    assert "subdomains" not in status["planned"]
    assert set(status["ran"]) == {"portscan", "httpx", "banner", "nuclei"}


def test_supervise_only_restricts_tools(scope, monkeypatch, tmp_path):
    """--only subdomains,httpx runs just those; naabu/nuclei are recorded as
    skipped (honest coverage), not silently dropped."""
    from drag0n_engine.adapters import subdomains as _subs
    monkeypatch.setenv("DRAG0N_OFFLINE", "1")
    monkeypatch.setattr(_subs, "_default_resolver",
                        lambda h, t: ["203.0.113.5"] if h in
                        {"example.invalid", "portal.example.invalid"} else [])
    monkeypatch.setenv("DRAG0N_HTTPX_BIN",
                       make_fake_binary(tmp_path, "httpx",
                                        f"echo '{json.dumps({'url':'x','host':'h'})}'\n"))
    monkeypatch.setenv("DRAG0N_NAABU_BIN", make_fake_binary(tmp_path, "naabu", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", make_fake_binary(tmp_path, "nuclei", "echo '{}'\n"))

    status: dict = {}
    _f, errors = supervise("https://example.invalid", scope, status=status,
                           enum_subdomains=True, only={"subdomains", "httpx"})
    assert not errors
    assert "httpx" in status["ran"] and "subdomains" in status["ran"]
    # portscan, nuclei and banner are all deselected -> disclosed as skipped
    assert set(status["skipped"]) == {"portscan", "nuclei", "banner"}


def test_supervise_skip_removes_a_tool(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_NAABU_BIN", make_fake_binary(tmp_path, "naabu", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", make_fake_binary(tmp_path, "httpx", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN", make_fake_binary(tmp_path, "nuclei", "echo '{}'\n"))
    status: dict = {}
    supervise("https://example.invalid", scope, status=status, skip={"nuclei"},
              tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})
    assert "nuclei" in status["skipped"]
    assert "nuclei" not in status["ran"]
    assert "httpx" in status["ran"]


def test_supervise_cert_san_fanout_expands_probe_set(scope, monkeypatch, tmp_path):
    """With fanout_san=True on a web target, supervise probes each seed's TLS
    cert, adds in-scope SAN hosts to the probe set, and runs the full tool set
    against them. Scope stays the hard gate (out-of-scope/wildcard excluded)."""
    # Fake httpx emits a cert whose SANs include one in-scope subdomain, one
    # out-of-scope name, and a wildcard. discover_sans (TLS-grab) parses it; the
    # main httpx pass echoes the same line per host.
    san_line = {
        "url": "https://example.invalid", "host": "example.invalid",
        "tls": {
            "subject_cn": "example.invalid",
            "subject_an": ["example.invalid", "portal.example.invalid",
                           "elsewhere.invalid", "*.example.invalid"],
        },
    }
    fake = make_fake_binary(tmp_path, "httpx", f"echo '{json.dumps(san_line)}'\n")
    monkeypatch.setenv("DRAG0N_HTTPX_BIN", fake)
    monkeypatch.setenv("DRAG0N_NAABU_BIN",
                       make_fake_binary(tmp_path, "naabu", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN",
                       make_fake_binary(tmp_path, "nuclei", "echo '{}'\n"))

    events, status = [], {}
    findings, errors = supervise(
        "https://example.invalid", scope, on_event=events.append, status=status,
        fanout_san=True,
        tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})

    assert not errors, errors
    # coverage discloses the fan-out pre-pass
    assert "cert-san" in status["planned"]
    assert "cert-san" in status["ran"]
    # the in-scope SAN host was added and probed by the main httpx pass
    assert any("portal.example.invalid" in e for e in events
               if e.startswith("running httpx"))
    # out-of-scope and wildcard SANs were NOT added to the probe set
    assert not any("elsewhere.invalid" in e for e in events
                   if e.startswith("running httpx"))
    assert not any("*.example.invalid" in e for e in events)


def test_supervise_no_fanout_by_default(scope, monkeypatch, tmp_path):
    """Default (fanout_san=False) keeps the single-target shape — no 'cert-san'."""
    monkeypatch.setenv("DRAG0N_HTTPX_BIN",
                       make_fake_binary(tmp_path, "httpx", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NAABU_BIN",
                       make_fake_binary(tmp_path, "naabu", "echo '{}'\n"))
    monkeypatch.setenv("DRAG0N_NUCLEI_BIN",
                       make_fake_binary(tmp_path, "nuclei", "echo '{}'\n"))
    status: dict = {}
    _f, errors = supervise(
        "https://example.invalid", scope, status=status,
        tool_opts={"portscan": {"probe": lambda *a, **k: "closed"},
                   "banner": {"fetch": lambda *a, **k: (404, None, "")}})
    assert not errors
    assert "cert-san" not in status["planned"]
    assert "cert-san" not in status["ran"]
