"""Tests for the naabu adapter — hermetic (fake binary, no network)."""

import json
import os

import pytest

from drag0n_engine.adapters import naabu
from drag0n_engine.scope import ScopeError
from tests.conftest import make_fake_binary

# A realistic naabu -json line using real projectdiscovery naabu keys:
#   host, ip, port, protocol (plus optional service fields).
_NAABU_LINE = {
    "host": "example.invalid",
    "ip": "93.184.216.34",
    "port": 443,
    "protocol": "tcp",
    "name": "https",
    "product": "nginx",
    "version": "1.24.0",
    "banner": "nginx/1.24.0",
    "cpes": ["cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"],
}


def _fake_naabu_record_argv(tmp_path):
    """Fake naabu that echoes one JSON line then records its argv to a file."""
    argv_file = str(tmp_path / "naabu.argv")
    body = (
        f"echo '{json.dumps(_NAABU_LINE)}'\n"
        f"printf '%s\\n' \"$@\" > {argv_file}\n"
    )
    b = make_fake_binary(tmp_path, "naabu", body)
    return b, argv_file


def test_refuses_out_of_scope(scope, monkeypatch, tmp_path):
    fake = tmp_path / "naabu"
    fake.write_text("#!/usr/bin/env bash\necho '{}'\n")
    fake.chmod(0o755)
    monkeypatch.setenv("DRAG0N_NAABU_BIN", str(fake))
    with pytest.raises(ScopeError):
        naabu.run("https://google.com", scope)


def test_parses_jsonl_into_findings(scope, monkeypatch, tmp_path):
    monkeypatch.setenv("DRAG0N_NAABU_BIN", _fake_naabu_record_argv(tmp_path)[0])
    findings = naabu.run("https://example.invalid", scope)
    assert len(findings) == 1

    f = findings[0]
    assert f.title == "Open port 443/tcp on example.invalid"
    assert f.target == "https://example.invalid"
    assert f.source_tool == "naabu"
    assert f.severity == "informational"
    assert f.confidence == 0.85
    assert f.status == "candidate"

    e = f.evidence
    assert e["type"] == "port"
    assert e["host"] == "example.invalid"
    assert e["ip"] == "93.184.216.34"
    assert e["port"] == 443
    assert e["protocol"] == "tcp"
    assert e["service_name"] == "https"
    assert e["service_product"] == "nginx"
    assert e["service_version"] == "1.24.0"
    assert e["service_banner"] == "nginx/1.24.0"
    assert e["cpes"] == ["cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"]
    assert "443/tcp" in f.description


def test_parses_bare_ip_without_host(scope, monkeypatch, tmp_path):
    """Bare-IP targets may not carry a ``host`` key; fall back to ip/target."""
    line = dict(_NAABU_LINE)
    line.pop("host", None)
    line.pop("ip", None)   # no host, no ip -> fall back to target
    monkeypatch.setenv(
        "DRAG0N_NAABU_BIN",
        make_fake_binary(tmp_path, "naabu", f"echo '{json.dumps(line)}'\n"),
    )
    findings = naabu.run("127.0.0.1", scope)
    assert len(findings) == 1
    assert findings[0].title == "Open port 443/tcp on 127.0.0.1"
    assert findings[0].evidence.get("ip") is None


def test_skips_non_dict_lines(scope, monkeypatch, tmp_path):
    """Non-dict JSON values in the JSONL stream are skipped."""
    lines = [
        json.dumps(_NAABU_LINE),
        "this is not json",
        "42",                          # valid JSON but not a dict
        json.dumps(_NAABU_LINE),
    ]
    # Use printf to emit real newlines; escape single quotes for bash.
    quoted = " ".join("'" + l.replace("'", "'\\''") + "'" for l in lines)
    body = f"printf '%s\\n' {quoted}\n"
    monkeypatch.setenv("DRAG0N_NAABU_BIN", make_fake_binary(tmp_path, "naabu", body))
    findings = naabu.run("https://example.invalid", scope)
    assert len(findings) == 2


def test_skips_gracefully_when_binary_absent(scope, monkeypatch, tmp_path):
    """Guaranteed-nonexistent binary path -> empty findings, no crash."""
    missing = str(tmp_path / "definitely-not-naabu")
    monkeypatch.setenv("DRAG0N_NAABU_BIN", missing)
    findings = naabu.run("https://example.invalid", scope)
    assert findings == []


def test_nonzero_exit_with_no_output_raises(scope, monkeypatch, tmp_path):
    """Non-zero exit with nothing parsed raises RuntimeError (not silent 0 findings)."""
    failing = tmp_path / "naabu-fail"
    failing.write_text("#!/usr/bin/env bash\nexit 1\n")
    failing.chmod(0o755)
    monkeypatch.setenv("DRAG0N_NAABU_BIN", str(failing))

    with pytest.raises(RuntimeError) as excinfo:
        naabu.run("https://example.invalid", scope)
    assert "exit 1" in str(excinfo.value)


def test_nonzero_exit_but_parsed_output_does_not_raise(scope, monkeypatch, tmp_path):
    """Non-zero exit with parseable output returns findings."""
    noisy = tmp_path / "naabu-noisy"
    noisy.write_text(
        "#!/usr/bin/env bash\n"
        f"echo '{json.dumps(_NAABU_LINE)}'\n"
        "exit 1\n"
    )
    noisy.chmod(0o755)
    monkeypatch.setenv("DRAG0N_NAABU_BIN", str(noisy))

    findings = naabu.run("https://example.invalid", scope)
    assert len(findings) == 1


# ---------------------------------------------------------------------------
# Command-line flag assertions (review fix #4)
# ---------------------------------------------------------------------------

def _read_argv_file(argv_file):
    with open(argv_file) as fh:
        return fh.read().splitlines()


def test_command_line_flags(scope, monkeypatch, tmp_path):
    """naabu is invoked with -s c -Pn -top-ports 100 (no -nC, no -timeout)."""
    bin_path, argv_file = _fake_naabu_record_argv(tmp_path)
    monkeypatch.setenv("DRAG0N_NAABU_BIN", bin_path)

    naabu.run("https://example.invalid", scope)

    argv = _read_argv_file(argv_file)
    assert "-s" in argv and "c" in argv
    assert "-Pn" in argv
    assert "-top-ports" in argv and "100" in argv
    assert "-nC" not in argv, argv
    assert "-timeout" not in argv
    # -host receives the normalized hostname, not the full URL.
    assert "-host" in argv
    host_idx = argv.index("-host")
    assert argv[host_idx + 1] == "example.invalid", argv


def test_command_line_rate_limit(scope, monkeypatch, tmp_path):
    """When scope sets rate_limit_per_host, -rate <n> is passed."""
    bin_path, argv_file = _fake_naabu_record_argv(tmp_path)
    monkeypatch.setenv("DRAG0N_NAABU_BIN", bin_path)

    # scope fixture has rate_limit_per_host: 5
    naabu.run("https://example.invalid", scope)

    argv = _read_argv_file(argv_file)
    assert "-rate" in argv and "5" in argv


def test_command_line_normalizes_host_for_url(scope, monkeypatch, tmp_path):
    """-host receives the bare hostname even when target is a URL with path/port."""
    bin_path, argv_file = _fake_naabu_record_argv(tmp_path)
    monkeypatch.setenv("DRAG0N_NAABU_BIN", bin_path)

    naabu.run("https://example.invalid:8443/some/path", scope)

    argv = _read_argv_file(argv_file)
    host_idx = argv.index("-host")
    assert argv[host_idx + 1] == "example.invalid", argv


# ---------------------------------------------------------------------------
# Service parsing: nested-dict and string shapes (review fix #3)
# ---------------------------------------------------------------------------

def test_parses_nested_service_dict(scope, monkeypatch, tmp_path):
    """Service info nested under ``service`` as a dict."""
    line = {
        "host": "example.invalid",
        "port": 8080,
        "protocol": "tcp",
        "service": {
            "name": "http",
            "product": "Apache httpd",
            "version": "2.4.51",
            "extra_info": "unix",
            "cpe": "cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*",
        },
    }
    monkeypatch.setenv(
        "DRAG0N_NAABU_BIN",
        make_fake_binary(tmp_path, "naabu", f"echo '{json.dumps(line)}'\n"),
    )
    findings = naabu.run("https://example.invalid", scope)
    assert len(findings) == 1
    e = findings[0].evidence
    assert e["service_name"] == "http"
    assert e["service_product"] == "Apache httpd"
    assert e["service_version"] == "2.4.51"
    assert e["service_banner"] == "unix"
    assert e["cpes"] == ["cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*"]


def test_parses_string_service(scope, monkeypatch, tmp_path):
    """Service info as a plain string (e.g. "https")."""
    line = {
        "host": "example.invalid",
        "port": 443,
        "protocol": "tcp",
        "service": "https",
    }
    monkeypatch.setenv(
        "DRAG0N_NAABU_BIN",
        make_fake_binary(tmp_path, "naabu", f"echo '{json.dumps(line)}'\n"),
    )
    findings = naabu.run("https://example.invalid", scope)
    assert len(findings) == 1
    e = findings[0].evidence
    assert e["service_name"] == "https"
    assert e.get("service_product") is None
    assert e.get("service_version") is None
