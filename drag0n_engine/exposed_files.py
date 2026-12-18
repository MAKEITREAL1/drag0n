"""Exposed-file prober — the classic "oops, that's on the web root" findings.

A surprising number of real breaches start with a file that was never meant to be
served: a `.git/` directory that lets an attacker reconstruct the source, a `.env`
full of live credentials, a database backup, a leaked private key. This probes a
small, curated list of those paths against the hosts drag0n already found live —
through the SAME scope-enforcing proxy, so it can never touch an out-of-scope
host — and reports only the ones that are genuinely exposed.

"Genuinely exposed" is the whole point: a path is a finding ONLY when the response
is a success AND its body matches a distinctive content signature for that file
(a `.git/config` must contain `repositoryformatversion`, a `.env` must carry real
`KEY=value` lines, and so on). A bare `200` — the soft-404 that many sites return
for everything — never counts. When the hit can be anchored to the scope proxy's
audit log, it is promoted to `validated` with the response as proof; otherwise it
stays `candidate` (observed, not proof-anchored). It never guesses, never brute-
forces, and probes a fixed short list once per host.
"""

from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlsplit, urlunsplit

from .findings import Finding
from .proxy_preflight import require_proxy

_MAX_BODY = 131072


@dataclass(frozen=True)
class _Probe:
    path: str
    severity: str
    rx: "re.Pattern"
    min_count: int          # how many signature matches the body needs
    label: str
    remediation: str


_SECRET_REM = ("Remove this from the web root (or deny access to it), and treat "
               "any credential it exposed as compromised — rotate it now.")
_HARDEN_REM = ("Remove this from the web root or restrict access to it; it should "
               "not be reachable by an anonymous visitor.")

# Curated, high-signal paths only. Each signature is distinctive enough that an
# ordinary HTML error page cannot match it (soft-404 safe).
_PROBES = [
    _Probe("/.git/config", "high", re.compile(r"repositoryformatversion", re.I), 1,
           "Exposed .git repository config", _SECRET_REM),
    _Probe("/.git/HEAD", "high", re.compile(r"^ref:\s*refs/", re.I | re.M), 1,
           "Exposed .git repository (HEAD)", _SECRET_REM),
    _Probe("/.env", "high", re.compile(r"^[A-Z][A-Z0-9_]*=", re.M), 2,
           "Exposed .env environment file", _SECRET_REM),
    _Probe("/.env.local", "high", re.compile(r"^[A-Z][A-Z0-9_]*=", re.M), 2,
           "Exposed .env.local environment file", _SECRET_REM),
    _Probe("/.aws/credentials", "high", re.compile(r"aws_access_key_id", re.I), 1,
           "Exposed AWS credentials file", _SECRET_REM),
    _Probe("/.ssh/id_rsa", "high", re.compile(r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----"), 1,
           "Exposed SSH private key", _SECRET_REM),
    _Probe("/backup.sql", "high", re.compile(r"-- MySQL dump|CREATE TABLE|INSERT INTO ", re.I), 1,
           "Exposed SQL database backup", _SECRET_REM),
    _Probe("/wp-config.php.bak", "high", re.compile(r"DB_PASSWORD|DB_NAME", re.I), 1,
           "Exposed WordPress config backup", _SECRET_REM),
    _Probe("/config.php.bak", "high", re.compile(r"DB_PASSWORD|mysqli?_connect|define\(\s*['\"](?:DB_|DATABASE)", re.I), 1,
           "Exposed PHP config backup", _SECRET_REM),
    _Probe("/server-status", "medium", re.compile(r"Apache Server Status", re.I), 1,
           "Exposed Apache server-status", _HARDEN_REM),
    _Probe("/phpinfo.php", "medium", re.compile(r"phpinfo\(\)|<title>PHP ", re.I), 1,
           "Exposed phpinfo() page", _HARDEN_REM),
]


def _fetch(url: str, *, timeout: float = 10.0):
    """ONE scope-proxied GET. Returns (status_code, body) — body on error
    responses too — or (None, None) when there is no proxy / the fetch fails.
    Never raises; the proxy enforces scope before the request leaves."""
    proxy = os.getenv("DRAG0N_HTTP_PROXY")
    if not proxy:
        return (None, None)
    try:
        require_proxy(proxy)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "drag0n/0.0"})
        with opener.open(req, timeout=timeout) as resp:
            return (getattr(resp, "status", None) or resp.getcode(),
                    resp.read(_MAX_BODY).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            return (e.code, e.read(_MAX_BODY).decode("utf-8", "replace"))
        except Exception:
            return (e.code, None)
    except Exception:
        return (None, None)


def _live_bases(findings: list) -> list:
    """Unique scheme://host[:port] bases from the live hosts httpx found."""
    bases: list = []
    for f in findings:
        if getattr(f, "source_tool", None) != "httpx":
            continue
        url = (f.evidence or {}).get("url")
        if not url:
            continue
        parts = urlsplit(url)
        if not parts.scheme or not parts.netloc:
            continue
        base = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        if base not in bases:
            bases.append(base)
    return bases


def _matches(body: str, p: _Probe) -> bool:
    if not body:
        return False
    found = p.rx.findall(body)
    return len(found) >= p.min_count


def probe(findings: list, scope, *, run_dir=None,
          fetch: Optional[Callable[[str], tuple]] = None,
          on_event: Optional[Callable[[str], None]] = None,
          probes: Optional[list] = None) -> list:
    """Probe the curated sensitive paths against each live host and return the
    findings for the ones genuinely exposed (success + content-signature match).

    A hit anchored to the scope proxy's audit log becomes `validated` (with the
    response as proof); otherwise `candidate`. Call with the scope proxy UP.
    """
    log = on_event or (lambda _m: None)
    do_fetch = fetch or _fetch
    probe_list = probes if probes is not None else _PROBES
    out: list = []

    for base in _live_bases(findings):
        host = urlsplit(base).netloc.split(":")[0]
        eids_cache = None
        for p in probe_list:
            url = base + p.path
            try:
                status, body = do_fetch(url)
            except Exception as exc:                      # a probe failing is an abstain
                log(f"exposed-files: {p.path} on {host} — could not fetch ({exc})")
                continue
            if status not in (200, 206) or not _matches(body or "", p):
                continue                                  # not exposed (soft-404 safe)

            if eids_cache is None:
                eids_cache = []
                if run_dir:
                    try:
                        from .ledger import evidence_ids_for_host
                        eids_cache = list(evidence_ids_for_host(run_dir, host, decision="allow"))
                    except Exception:
                        eids_cache = []
            validated = bool(eids_cache)
            excerpt = (body or "")[:300]
            evidence = {
                "type": "exposed-file",
                "host": host,
                "url": url,
                "path": p.path,
                "status_code": status,
                "response_excerpt": excerpt,
            }
            if validated:
                evidence["poc"] = (f"GET {url} -> HTTP {status}; body matches the "
                                   f"{p.label} content signature (scope-enforced, proxied).")
                evidence["evidence_ids"] = eids_cache
            out.append(Finding(
                title=f"{p.label} on {host}",
                target=url,
                source_tool="exposed-files",
                evidence=evidence,
                severity=p.severity,
                confidence=0.9,
                status="validated" if validated else "candidate",
                remediation=p.remediation,
                description=(
                    f"{p.label}: {url} returned HTTP {status} and its body matches the "
                    f"expected content signature, so the file is genuinely served to "
                    f"anonymous visitors (not a soft-404). "
                    + ("Confirmed with a scope-proxied request; the response is retained "
                       "as proof." if validated else
                       "Observed via a scope-proxied request; could not anchor an audit "
                       "evidence id, so left candidate.")),
            ))
            log(f"exposed-file: {p.path} on {host} (HTTP {status}) — "
                f"{'validated' if validated else 'candidate'}")
    return out
