"""Subdomain enumeration adapter (passive, scope-respecting) — L3 / recon.

Expands a web target's apex domain into the in-scope hosts that actually
exist, so RECON probes the box that carries the vulnerability (e.g.
``portal.uni-a.example``) and not only the apex (``uni-a.example``). This is the
other half of the uni-a.example lesson: the apex was mail/DNS, and the Tomcat
lived on a subdomain the scan never visited.

Honest and conservative by construction:

  * A host is reported ONLY if it resolves in DNS AND passes ``scope.check()``.
    No speculative or unresolved names — the probe set never contains a host
    we only guessed at. (no fabricated attack surface.)
  * Candidates come from BOTH offline and online sources:
      - offline: a small built-in common-subdomain wordlist, an optional user
        wordlist file (``--subs-wordlist`` / ``DRAG0N_SUBS_WORDLIST``), and an
        optional local certificate-transparency cache file (one host per line,
        ``--subs-ct-cache`` / ``DRAG0N_SUBS_CT_CACHE``). DNS resolution is
        offline-safe — it is not HTTP to the target.
      - online (ONLY when ``DRAG0N_OFFLINE`` is unset): crt.sh certificate
        transparency, best-effort through the proxy. A network failure
        degrades silently to the offline sources; it never aborts the scan.
  * Discovery sends nothing to the target itself (passive): candidate names
    are resolved against DNS, not probed. httpx/nuclei probe them afterwards.

Everything that touches the network or DNS is injectable, so the unit tests
run with no network and no real resolver.
"""
from __future__ import annotations

import json
import os
import socket
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse

from ..findings import Finding
from ..scope import Scope

# A short, high-signal list of common public-facing hosts. Kept small on
# purpose: this is passive DNS resolution of likely names, not a brute-force
# dictionary attack.
_COMMON = [
    "www", "portal", "mail", "webmail", "remote", "vpn", "api", "dev",
    "staging", "stage", "test", "uat", "admin", "app", "apps", "m", "mobile",
    "secure", "login", "sso", "ns1", "ns2", "mx", "smtp", "imap", "ftp",
    "gateway", "intranet", "extranet", "cloud", "git", "jenkins", "grafana",
    "status", "dashboard", "beta", "demo", "support", "helpdesk", "lms",
    "moodle", "elearning", "student", "students",
]


@dataclass
class SubdomainResult:
    """Outcome of an enumeration pass."""
    hosts: list[str]                                    # resolved, in-scope (incl. apex if it resolves)
    findings: list[Finding]                             # one informational finding per *discovered* host
    sources_used: list[str] = field(default_factory=list)


def _env_offline() -> bool:
    return os.getenv("DRAG0N_OFFLINE", "0") in ("1", "true", "True")


def host_of(target: str) -> str:
    """Extract a bare hostname from a URL / host / host:port string."""
    t = (target or "").strip()
    if "://" in t:
        return urlparse(t).hostname or ""
    return t.split("/")[0].split(":")[0]


def _default_resolver(host: str, timeout: float) -> list[str]:
    """Resolve ``host`` to a sorted list of IPs. [] if it does not resolve."""
    try:
        socket.setdefaulttimeout(timeout)
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, socket.herror, OSError):
        return []
    finally:
        socket.setdefaulttimeout(None)
    return sorted({i[4][0] for i in infos})


def _default_ct_fetcher(apex: str, timeout: float) -> list[str]:
    """Query crt.sh certificate transparency for ``*.apex``. Best-effort.

    Honors HTTP(S)_PROXY via urllib's default handlers. Any failure (blocked,
    timeout, bad JSON) returns [] — the caller falls back to offline sources.
    """
    url = f"https://crt.sh/?q=%25.{apex}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "drag0n/0.2"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace") or "[]")
    except Exception:
        return []
    names: set[str] = set()
    for row in data if isinstance(data, list) else []:
        if not isinstance(row, dict):
            continue
        for key in ("common_name", "name_value"):
            val = row.get(key)
            if not val:
                continue
            for name in str(val).splitlines():
                name = name.strip().lstrip("*.").lower()
                if name.endswith(apex):
                    names.add(name)
    return sorted(names)


def _read_lines(path: str) -> list[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return [ln.strip().lstrip("*.").lower() for ln in fh if ln.strip()]
    except OSError:
        return []


def enumerate(
    apex: str,
    scope: Scope,
    *,
    offline: Optional[bool] = None,
    wordlist: Optional[str] = None,
    ct_cache: Optional[str] = None,
    extra_candidates: Optional[Iterable[str]] = None,
    resolver: Optional[Callable[[str, float], list[str]]] = None,
    ct_fetcher: Optional[Callable[[str, float], list[str]]] = None,
    timeout: float = 5.0,
    on_event: Optional[Callable[[str], None]] = None,
) -> SubdomainResult:
    """Enumerate in-scope, resolvable subdomains of ``apex``.

    ``apex`` may be a bare host or a URL; only its hostname is used. Returns a
    :class:`SubdomainResult`. Never raises for network/DNS problems — it logs
    and degrades. ``resolver`` and ``ct_fetcher`` are injectable for tests.
    """
    apex = host_of(apex).lower().lstrip("*.")
    log = on_event or (lambda _m: None)
    offline = _env_offline() if offline is None else offline
    resolver = resolver or _default_resolver
    ct_fetcher = ct_fetcher or _default_ct_fetcher
    wordlist = wordlist or os.getenv("DRAG0N_SUBS_WORDLIST")
    ct_cache = ct_cache or os.getenv("DRAG0N_SUBS_CT_CACHE")

    if not apex:
        return SubdomainResult(hosts=[], findings=[], sources_used=[])

    # --- gather candidate hostnames (nothing sent to the target) ---
    candidates: dict[str, set[str]] = {}    # host -> every source that proposed it

    def add(host: str, src: str) -> None:
        host = host.strip().lower().lstrip("*.")
        if host:
            candidates.setdefault(host, set()).add(src)

    add(apex, "apex")
    for w in _COMMON:
        add(f"{w}.{apex}", "dns-brute")
    if wordlist:
        for w in _read_lines(wordlist):
            add(w if w.endswith("." + apex) or w == apex else f"{w}.{apex}", "wordlist")
    if ct_cache:
        for h in _read_lines(ct_cache):
            if h == apex or h.endswith("." + apex):
                add(h, "ct-cache")
    for h in (extra_candidates or []):
        h = h.strip().lower().lstrip("*.")
        add(h if h.endswith("." + apex) or h == apex else f"{h}.{apex}", "extra")

    if not offline:
        log(f"subdomains: querying certificate transparency for {apex} ...")
        for name in ct_fetcher(apex, timeout):
            add(name, "ct")

    # --- resolve + scope-filter (only real, in-scope hosts survive) ---
    hosts: list[str] = []
    findings: list[Finding] = []
    used: set[str] = set()
    for host, srcs in candidates.items():
        ips = resolver(host, timeout)
        if not ips:
            continue
        in_scope, reason = scope.check(host)
        if not in_scope:
            continue
        src = ",".join(sorted(s for s in srcs if s != "apex")) or "apex"
        used |= srcs
        hosts.append(host)
        if host != apex:    # apex is already the scan target; don't double-report it
            findings.append(Finding(
                title=f"Subdomain in scope: {host}",
                target=host,
                source_tool="subdomains",
                evidence={"type": "subdomain", "host": host, "ips": ips,
                          "source": src, "scope": reason},
                severity="informational",
                confidence=0.6,
                status="candidate",
                description=(f"Resolved in-scope subdomain {host} ({', '.join(ips)}) "
                             f"discovered via {src}; added to the probe set."),
            ))
    hosts = sorted(set(hosts))
    used -= {"apex"}        # 'apex' is the seed target, not a discovery source
    mode = "offline" if offline else "online+offline"
    log(f"subdomains: {len(hosts)} in-scope host(s) resolved "
        f"[{mode}; sources: {', '.join(sorted(used)) or 'none'}]")
    return SubdomainResult(hosts=hosts, findings=findings, sources_used=sorted(used))


def is_available() -> bool:
    """Passive DNS discovery needs no external binary."""
    return True
