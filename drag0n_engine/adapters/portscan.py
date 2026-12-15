"""portscan adapter — native TCP connect scan through the scope SOCKS5 proxy.

Why this exists instead of naabu: naabu 2.6.1's ``-proxy`` flag is a no-op for
connect scans — verified live, it makes zero connections to a working SOCKS5
proxy and returns nothing. So drag0n ships its own minimal connect scanner that
speaks SOCKS5 to the SAME scope-enforcing shim the rest of the engine uses
(``tools/socks5_scope_proxy.py`` via ``DRAG0N_SOCKS5_PROXY``).

Properties that matter:
  * Every probe is a SOCKS5 CONNECT to the shim, so scope is checked and the
    decision audited AT THE PROXY — the single enforcement point. Never a bypass.
  * The scanner sends the HOSTNAME (SOCKS5 domain address), so wildcard scope
    (``*.example.com``) matches cleanly and the shim does the DNS resolution.
  * A port is reported OPEN only when the proxy completes the CONNECT (reply
    0x00). A refusal is closed; a proxy/timeout error is 'filtered' (unknown) —
    never silently "closed". Honest coverage: an error is an abstain, not a pass.
  * Pure stdlib. No raw sockets, no external binary, no root.
"""
from __future__ import annotations

import os
import socket
import struct
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Optional
from urllib.parse import urlparse

from ..findings import Finding
from ..proxy_preflight import require_proxy
from ..scope import Scope, ScopeError

# nmap's top ~100 TCP ports — the same coverage naabu's -top-ports 100 gives.
TOP_100_PORTS = [
    7, 20, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
    135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515,
    543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027,
    1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121,
    2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101,
    5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000,
    8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153,
    49154, 49155, 49156, 49157,
]

_SOCKS5 = 0x05
_CONNECT = 0x01


def is_available() -> bool:
    return True


def _normalize_host(target: str) -> str:
    """Bare host for the scan: strip scheme, :port and /path if present."""
    if "://" in target:
        h = urlparse(target).hostname
        if h:
            return h
    return target.split("/")[0].split(":")[0]


def _parse_proxy(url: str) -> tuple[str, int]:
    """Parse socks5://host:port (scheme optional) into (host, port)."""
    netloc = url.split("://", 1)[1] if "://" in url else url
    host, _, port = netloc.rpartition(":")
    return (host or "127.0.0.1"), int(port)


def _resolve_ip(host: str) -> Optional[str]:
    """First A/AAAA address of host, or None if it doesn't resolve. Used only
    to dedupe port scans across vhosts that share one IP."""
    try:
        return socket.getaddrinfo(host, None)[0][4][0]
    except (OSError, IndexError):
        return None


def _default_probe(proxy: tuple[str, int], host: str, port: int,
                   timeout: float) -> str:
    """Probe one host:port through the SOCKS5 proxy. Returns one of
    'open' | 'closed' | 'denied' | 'filtered'."""
    phost, pport = proxy
    s = None
    try:
        s = socket.create_connection((phost, pport), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")                       # greeting: no-auth
        if s.recv(2) != b"\x05\x00":
            return "filtered"
        try:
            hb = host.encode("ascii")                    # hostnames and IPs verbatim
        except UnicodeEncodeError:
            hb = host.encode("idna")                     # IDN -> punycode
        s.sendall(bytes([_SOCKS5, _CONNECT, 0x00, 0x03, len(hb)]) + hb
                  + struct.pack("!H", port))
        hdr = s.recv(4)
        if len(hdr) < 2:
            return "filtered"
        rep = hdr[1]
        if rep == 0x00:
            return "open"
        if rep == 0x02:                                  # not allowed by ruleset
            return "denied"
        if rep in (0x03, 0x04, 0x05):                    # unreachable / refused
            return "closed"
        return "filtered"
    except (socket.timeout, ConnectionError, OSError):
        return "filtered"
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


def run(
    target: str,
    scope: Scope,
    *,
    top_ports: int = 100,
    ports: Optional[list[int]] = None,
    timeout: float = 6.0,
    concurrency: Optional[int] = None,
    probe: Optional[Callable[..., str]] = None,
    seen_ips: Optional[dict] = None,
    artifacts_dir: Optional[str] = None,
    **kwargs,
) -> list[Finding]:
    """Connect-scan `target`'s top ports through the scope SOCKS5 proxy.

    Raises ScopeError if the target is out of scope, and RuntimeError if the
    SOCKS5 proxy is unset or unreachable — a scan that can't enforce scope must
    fail loud, never silently return [].
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"portscan refused '{target}': {reason}")

    host = _normalize_host(target)
    port_list = ports if ports is not None else TOP_100_PORTS[:top_ports]
    use_default = probe is None
    probe = probe or _default_probe

    if use_default:
        # Real scan: the scope SOCKS5 proxy is mandatory and must be reachable —
        # a port scan that can't enforce scope fails loud, never returns [].
        socks5 = os.getenv("DRAG0N_SOCKS5_PROXY")
        if not socks5:
            raise RuntimeError(
                "portscan requires a scope SOCKS5 proxy (DRAG0N_SOCKS5_PROXY). "
                "Run with --proxy auto, or start tools/socks5_scope_proxy.py and set it."
            )
        require_proxy(socks5)                             # fail loud if down
        proxy = _parse_proxy(socks5)
    else:
        # Injected probe (tests): no real proxy needed.
        proxy = _parse_proxy(os.getenv("DRAG0N_SOCKS5_PROXY") or "socks5://127.0.0.1:1")

    # Dedupe by resolved IP: many vhosts share one host, so scanning each name
    # re-scans the same box. On a real scan, resolve this host; if its IP was
    # already scanned this run, disclose the alias (honest — the ports belong to
    # the IP) instead of re-scanning. Only in real scans (tests inject a probe).
    ip = _resolve_ip(host) if seen_ips is not None else None
    if ip is not None and seen_ips is not None:
        prior = seen_ips.get(ip)
        if prior is not None and prior["host"] != host:
            return [Finding(
                title=f"{host} shares IP {ip} with {prior['host']} (same open ports)",
                target=target,
                source_tool="portscan",
                evidence={
                    "type": "host-alias", "host": host, "ip": ip,
                    "same_as": prior["host"], "open_ports": prior["ports"],
                },
                severity="informational",
                confidence=0.9,
                status="candidate",
                description=(f"{host} resolves to {ip}, already port-scanned as "
                             f"{prior['host']}; open ports: {prior['ports'] or 'none'}"),
            )]

    # Keep it gentle: cap in-flight probes near the scope's per-host rate.
    rate = getattr(getattr(scope, "limits", None), "rate_limit_per_host", 0) or 0
    workers = concurrency or max(4, min(40, int(rate) or 40))

    results: dict[int, str] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(probe, proxy, host, p, timeout): p for p in port_list}
        for fut in futs:
            p = futs[fut]
            try:
                results[p] = fut.result()
            except Exception:
                results[p] = "filtered"

    open_ports = [p for p in port_list if results.get(p) == "open"]
    # Record this IP's result so later vhosts sharing it disclose as aliases.
    if ip is not None and seen_ips is not None:
        seen_ips[ip] = {"host": host, "ports": sorted(open_ports)}

    findings: list[Finding] = []
    for port in open_ports:
        evidence = {
            "type": "port",
            "host": host,
            "port": port,
            "protocol": "tcp",
            "state": "open",
            "method": "socks5-connect",
            "via": "scope-proxy",
        }
        if ip is not None:
            evidence["ip"] = ip
        findings.append(Finding(
            title=f"Open port {port}/tcp on {host}",
            target=target,
            source_tool="portscan",
            evidence=evidence,
            severity="informational",
            confidence=0.9,
            status="candidate",
            description=f"connect scan: {port}/tcp open (via scope SOCKS5 proxy)",
        ))
    return findings
