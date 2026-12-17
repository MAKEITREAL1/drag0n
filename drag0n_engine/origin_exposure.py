"""Origin-exposure detector — does a CDN-fronted target leak its real origin IP?

A host behind a CDN/WAF (Cloudflare) is only protected if the origin server
can't be reached directly. Two honest things this gives an operator:

  1. **CDN-edge labelling.** Ports/TLS observed on a Cloudflare-fronted host
     (53/80/443/8080/8443 …) belong to the CDN edge, NOT the origin — so they
     are not read as origin exposure.
  2. **Exposed-origin finding.** If a non-CDN IP belonging to the target turns
     up in the data drag0n ALREADY collected — an SPF ``ip4:`` entry, an MX
     server, a non-proxied sibling subdomain (``mail.``) — that candidate origin
     lets an attacker bypass the WAF by hitting the IP directly. That is a real,
     reportable finding: firewall the origin to accept only CDN ranges.

This is PASSIVE: it only reads evidence already gathered (DNS/SPF/MX/A-records)
and known CDN ranges. It performs NO CDN-bypass, no internet-wide origin hunting
and no scanning of its own. When a CDN-fronted host leaks no origin, it says so
plainly — "origin not determinable passively; CDN protection appears effective" —
because that is the correct result, not a wall to defeat. Confirming a hidden
origin is a matter of client coordination (an allowlisted path or a provided
origin IP), which stays outside the tool.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Optional

from .findings import Finding

# Cloudflare published ranges (stable; https://www.cloudflare.com/ips/).
_CDN_RANGES = {
    "Cloudflare": [ipaddress.ip_network(c) for c in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )]
}

_SPF_IP = re.compile(r"ip[46]:([0-9A-Fa-f:.]+)(?:/\d+)?")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def classify_ip(ip: str) -> Optional[str]:
    """CDN name if `ip` is in a known CDN range, else None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    for name, nets in _CDN_RANGES.items():
        for net in nets:
            if addr.version == net.version and addr in net:
                return name
    return None


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _text(f) -> str:
    ev = getattr(f, "evidence", None) or {}
    parts = [getattr(f, "title", "") or "", getattr(f, "description", "") or ""]
    for v in ev.values():
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, (list, tuple)):
            parts.extend(str(x) for x in v)
    return "\n".join(parts)


def _host_of(f) -> str:
    ev = getattr(f, "evidence", None) or {}
    return str(ev.get("host") or ev.get("url") or getattr(f, "target", None) or "?")


def detect(findings) -> list:
    resolved: dict = {}          # host -> set(ip)
    cdn_hosts: set = set()
    origin_sources: dict = {}    # ip -> set(source description)

    for f in findings:
        host = _host_of(f)
        ev = getattr(f, "evidence", None) or {}
        tool = getattr(f, "source_tool", None)
        text = _text(f)

        # Resolved IPs: subdomains evidence['ips'] (list) + portscan evidence['ip'].
        ips = list(ev.get("ips") or [])
        if ev.get("ip"):
            ips.append(ev["ip"])
        for ip in ips:
            resolved.setdefault(host, set()).add(str(ip))

        # Cloudflare fronting via httpx server/tech.
        if tool == "httpx":
            srv = (ev.get("webserver") or "").lower()
            tech = " ".join(str(t) for t in (ev.get("tech") or [])).lower()
            if "cloudflare" in srv or "cloudflare" in tech:
                cdn_hosts.add(host)

        # SPF ip4:/ip6: entries — the target's own declared sending infra.
        if "v=spf1" in text:
            for ip in _SPF_IP.findall(text):
                origin_sources.setdefault(ip, set()).add("SPF record")

        # MX / mail records — the additional-section A record is the mail origin.
        tl = (getattr(f, "title", "") or "").lower()
        if "mx record" in tl or "email service" in tl:
            for ip in _IPV4.findall(text):
                origin_sources.setdefault(ip, set()).add("MX / mail record")

    # A host that resolves to any CDN IP is CDN-fronted; a host that resolves only
    # to non-CDN public IPs is itself a directly-reachable origin.
    for host, ips in resolved.items():
        if any(classify_ip(ip) for ip in ips):
            cdn_hosts.add(host)
        for ip in ips:
            if not classify_ip(ip) and _is_public(ip):
                origin_sources.setdefault(ip, set()).add(f"direct A record of {host}")

    if not cdn_hosts:
        return []                # nothing CDN-fronted — origin exposure n/a

    candidates = {ip: srcs for ip, srcs in origin_sources.items()
                  if not classify_ip(ip) and _is_public(ip)}
    cdn_sorted = sorted(cdn_hosts)
    out = []

    if candidates:
        detail = "; ".join(f"{ip} (via {', '.join(sorted(s))})"
                           for ip, s in sorted(candidates.items()))
        out.append(Finding(
            title=f"Exposed origin behind CDN — {len(candidates)} candidate IP(s)",
            target=cdn_sorted[0],
            source_tool="origin-exposure",
            evidence={
                "type": "exposed-origin", "cdn": "Cloudflare",
                "cdn_fronted_hosts": cdn_sorted,
                "candidate_origin_ips": sorted(candidates),
                "provenance": {ip: sorted(s) for ip, s in candidates.items()},
            },
            severity="medium",
            confidence=0.6,
            status="candidate",
            description=(
                f"Host(s) served through Cloudflare: {', '.join(cdn_sorted)}. A candidate "
                f"origin IP was found in the target's OWN public data: {detail}. If this is "
                "the real origin and it accepts traffic directly, an attacker can bypass the "
                "Cloudflare WAF/rate-limiting by connecting to the IP. Confirm by scoping the "
                "IP and testing reachability; remediate by firewalling the origin to accept "
                "only Cloudflare ranges. Found passively — no CDN-bypass or internet-wide "
                "scanning was performed."),
        ))

    verdict = (
        "a candidate origin IP was found in the target's own public data "
        "(see the exposed-origin finding)" if candidates else
        "no origin IP could be determined from passive sources (DNS/SPF/MX); the CDN/WAF "
        "protection appears effective. Confirming a hidden origin would require client "
        "coordination (an allowlisted test path or a provided origin IP) — drag0n does not "
        "perform active CDN-bypass or internet-wide origin hunting")
    out.append(Finding(
        title=f"CDN-fronted hosts (Cloudflare): {len(cdn_sorted)}",
        target=cdn_sorted[0],
        source_tool="origin-exposure",
        evidence={"type": "cdn-fronting", "cdn": "Cloudflare", "hosts": cdn_sorted},
        severity="informational",
        confidence=0.7,
        status="candidate",
        description=(
            f"These host(s) resolve to Cloudflare: {', '.join(cdn_sorted)}. Ports and TLS "
            "observed on them (e.g. 53/80/443/8080/8443) belong to the Cloudflare edge, NOT "
            f"the origin server — do not read them as origin exposure. Origin status: {verdict}."),
    ))
    return out
