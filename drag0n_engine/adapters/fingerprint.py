"""Extract (product, version) fingerprints from banners, headers and page text.

This is the keystone of automatic version->CVE correlation: a scan collects
text a target already disclosed — a ``Server`` header, an httpx tech-detect
entry, a service banner, or an error-page footer (e.g. Tomcat's 403/404 page
prints ``Apache Tomcat/9.0.91`` even when the ``Server`` header is suppressed) —
and this module pulls out the product and version so cve_match can look up the
known CVEs for it.

Pure and offline: it only runs regexes over strings the caller already has. It
never touches the network. A pattern must capture a version (group 1) to yield
a fingerprint — a bare product name (no version) can't be correlated and is
skipped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Fingerprint:
    product: str      # cve_match product key (e.g. "tomcat")
    version: str      # exact version string (e.g. "9.0.91")
    evidence: str     # the matched substring, for the finding's evidence trail


# (pattern, product). The version is capture group 1. The separator class
# [/: _-] tolerates "Apache Tomcat/9.0.91", "Apache Tomcat:9.0.91",
# "Apache Tomcat 9.0.91", etc. (httpx tech-detect uses "Name:version"; Server
# headers use "Name/version"; error-page footers vary). Longest/most-specific
# products come first so "Apache Tomcat" wins over a bare "Apache".
_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"Apache\s+Tomcat[/:\s]\s*v?(\d+\.\d+\.\d+)", re.I), "tomcat"),
    (re.compile(r"Apache[/:\s]\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "apache"),
    (re.compile(r"nginx[/:\s]\s*v?(\d+\.\d+\.\d+)", re.I), "nginx"),
    (re.compile(r"OpenSSH[/:_\s]\s*v?(\d+\.\d+(?:p\d+)?)", re.I), "openssh"),
    (re.compile(r"Exim[/:\s]\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "exim"),
    (re.compile(r"Postfix[/:\s]\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "postfix"),
    (re.compile(r"Pure-?FTPd[/:\s]\s*v?(\d+\.\d+\.\d+)", re.I), "pure-ftpd"),
    (re.compile(r"vsftpd[/:\s]\s*v?(\d+\.\d+\.\d+)", re.I), "vsftpd"),
    (re.compile(r"ProFTPD[/:\s]\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "proftpd"),
    (re.compile(r"PHP[/:\s]\s*v?(\d+\.\d+\.\d+)", re.I), "php"),
    (re.compile(r"OpenSSL[/:\s]\s*v?(\d+\.\d+\.\d+[a-z]?)", re.I), "openssl"),
    (re.compile(r"Microsoft-IIS[/:\s]\s*v?(\d+\.\d+)", re.I), "iis"),
    (re.compile(r"jQuery(?:\s+JavaScript\s+Library)?[/:\s]\s*v?(\d+\.\d+\.\d+)", re.I), "jquery"),
    (re.compile(r"WordPress[/:\s]\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "wordpress"),
    (re.compile(r"Jenkins[/:\s]\s*v?(\d+\.\d+(?:\.\d+)?)", re.I), "jenkins"),
]


def extract(*texts: str) -> list[Fingerprint]:
    """Pull every (product, version) fingerprint out of the given text(s).

    Accepts any number of strings (header, body, banner, tech entries). Returns
    one Fingerprint per distinct (product, version), in first-seen order, so the
    same product found in several places is reported once.
    """
    seen: set[tuple[str, str]] = set()
    out: list[Fingerprint] = []
    for text in texts:
        if not text:
            continue
        for pat, product in _PATTERNS:
            for m in pat.finditer(text):
                version = (m.group(1) or "").strip()
                if not version:
                    continue
                key = (product, version)
                if key in seen:
                    continue
                seen.add(key)
                out.append(Fingerprint(product=product, version=version,
                                       evidence=m.group(0).strip()))
    return out


def extract_from_evidence(evidence: dict) -> list[Fingerprint]:
    """Convenience: pull fingerprints from an httpx-style finding ``evidence``
    dict — its ``webserver`` (Server header), ``tech`` (tech-detect list) and
    any ``body``/``banner`` text. Safe on partial/missing keys."""
    if not isinstance(evidence, dict):
        return []
    out: list[Fingerprint] = []
    # An explicit, already-parsed (product, version) — e.g. the banner adapter
    # resolved it from an error page — is trusted directly, no re-parsing.
    ep, ev = evidence.get("product"), evidence.get("version")
    if isinstance(ep, str) and isinstance(ev, str) and ep and ev:
        out.append(Fingerprint(product=ep, version=ev,
                               evidence=str(evidence.get("banner") or f"{ep} {ev}")))
    texts: list[str] = []
    for key in ("webserver", "banner", "body", "title"):
        val = evidence.get(key)
        if isinstance(val, str):
            texts.append(val)
    tech = evidence.get("tech")
    if isinstance(tech, list):
        texts.extend(str(t) for t in tech if t)
    seen = {(f.product, f.version) for f in out}
    for f in extract(*texts):
        if (f.product, f.version) not in seen:
            seen.add((f.product, f.version))
            out.append(f)
    return out
