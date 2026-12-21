"""Base-image end-of-life / staleness detection (Phase D).

An end-of-life base image gets NO security patches — every future CVE in its OS
packages stays unfixed forever. That's a high-impact, easy-to-miss finding that a
vuln scanner (which only reports *known* CVEs) doesn't call out on its own.

This is a pure, OFFLINE check: a curated EOL table (snapshot below) matched against
the image reference's tag. No network, no external service — fits YCTP's air-gap.
It assesses the image TAG (the common case: an official base used directly, e.g.
``node:14``, ``python:3.6``, ``debian:9``). A custom app image whose tag doesn't name
a known base yields no finding — honest: we can't assess what we can't identify
(deriving the OS from the SBOM is a future enhancement, noted, not faked).

EOL data snapshot: 2026-10 (curated from vendor schedules; approximate to the month).
"""
from __future__ import annotations

import re
from datetime import date
from typing import Optional

from .findings import Finding

# Named releases → numeric version (so `debian:bullseye` maps to debian 11, etc.).
_CODENAMES = {
    "jessie": "8", "stretch": "9", "buster": "10", "bullseye": "11",
    "bookworm": "12", "trixie": "13",
    "trusty": "14.04", "xenial": "16.04", "bionic": "18.04", "focal": "20.04",
    "jammy": "22.04", "noble": "24.04",
}

# image name -> {version-prefix: EOL date}. Match longest version prefix first.
_EOL: dict = {
    "debian": {"8": "2020-06-30", "9": "2022-06-30", "10": "2024-06-30",
               "11": "2026-08-31", "12": "2028-06-30"},
    "ubuntu": {"14.04": "2019-04-30", "16.04": "2021-04-30", "18.04": "2023-05-31",
               "20.04": "2025-05-31", "22.04": "2027-06-30", "24.04": "2029-06-30"},
    "alpine": {"3.12": "2022-05-01", "3.13": "2022-11-01", "3.14": "2023-05-01",
               "3.15": "2023-11-01", "3.16": "2024-05-23", "3.17": "2024-11-22",
               "3.18": "2025-05-09", "3.19": "2025-11-01", "3.20": "2026-04-01",
               "3.21": "2026-11-01"},
    "node": {"12": "2022-04-30", "14": "2023-04-30", "16": "2023-09-11",
             "18": "2025-04-30", "20": "2026-04-30", "22": "2027-04-30"},
    "python": {"3.6": "2021-12-23", "3.7": "2023-06-27", "3.8": "2024-10-07",
               "3.9": "2025-10-31", "3.10": "2026-10-31", "3.11": "2027-10-31",
               "3.12": "2028-10-31"},
    "centos": {"7": "2024-06-30", "8": "2021-12-31"},
}
# aliases: images that share a base's schedule
_ALIASES = {"ubuntu-debootstrap": "ubuntu", "python3": "python", "nodejs": "node"}

_NEAR_EOL_DAYS = 120   # within this many days of EOL → medium (plan the upgrade now)


def _parse_ref(ref: str) -> tuple:
    """(image_name, version) from an image reference, or (name, None). Strips a
    registry/namespace prefix and variant suffixes (-slim, -alpine, …)."""
    ref = ref.strip()
    if ref.startswith("image:"):
        ref = ref[len("image:"):]
    # drop digest
    ref = ref.split("@", 1)[0]
    name_part, _, tag = ref.partition(":")
    name = name_part.rstrip("/").split("/")[-1].lower()
    name = _ALIASES.get(name, name)
    tag = (tag or "latest").lower()
    # codename tag (bullseye-slim → bullseye → 11)
    base_word = re.split(r"[-.]", tag)[0]
    if base_word in _CODENAMES:
        return name, _CODENAMES[base_word]
    # numeric version prefix: 14, 3.8, 20.04 (ignoring -alpine/-slim/rc suffixes)
    m = re.match(r"(\d+(?:\.\d+)?)", tag)
    return name, (m.group(1) if m else None)


def _eol_for(name: str, version: Optional[str]) -> Optional[str]:
    table = _EOL.get(name)
    if not table or not version:
        return None
    if version in table:
        return table[version]
    # fall back to the major (python:3.8.2 → 3.8; ubuntu already major.minor)
    major = version.split(".")[0]
    return table.get(major)


def check(target: str, today: Optional[date] = None) -> Optional[Finding]:
    """Return an EOL/near-EOL finding for an image reference, else None."""
    today = today or date.today()
    name, version = _parse_ref(target)
    eol_str = _eol_for(name, version)
    if not eol_str:
        return None
    try:
        eol = date.fromisoformat(eol_str)
    except ValueError:
        return None
    delta = (eol - today).days
    img = f"{name}:{version}"
    if delta < 0:
        return Finding(
            title=f"End-of-life base image: {img}",
            target=target, source_tool="base-image-eol",
            evidence={"type": "base-image-eol", "image": name, "version": version,
                      "eol_date": eol_str, "days_past_eol": -delta, "status": "eol"},
            cwe="CWE-1104", severity="high", confidence=0.8, status="candidate",
            description=(f"The base image {img} reached end-of-life on {eol_str} "
                         f"({-delta} days ago): it no longer receives security updates, so "
                         f"OS-package CVEs in it will never be patched. (Assessed from the "
                         f"image tag; EOL data snapshot 2026-10.)"),
            remediation=(f"Rebuild on a supported base (a newer {name} release); EOL images "
                         f"accumulate unpatchable vulnerabilities."),
        )
    if delta <= _NEAR_EOL_DAYS:
        return Finding(
            title=f"Base image approaching end-of-life: {img}",
            target=target, source_tool="base-image-eol",
            evidence={"type": "base-image-eol", "image": name, "version": version,
                      "eol_date": eol_str, "days_to_eol": delta, "status": "near-eol"},
            cwe="CWE-1104", severity="medium", confidence=0.8, status="candidate",
            description=(f"The base image {img} reaches end-of-life on {eol_str} "
                         f"(in {delta} days). Plan the upgrade before patches stop."),
            remediation=f"Schedule a move to a newer {name} release before {eol_str}.",
        )
    return None
