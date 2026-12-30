"""L0 — Scope & Authorization gate.

This is the first thing drag0n runs and the thing that makes it a legitimate
security tool rather than a point-and-shoot weapon. Nothing downstream is
allowed to touch a target that `Scope` has not approved.

Design rules:
  * A valid scope file is REQUIRED. No scope -> no run.
  * `authorized` must be true and `authorized_by` must be set.
  * A target (URL, host, IP, or local path) is only in scope if it matches
    an explicit entry. Default-deny, never default-allow.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml


class ScopeError(Exception):
    """Raised when the scope file is missing, malformed, or unauthorized."""


def looks_like_path(target: str) -> bool:
    """True if `target` should be treated as a filesystem path, not a host.

    Deliberately conservative: a bare token like ``localhost`` or ``example.invalid`` is
    ALWAYS a host, even if a same-named file happens to sit in the CWD. We only
    consult the filesystem for tokens that already look path-shaped (contain a
    separator). ``image:`` targets are never paths. This is the single source of
    truth used by both the scope gate and the supervisor, so the two can never
    disagree about a target's kind.
    """
    if target.startswith(("http://", "https://", "image:")):
        return False
    if target in (".", "..") or target.startswith(("/", "./", "../", "~")):
        return True
    if "/" in target or "\\" in target:
        return Path(target).exists()
    return False


def _parse_image_ref(ref: str) -> tuple:
    """Split an image ref into (repo, tag).

    - A tag is the part after the last ':' only if that ':' comes after the
      last '/' (so "registry.local:5000/example/lab:1.0" has repo
      "registry.local:5000/example/lab" and tag "1.0").
    - Digests: "repo@sha256:..." -> (repo, "@sha256:..."); the digest acts as
      the tag.
    - No tag means ":latest".
    """
    ref = ref.strip()
    if not ref:
        return None, None
    if "@" in ref:
        repo, digest = ref.rsplit("@", 1)
        return repo, digest  # digest acts as the "tag"
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        return ref[:last_colon], ref[last_colon + 1:]
    return ref, "latest"


def _normalize_repo(repo: str) -> str:
    """Normalize Docker Hub names: alpine == library/alpine == docker.io/library/alpine."""
    if repo.startswith("docker.io/"):
        repo = repo[len("docker.io/"):]
    if "/" not in repo:
        repo = "library/" + repo
    return repo


@dataclass
class Limits:
    allow_destructive: bool = False
    spend_cap_usd: float = 10.0
    rate_limit_per_host: int = 5
    grype_max_db_age_days: int = 5


@dataclass
class ExploitationConfig:
    """Phase 5a safety rails for ACTIVE exploitation.

    Every default is off/conservative. These are deliberately separate from the
    engagement-level ``authorized_by``: acknowledging a passive scan is NOT the
    same thing as authorizing attacks that send data to a target.
    """

    allow_exploitation: bool = False
    authorized_by: str = ""
    authorized_date: str = ""
    allow_state_changing: bool = False
    approved_state_changing_actions: list[str] = field(default_factory=list)
    max_requests: int = 500
    max_duration_seconds: int = 600
    max_turns: int = 20
    spend_cap_usd: float = 10.0


@dataclass
class Scope:
    engagement: str
    authorized_by: str
    domains: list[str] = field(default_factory=list)
    allow_subdomains: bool = True
    ip_ranges: list[str] = field(default_factory=list)
    repo_paths: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    limits: Limits = field(default_factory=Limits)
    exploitation: ExploitationConfig = field(default_factory=ExploitationConfig)
    source_file: str = ""

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, path: str | os.PathLike = "scope.yaml") -> "Scope":
        p = Path(path)
        if not p.exists():
            raise ScopeError(
                f"No scope file at '{p}'. Copy scope.example.yaml to scope.yaml, "
                f"edit it, and set authorized: true."
            )
        
        # Detect format: JSON (runner's scope.json) or YAML (drag0n's scope.yaml)
        is_json = p.suffix == ".json"
        try:
            if is_json:
                data = json.loads(p.read_text())
            else:
                data = yaml.safe_load(p.read_text()) or {}
        except (yaml.YAMLError, json.JSONDecodeError) as e:  # pragma: no cover - defensive
            raise ScopeError(f"Could not parse {p}: {e}") from e

        # Convert runner's scope.json format to drag0n's internal format
        if is_json:
            data = cls._convert_runner_scope(data)

        if not data.get("authorized", False):
            raise ScopeError(
                f"{p} has authorized: false. drag0n will not run until you confirm "
                f"you are authorized to test these targets (set authorized: true)."
            )
        authorized_by = (data.get("authorized_by") or "").strip()
        if not authorized_by:
            raise ScopeError(
                f"{p} is missing authorized_by. Put the name of the person taking "
                f"responsibility for this engagement."
            )

        targets = data.get("targets", {}) or {}
        lim = data.get("limits", {}) or {}
        exp = data.get("exploitation", {}) or {}
        return cls(
            engagement=data.get("engagement", "unnamed engagement"),
            authorized_by=authorized_by,
            domains=[d.lower() for d in targets.get("domains", [])],
            allow_subdomains=bool(targets.get("allow_subdomains", True)),
            ip_ranges=list(targets.get("ip_ranges", [])),
            images=list(targets.get("images", [])),
            repo_paths=list(targets.get("repo_paths", [])),
            out_of_scope=[d.lower() for d in targets.get("out_of_scope", [])],
            limits=Limits(
                allow_destructive=bool(lim.get("allow_destructive", False)),
                spend_cap_usd=float(lim.get("spend_cap_usd", 10.0)),
                rate_limit_per_host=int(lim.get("rate_limit_per_host", 5)),
                grype_max_db_age_days=int(lim.get("grype_max_db_age_days", 5)),
            ),
            exploitation=ExploitationConfig(
                allow_exploitation=bool(exp.get("allow_exploitation", False)),
                authorized_by=str(exp.get("authorized_by") or "").strip(),
                authorized_date=str(exp.get("authorized_date") or "").strip(),
                allow_state_changing=bool(exp.get("allow_state_changing", False)),
                approved_state_changing_actions=[
                    str(a) for a in (exp.get("approved_state_changing_actions") or [])
                ],
                max_requests=int(exp.get("max_requests", 500)),
                max_duration_seconds=int(exp.get("max_duration_seconds", 600)),
                max_turns=int(exp.get("max_turns", 20)),
                spend_cap_usd=float(exp.get("spend_cap_usd", 10.0)),
            ),
            source_file=str(p),
        )

    @classmethod
    def _convert_runner_scope(cls, data: dict) -> dict:
        """Convert runner's scope.json format to drag0n's internal scope.yaml format."""
        # Runner's format has: target, in_scope, out_of_scope, owner_proof, approved, etc.
        # drag0n's format has: engagement, authorized, authorized_by, targets: {domains, repo_paths, images, ip_ranges}
        
        converted = {
            "engagement": data.get("target", "unnamed engagement"),
            "authorized": data.get("approved", False),
            "authorized_by": data.get("approved_by", "") or data.get("owner_proof", ""),
            "authorized_date": data.get("approved_at", ""),
            "targets": {},
            "limits": {},
            "exploitation": {},
        }
        
        # Parse in_scope into domains, ip_ranges, repo_paths
        domains = []
        ip_ranges = []
        repo_paths = list(data.get("repo_paths", []))  # Read repo_paths from top-level
        
        for entry in data.get("in_scope", []):
            entry = entry.strip()
            if not entry:
                continue
            # Check if it's an IP/CIDR
            try:
                import ipaddress
                ipaddress.ip_network(entry, strict=False)
                ip_ranges.append(entry)
            except ValueError:
                # Check if it's a URL (has scheme)
                if "://" in entry:
                    try:
                        host = urlparse(entry).hostname or entry
                        if host:
                            # Check if host is an IP address
                            try:
                                import ipaddress
                                ipaddress.ip_address(host)
                                ip_ranges.append(host)
                            except ValueError:
                                domains.append(host)
                    except Exception:
                        domains.append(entry)
                # Check if it's a filesystem path
                elif entry.startswith(("/", "./", "../", "~")) or entry == "." or os.path.sep in entry:
                    repo_paths.append(entry)
                # Check if it's a wildcard domain pattern
                elif entry.startswith("*."):
                    domains.append(entry)
                # Check if it's a bare host:port (no scheme)
                elif ":" in entry and not entry.startswith("*") and "/" not in entry:
                    # Could be host:port - extract host
                    host = entry.split(":")[0]
                    if host:
                        try:
                            import ipaddress
                            ipaddress.ip_address(host)
                            ip_ranges.append(host)
                        except ValueError:
                            domains.append(host)
                else:
                    # Treat as domain
                    domains.append(entry)
        
        # Also parse out_of_scope - these are blocked by proxy
        # Normalize out_of_scope entries the same way as in_scope
        out_of_scope_normalized = []
        for entry in data.get("out_of_scope", []):
            entry = entry.strip()
            if not entry:
                continue
            # Check if it's a URL (has scheme)
            if "://" in entry:
                try:
                    host = urlparse(entry).hostname or entry
                    if host:
                        out_of_scope_normalized.append(host)
                except Exception:
                    out_of_scope_normalized.append(entry)
            # Check if it's a wildcard domain pattern
            elif entry.startswith("*."):
                out_of_scope_normalized.append(entry)
            # Check if it's a bare host:port (no scheme)
            elif ":" in entry and not entry.startswith("*") and "/" not in entry:
                host = entry.split(":")[0]
                if host:
                    try:
                        import ipaddress
                        ipaddress.ip_address(host)
                        out_of_scope_normalized.append(host)
                    except ValueError:
                        out_of_scope_normalized.append(host)
            else:
                out_of_scope_normalized.append(entry)
        converted["targets"]["out_of_scope"] = out_of_scope_normalized
        
        converted["targets"]["domains"] = domains
        converted["targets"]["ip_ranges"] = ip_ranges
        converted["targets"]["repo_paths"] = repo_paths
        converted["targets"]["images"] = data.get("images", [])
        # Read allow_subdomains from runner's scope (default True if not specified)
        converted["targets"]["allow_subdomains"] = data.get("allow_subdomains", True)
        
        # Limits
        rate_limit = data.get("rate_limit", "2 requests/second")
        converted["limits"]["rate_limit_per_host"] = cls._parse_rate_limit(rate_limit)
        converted["limits"]["spend_cap_usd"] = float(data.get("spend_cap_usd", 10.0))
        converted["limits"]["allow_destructive"] = data.get("allow_destructive", False)
        converted["limits"]["grype_max_db_age_days"] = int(data.get("grype_max_db_age_days", 5))
        
        # Exploitation - read numeric ceilings from runner's scope
        exp = data.get("exploitation", {})
        converted["exploitation"]["allow_exploitation"] = bool(exp.get("allow_exploitation", False))
        converted["exploitation"]["authorized_by"] = str(exp.get("authorized_by", "") or "").strip()
        converted["exploitation"]["authorized_date"] = str(exp.get("authorized_date", "") or "").strip()
        converted["exploitation"]["allow_state_changing"] = bool(exp.get("allow_state_changing", False))
        converted["exploitation"]["approved_state_changing_actions"] = [
            str(a) for a in (exp.get("approved_state_changing_actions") or [])
        ]
        converted["exploitation"]["max_requests"] = int(exp.get("max_requests", 500))
        converted["exploitation"]["max_duration_seconds"] = int(exp.get("max_duration_seconds", 600))
        converted["exploitation"]["max_turns"] = int(exp.get("max_turns", 20))
        converted["exploitation"]["spend_cap_usd"] = float(exp.get("spend_cap_usd", 10.0))
        
        return converted

    @staticmethod
    def _parse_rate_limit(s: str) -> int:
        """Parse rate limit string like '2 requests/second', '10 per minute' to requests per second."""
        try:
            parts = s.strip().split()
            if len(parts) >= 2:
                n = int(parts[0])
                # Handle "2 requests/second" (parts[1]="requests/second") 
                # and "10 per minute" (parts[1]="per", parts[2]="minute")
                if "second" in parts[1]:
                    return n
                if "minute" in parts[1] or (len(parts) > 2 and "minute" in parts[2]):
                    return max(1, n // 60)
                if "hour" in parts[1] or (len(parts) > 2 and "hour" in parts[2]):
                    return max(1, n // 3600)
        except Exception:
            pass
        return 5  # default

    # -------------------------------------------------------------- matching
    def check(self, target: str) -> tuple[bool, str]:
        """Return (in_scope, reason). The single source of truth for 'may I?'."""
        target = target.strip()
        if not target:
            return False, "empty target"

        # Argument-injection hardening (S2): no legitimate host, URL, path, or image
        # ref begins with '-', but an underlying CLI (nuclei/httpx/naabu/katana …)
        # could read such a target as a flag. Refuse it here — the single gate every
        # adapter's target passes through — so it can never reach any argv.
        if target.startswith("-"):
            return False, "target may not begin with '-' (argument-injection guard)"
        if any(ord(c) < 0x20 for c in target):
            return False, "target contains control characters"

        # A filesystem path (white-box scan target)?
        if looks_like_path(target):
            return self._check_path(target)

        # An image target (container image scan)?
        if target.startswith("image:"):
            return self._check_image(target[len("image:") :])

        host = self._extract_host(target)
        if host is None:
            return False, f"could not parse a host or path from '{target}'"

        # Check out_of_scope FIRST (deny list takes precedence)
        if self._is_out_of_scope(host):
            return False, f"host '{host}' in out_of_scope"

        # Is it an IP?
        try:
            ip = ipaddress.ip_address(host)
            return self._check_ip(ip)
        except ValueError:
            return self._check_domain(host)

    def _is_out_of_scope(self, host: str) -> bool:
        """Check if host is in out_of_scope list."""
        host = host.lower()
        for pattern in self.out_of_scope:
            pattern = pattern.lower()
            if pattern == "*":
                return True
            if host == pattern:
                return True
            if pattern.startswith("*.") and host.endswith(pattern[1:]):
                return True
        return False

    def _check_domain(self, host: str) -> tuple[bool, str]:
        host = host.lower()
        for d in self.domains:
            d = d.lower()
            # Handle wildcard patterns like *.example.com
            if d.startswith("*."):
                suffix = d[1:]  # .example.com
                if host == suffix[1:] or host.endswith(suffix):
                    return True, f"matches wildcard domain '{d}'"
            elif host == d:
                return True, f"matches domain '{d}'"
            elif self.allow_subdomains and host.endswith("." + d):
                return True, f"subdomain of '{d}'"
        return False, f"host '{host}' not in scope domains"

    def _check_ip(self, ip) -> tuple[bool, str]:
        for cidr in self.ip_ranges:
            try:
                if ip in ipaddress.ip_network(cidr, strict=False):
                    return True, f"within {cidr}"
            except ValueError:
                continue
        return False, f"IP '{ip}' not in scope ranges"

    def _check_image(self, ref: str) -> tuple[bool, str]:
        """Match an image ref against the scoped ``images`` entries.

        An entry may carry a wildcard tag, e.g. ``example/lab:*`` matches any tag
        of that repo (and any tag of a digest ref of that repo). Otherwise the
        normalized repo and tag must match exactly. Default-deny.
        """
        repo, tag = _parse_image_ref(ref)
        if repo is None:
            return False, "empty image ref"
        repo = _normalize_repo(repo)
        for entry in self.images:
            entry = entry.strip()
            if not entry:
                continue
            erepo, etag = _parse_image_ref(entry)
            if erepo is None:
                continue
            erepo = _normalize_repo(erepo)
            if etag == "*":
                # wildcard tag matches any tag of this repo (incl. digests)
                if erepo == repo:
                    return True, f"image repo matches scoped '{entry}'"
            elif etag == tag:
                if erepo == repo:
                    return True, f"image matches scoped '{entry}'"
        return False, f"image '{ref}' not in scope images"

    def _check_path(self, target: str) -> tuple[bool, str]:
        try:
            t = Path(target).resolve()
        except (OSError, RuntimeError):
            return False, f"could not resolve path '{target}'"
        for rp in self.repo_paths:
            try:
                root = Path(rp).resolve()
            except (OSError, RuntimeError):
                continue
            if t == root or root in t.parents:
                return True, f"within repo path '{rp}'"
        return False, f"path '{target}' not under any scope repo_paths"

    # --------------------------------------------------------------- helpers
    @staticmethod
    def _extract_host(target: str) -> str | None:
        if "://" in target:
            return urlparse(target).hostname
        # bare host or host:port
        return target.split("/")[0].split(":")[0] or None