"""Crawler + attack-surface map — Phase B2.1 (DAST discovery, no payloads).

This is the FIRST half of drag0n's DAST capability and, by design, the safe half:
it only *discovers* the application's shape — endpoints, parameters, forms — so the
later active checks (B2.2+) have a map to work from. It sends no attack payloads and
changes no state. It is built on projectdiscovery **katana** (consistent with the
httpx/naabu/nuclei toolchain), driven through the scope proxy.

Honest and scope-safe by construction:

  * EVERY discovered URL is run through ``scope.check()``. A crawler naturally
    wanders (off-site links, third-party assets); drag0n keeps ONLY in-scope URLs
    in the attack surface and *counts* the out-of-scope ones it refused to follow.
    The surface never contains a target we weren't authorised to test.
  * Bounded: depth- and endpoint-capped so a large site can't produce an unbounded
    crawl. The caps are disclosed in the coverage finding.
  * Abstain, never "clean": if the crawler is unavailable, errors, or is blocked,
    that is recorded as a disclosure finding ("attack surface NOT mapped — reason"),
    never a silent empty result that could read as "nothing to test".
  * Passive w.r.t. state: discovery uses safe methods only. Form *targets* are
    mapped as injectable points, but submitting them is a later, gated step.

Everything that shells out is injectable (``DRAG0N_KATANA_BIN``) so the unit tests
run with a fake binary and no network.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import parse_qsl, urlparse

from ..findings import Finding
from ..scope import Scope, ScopeError


@dataclass(frozen=True)
class InjectionPoint:
    """One place an active check could later inject into."""
    method: str            # GET / POST / ...
    url: str               # the endpoint (without the injected param's value mattering)
    param: str             # parameter name ("" for a bare path with no params)
    location: str          # query | body | path | header | cookie
    value: str = ""        # the value observed during the crawl (context only)
    source: str = "crawl"  # crawl | form


@dataclass
class CrawlResult:
    endpoints: list[str] = field(default_factory=list)       # in-scope URLs discovered
    points: list[InjectionPoint] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)    # coverage / disclosure
    reached: int = 0                                          # in-scope endpoints kept
    out_of_scope_skipped: int = 0                             # URLs refused by scope
    ok: bool = True                                           # False => crawl did not run cleanly


def _binary() -> str:
    return os.getenv("DRAG0N_KATANA_BIN") or "katana"


def is_available() -> bool:
    return bool(shutil.which(_binary()) or os.getenv("DRAG0N_KATANA_BIN"))


def _proxy_env(scope: Scope, use_proxy: bool) -> dict:
    """Environment for the katana subprocess.

    When use_proxy is True, force katana through the scope proxy (HTTP(S)_PROXY).
    When False (the default crawl mode), katana must run DIRECT — so strip any
    inherited proxy vars, because katana (Go) honors HTTP(S)_PROXY from the
    environment and would otherwise route its concurrent fetches through the
    threaded Python scope proxy, which strangles them and fails outright on
    external HTTPS. Scope is still enforced natively via -fs fqdn + scope.check.
    """
    env = os.environ.copy()
    proxy_keys = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
    if use_proxy:
        proxy = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899")
        for k in proxy_keys:
            env[k] = proxy
        env["NO_PROXY"] = env["no_proxy"] = ""
    else:
        for k in proxy_keys:
            env.pop(k, None)          # ensure a truly direct crawl
        env["NO_PROXY"] = env["no_proxy"] = "*"
    return env


def _host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def points_from(url: str, method: str = "GET", body: str = "",
                source: str = "crawl") -> list[InjectionPoint]:
    """Derive injectable points from one endpoint (pure, testable).

    Query-string params -> location 'query'. A urlencoded body -> 'body'. A URL
    with no params still yields one bare point (the path itself can be the sink
    for traversal/redirect checks). De-duplicated by (method, path, param, loc).
    """
    method = (method or "GET").upper()
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    seen: set = set()
    out: list[InjectionPoint] = []

    def add(p: InjectionPoint):
        k = (p.method, base, p.param, p.location)
        if k not in seen:
            seen.add(k)
            out.append(p)

    q = parse_qsl(parsed.query, keep_blank_values=True)
    for name, val in q:
        add(InjectionPoint(method, url, name, "query", val, source))
    if body:
        for name, val in parse_qsl(body, keep_blank_values=True):
            add(InjectionPoint(method, url, name, "body", val, source))
    if not q and not body:
        add(InjectionPoint(method, base, "", "path", "", source))
    return out


def points_from_seeds(seed_urls, scope, base: str = "") -> tuple:
    """Turn operator-supplied seed URLs into injection points (scope-checked).

    Seeds are endpoints a crawler can't reach — SPA routes, spec-less API paths,
    object-by-id URLs for the IDOR check. This is how a pentester feeds drag0n a
    known endpoint list (a Postman export, the routes they already know) instead of
    relying on crawl recall. Relative seeds ('/rest/basket/1?x=1') are resolved
    against `base` (the target). EVERY seed is run through scope.check — an
    out-of-scope seed is refused and counted, never tested. Returns
    (points, n_in_scope_seeds, n_refused). Pure of any network I/O.
    """
    from urllib.parse import urljoin
    pts: list[InjectionPoint] = []
    seen: set = set()
    in_scope = refused = 0
    for raw in (seed_urls or []):
        u = (raw or "").strip()
        if not u or u.startswith("#"):
            continue
        full = u if u.lower().startswith(("http://", "https://")) else urljoin(base, u)
        ok, _why = scope.check(full)
        if not ok:
            refused += 1
            continue
        in_scope += 1
        for p in points_from(full, source="seed"):
            k = (p.method, p.url, p.param, p.location)
            if k not in seen:
                seen.add(k)
                pts.append(p)
    return pts, in_scope, refused


def _parse_line(obj: dict) -> Optional[tuple[str, str, str, str]]:
    """Normalise one katana JSONL record -> (url, method, body, tag) or None."""
    if not isinstance(obj, dict):
        return None
    req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
    url = req.get("endpoint") or req.get("url") or obj.get("endpoint") or obj.get("url")
    if not url or not isinstance(url, str):
        return None
    method = (req.get("method") or obj.get("method") or "GET")
    body = req.get("body") or ""
    tag = (req.get("tag") or obj.get("tag") or "").lower()
    return url, str(method), str(body), tag


def _build_cmd(target: str, proxy_url: Optional[str], max_depth: int, timeout: int,
               rate: int, headers: Optional[dict], headless: bool,
               js_crawl: bool = True, known_files: bool = True) -> list:
    """Assemble the katana command (pure, so flag choices are unit-tested).

    js_crawl (-jc) parses JavaScript for endpoints WITHOUT a browser — essential
    for SPAs/REST APIs (e.g. Juice Shop), where a plain crawl sees only the shell
    page. known_files (-kf all) pulls robots.txt/sitemap. headless (-headless)
    renders JS routes via Chromium (-no-sandbox for running as root on Kali) —
    heavier, opt-in, finds even more SPA surface.

    Scope on the crawl is enforced NATIVELY with ``-fs fqdn`` (katana stays on the
    target's host and cannot wander off it), plus drag0n's per-URL scope.check
    backstop in crawl(). The crawl runs DIRECT by default (proxy_url None): routing
    katana's concurrent fetches through the threaded Python scope proxy strangles
    the crawl (it drops all but the first request). The high-risk payload traffic
    (active checks) still goes through the scope proxy — only the read-only crawl
    goes direct, and -fs keeps it on-target.
    """
    cmd = [_binary(), "-u", target, "-jsonl", "-silent", "-nc",
           "-d", str(max_depth), "-timeout", str(timeout),
           "-fs", "fqdn"]   # native crawl-scope: never leave the target host
    if proxy_url:
        cmd += ["-proxy", proxy_url]
    if js_crawl:
        cmd += ["-jc"]
    if known_files:
        cmd += ["-kf", "all"]
    if headless:
        cmd += ["-headless", "-no-sandbox"]
    if rate:
        cmd += ["-rl", str(rate)]
    for k, v in (headers or {}).items():
        cmd += ["-H", f"{k}: {v}"]   # authenticated crawl; creds go to katana only
    return cmd


def crawl(target: str, scope: Scope, timeout: int = 600,
          max_depth: int = 3, max_endpoints: int = 500,
          headers: Optional[dict] = None, headless: bool = False,
          use_proxy: bool = False) -> CrawlResult:
    """Crawl `target` and return its in-scope attack surface. No payloads sent.

    Raises ScopeError if the seed target itself is out of scope. A crawler that
    is absent/errors/blocked yields an honest disclosure finding, not an empty
    'clean' result. `headers` (e.g. an auth Cookie/Authorization) make the crawl
    run authenticated — credentials are passed to katana only, never recorded.
    """
    ok, reason = scope.check(target)
    if not ok:
        raise ScopeError(f"katana.crawl refused seed '{target}': {reason}")

    res = CrawlResult()
    if not is_available():
        res.ok = False
        res.findings.append(Finding(
            title="Attack surface NOT mapped — crawler unavailable",
            target=target, source_tool="katana",
            evidence={"type": "coverage", "stage": "crawl", "reason": "katana not installed"},
            severity="informational", confidence=0.9, status="candidate",
            description=("The DAST crawler (katana) is not installed, so the application's "
                         "attack surface was NOT mapped. This is a coverage gap, not a clean "
                         "result — install katana or set DRAG0N_KATANA_BIN to enable B2."),
        ))
        return res

    # Crawl runs DIRECT by default (use_proxy=False): the threaded scope proxy
    # drops katana's concurrent fetches. -fs fqdn + scope.check keep it in bounds.
    proxy_url = os.getenv("DRAG0N_HTTP_PROXY", "http://127.0.0.1:8899") if use_proxy else None
    cmd = _build_cmd(target, proxy_url, max_depth, timeout,
                     scope.limits.rate_limit_per_host, headers, headless)

    def _as_text(v) -> str:
        if isinstance(v, (bytes, bytearray)):
            return v.decode("utf-8", "replace")
        return v or ""

    stdout = ""
    stderr = ""
    returncode: Optional[int] = None
    timed_out = False
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False,
            stdin=subprocess.DEVNULL, env=_proxy_env(scope, use_proxy),
        )
        stdout, stderr, returncode = proc.stdout or "", proc.stderr or "", proc.returncode
    except subprocess.TimeoutExpired as exc:
        # A large site can exceed the crawl budget. katana streams -jsonl line by
        # line, so whatever it emitted before being killed is still a real, usable
        # (partial) surface — salvage it rather than throwing the whole crawl away.
        timed_out = True
        stdout, stderr = _as_text(exc.stdout), _as_text(getattr(exc, "stderr", ""))
    except Exception as exc:
        # Genuine launch failure (binary missing, bad flag, …). Surface the full
        # reason — never truncate the diagnostic down to uselessness.
        res.ok = False
        res.findings.append(Finding(
            title="Attack surface NOT mapped — crawler error",
            target=target, source_tool="katana",
            evidence={"type": "coverage", "stage": "crawl", "reason": str(exc)[:400]},
            severity="informational", confidence=0.9, status="candidate",
            description=(f"The crawler failed to launch: {str(exc)[:300]}. The attack surface "
                         f"was NOT mapped. Treat as a coverage gap, not a clean result."),
        ))
        return res

    seen_urls: set = set()
    capped = False
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        parsed = _parse_line(obj)
        if parsed is None:
            continue
        url, method, body, _tag = parsed

        in_scope, _why = scope.check(url)
        if not in_scope:
            res.out_of_scope_skipped += 1   # refused to follow — disclosed, never tested
            continue
        if url in seen_urls:
            continue
        if len(seen_urls) >= max_endpoints:
            capped = True
            continue
        seen_urls.add(url)
        res.endpoints.append(url)
        for p in points_from(url, method, body):
            if p not in res.points:
                res.points.append(p)

    res.reached = len(res.endpoints)

    if timed_out:
        if res.reached > 0:
            # Partial crawl salvaged — proceed with what we have, but disclose it.
            res.findings.append(Finding(
                title="Crawl timed out — partial surface mapped",
                target=target, source_tool="katana",
                evidence={"type": "coverage", "stage": "crawl",
                          "timeout_s": timeout, "reached": res.reached},
                severity="informational", confidence=0.9, status="candidate",
                description=(f"The crawler exceeded its {timeout}s budget and was stopped after "
                             f"mapping {res.reached} endpoint(s). The surface is PARTIAL — raise "
                             f"--crawl-timeout or lower --depth for full coverage. Not a clean result."),
            ))
            # res.ok stays True: a partial surface is still worth testing.
        else:
            res.ok = False
            res.findings.append(Finding(
                title="Attack surface NOT mapped — crawler timed out",
                target=target, source_tool="katana",
                evidence={"type": "coverage", "stage": "crawl", "timeout_s": timeout},
                severity="informational", confidence=0.9, status="candidate",
                description=(f"The crawler exceeded its {timeout}s budget before mapping anything. "
                             f"Raise --crawl-timeout or lower --depth. Coverage gap, not a clean result."),
            ))
            return res
    elif returncode not in (0, None) and res.reached == 0:
        # A non-zero exit with nothing parsed = the crawl did not really run.
        res.ok = False
        res.findings.append(Finding(
            title="Attack surface NOT mapped — crawler exited with no usable output",
            target=target, source_tool="katana",
            evidence={"type": "coverage", "stage": "crawl",
                      "exit": returncode, "stderr": (stderr or "")[:300]},
            severity="informational", confidence=0.8, status="candidate",
            description=(f"The crawler exited ({returncode}) without usable output; stderr: "
                         f"{(stderr or '')[:200]!r}. The attack surface was NOT mapped. "
                         f"Coverage gap, not a clean result."),
        ))
        return res

    # Coverage inventory — the surface itself, auditable, with what was refused.
    params = sum(1 for p in res.points if p.param)
    note = (f"Mapped {res.reached} in-scope endpoint(s) and {params} injectable "
            f"parameter(s); refused {res.out_of_scope_skipped} out-of-scope URL(s) "
            f"(observed, not followed).")
    if capped:
        note += f" Endpoint cap of {max_endpoints} reached — surface is partial."
    res.findings.append(Finding(
        title=f"Attack surface mapped: {res.reached} endpoint(s), {params} parameter(s)",
        target=target, source_tool="katana",
        evidence={"type": "attack-surface", "endpoints": res.reached,
                  "parameters": params, "out_of_scope_skipped": res.out_of_scope_skipped,
                  "depth": max_depth, "capped": capped},
        severity="informational", confidence=0.9, status="candidate",
        description=note,
    ))
    return res
