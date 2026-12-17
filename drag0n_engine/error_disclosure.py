"""Verbose-error / debug-page disclosure detector — the real finding behind an
"informational 500".

A web framework left in debug mode on an internet-facing host serves full stack
traces: source code, absolute filesystem paths (and the OS user), exact
framework/library versions, internal IDs. httpx sees only the status code and
rates the page 'informational' — the severity lives in the body. This detector
reads the response text drag0n ALREADY captured (titles, and response bodies
from nuclei/banner), recognises a framework debug/stack-trace page, extracts any
disclosed version and leaked paths, and emits a proper information-disclosure
finding. An extracted product/version is placed in the finding's evidence so the
existing version->CVE correlation picks it up automatically, exactly like the
banner probe.

It first inspects evidence already collected (no traffic). When a debug page is
recognised from a title alone (httpx captures no body), it makes ONE bounded,
scope-proxied, audited GET to that in-scope URL to pull the body and extract the
leaked version/paths — the same active-but-bounded pattern as the banner probe,
and only ever to a host already found in scope. Conservative: only distinctive
framework-debug signatures trigger, so an ordinary app 403/500/error page is not
mistaken for a debug disclosure.
"""
from __future__ import annotations

import os
import re
import urllib.error
import urllib.request
from typing import Optional

from .findings import Finding
from .proxy_preflight import require_proxy

_MAX_BODY = 131072

# Distinctive debug / stack-trace signatures. Each maps to a framework label.
# Kept specific so a plain "403 Forbidden" / "500 Internal Server Error" page
# (no trace) never matches.
_SIGNATURES = [
    (re.compile(r"twig\\error", re.I), "twig"),
    (re.compile(r"twig runtime error", re.I), "twig"),
    (re.compile(r"whoops\\|whoops, looks like", re.I), "laravel"),
    (re.compile(r"yii\\base\\|yii framework/|yiisoft/yii2", re.I), "yii"),
    (re.compile(r"symfony\\component\\\w+\\exception", re.I), "symfony"),
    (re.compile(r"you're seeing this error because you have\s+debug\s*=\s*true", re.I), "django"),
    (re.compile(r"traceback \(most recent call last\)", re.I), "python"),
    (re.compile(r"server error in '.*' application.*stack trace", re.I | re.S), "aspnet"),
    (re.compile(r"fatal error:.*?\bon line\b\s*\d+", re.I | re.S), "php"),
    (re.compile(r"/vendor/[\w./-]+\.php(?:\s+(?:on|at)\s+line\s*\d+)", re.I), "php"),
    (re.compile(r"\bstack trace:?\b", re.I), None),   # generic, but distinctive
]

# Version extraction: (product, regex). Product is what correlation/grype keys on.
_VERSIONS = [
    ("yii", re.compile(r"Yii Framework/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("craftcms", re.compile(r"Craft\s*CMS[/ ]v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("symfony", re.compile(r"Symfony[/ ]v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("laravel", re.compile(r"Laravel[/ ]v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("django", re.compile(r"Django[/ ]v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("twig", re.compile(r"Twig[/ ]v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("php", re.compile(r"PHP/(\d+\.\d+(?:\.\d+)?)", re.I)),
]

# Leaked absolute filesystem paths (the username + layout are the real signal).
_PATHS = re.compile(r"(?:/(?:home|var|srv|www|usr|opt)/[\w./@-]+|[A-Za-z]:\\[\w\\./ -]+)")


def classify(text: str) -> Optional[dict]:
    """If `text` looks like a framework debug/stack-trace page, return a dict
    with framework, version, product, paths and the matched signature; else
    None."""
    if not text:
        return None
    framework = None
    matched = None
    for rx, fw in _SIGNATURES:
        if rx.search(text):
            matched = rx.pattern
            framework = fw or framework
            break
    if matched is None:
        return None

    product = version = None
    for prod, rx in _VERSIONS:
        m = rx.search(text)
        if m:
            product, version = prod, m.group(1)
            framework = framework or prod
            break

    paths = []
    for m in _PATHS.finditer(text):
        p = m.group(0)
        if p not in paths:
            paths.append(p)
        if len(paths) >= 5:
            break

    return {"framework": framework, "product": product, "version": version,
            "paths": paths, "signature": matched}


def _evidence_text(finding) -> str:
    """All inspectable text for a finding: title, description and every string
    value in its evidence (nuclei/banner responses live there)."""
    ev = getattr(finding, "evidence", None) or {}
    parts = [getattr(finding, "title", "") or "", getattr(finding, "description", "") or ""]
    for v in ev.values():
        if isinstance(v, str):
            parts.append(v)
    return "\n".join(parts)


def _host_of(finding) -> str:
    ev = getattr(finding, "evidence", None) or {}
    return str(ev.get("host") or ev.get("url") or getattr(finding, "target", None) or "?")


def _fetch_body(url: str, *, timeout: float = 10.0) -> Optional[str]:
    """ONE scope-proxied GET to pull a debug page's body — same bounded,
    audited path the banner probe uses. Returns the body (error bodies too) or
    None if there is no reachable proxy / the fetch fails. Never raises."""
    proxy = os.getenv("DRAG0N_HTTP_PROXY")
    if not proxy:
        return None
    try:
        require_proxy(proxy)
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "drag0n/0.0"})
        with opener.open(req, timeout=timeout) as resp:
            return resp.read(_MAX_BODY).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:      # a debug page IS often a 4xx/5xx
        try:
            return e.read(_MAX_BODY).decode("utf-8", "replace")
        except Exception:
            return None
    except Exception:
        return None


def detect(findings, *, fetch=None, enrich: bool = True) -> list:
    """Return promoted information-disclosure findings — one per host whose
    captured response text looks like a framework debug page. Richer hits (a
    version or leaked paths, i.e. body-confirmed) win over title-only hits."""
    best: dict = {}
    for f in findings:
        if getattr(f, "source_tool", None) == "error-disclosure":
            continue                                   # never re-scan our own output
        info = classify(_evidence_text(f))
        if not info:
            continue
        host = _host_of(f)
        ev = getattr(f, "evidence", None) or {}
        info["_host"] = host
        info["_url"] = ev.get("url") or host
        info["_status"] = ev.get("status_code")
        # Prefer the hit that extracted the most (version/paths = body-confirmed).
        score = (1 if info["version"] else 0) + (1 if info["paths"] else 0)
        prev = best.get(host)
        if prev is None or score > prev[0]:
            best[host] = (score, info)

    out = []
    for host, (score, info) in best.items():
        body_confirmed = bool(info["version"] or info["paths"])
        # Title-only hit: one bounded scope-proxied GET to pull the body, so the
        # leaked version/paths are captured and the version feeds correlation.
        if enrich and not body_confirmed:
            body = fetch(info["_url"]) if fetch is not None else _fetch_body(info["_url"])
            more = classify(body) if body else None
            if more:
                info["version"] = info["version"] or more["version"]
                info["product"] = info["product"] or more["product"]
                info["framework"] = info["framework"] or more["framework"]
                info["paths"] = info["paths"] or more["paths"]
                body_confirmed = bool(info["version"] or info["paths"])
        evidence = {
            "type": "debug-error-disclosure",
            "host": host,
            "url": info["_url"],
            "framework": info["framework"],
            "disclosed_paths": info["paths"],
        }
        if info["_status"] is not None:
            evidence["status_code"] = info["_status"]
        # Feed correlation exactly like the banner probe does.
        if info["product"] and info["version"]:
            evidence["product"] = info["product"]
            evidence["version"] = info["version"]

        fw = info["framework"] or "web framework"
        ver = f" {info['version']}" if info["version"] else ""
        leaked = []
        if info["version"]:
            leaked.append(f"version ({info['product']}{ver})")
        if info["paths"]:
            leaked.append(f"server path(s) e.g. {info['paths'][0]}")
        leaked.append("source and stack trace")
        desc = (
            f"A {fw} debug/stack-trace page is served on {host} — the framework "
            f"appears to be running with debug/development mode enabled on an "
            f"internet-facing host. It discloses: {', '.join(leaked)}. "
            + ("Confirmed from the captured response body."
               if body_confirmed else
               "Detected from the error-page title; the full body was not captured, "
               "so more may be exposed than shown here.")
        )
        out.append(Finding(
            title=f"Verbose error / debug page disclosure on {host}",
            target=host,
            source_tool="error-disclosure",
            evidence=evidence,
            severity="medium",
            confidence=0.8 if body_confirmed else 0.6,
            status="candidate",
            description=desc,
        ))
    return out
