"""OpenAPI / Swagger surface import (B2.8) — parameter discovery for APIs.

A crawler sees an API's *endpoints* but not its *parameters* (those are supplied
at runtime). But any OpenAPI/Swagger-described API — every FastAPI app, so YCTP's
backend — publishes a machine-readable spec listing every path, method, and
parameter. Importing it gives the active checks the complete, exact attack surface:
reliable, offline, no browser, no guessing.

Honest + scope-safe: the spec is fetched through the scope-gated sender (one GET,
in scope); a missing/invalid spec is reported as "no spec found", never as an
empty success. Parsing is pure so it is unit-tested without network.
"""
from __future__ import annotations

import json
import re
from typing import Callable, Optional

from ..findings import Finding
from ..adapters.katana import InjectionPoint

# Where OpenAPI/Swagger specs commonly live.
COMMON_SPEC_PATHS = [
    "/openapi.json", "/swagger.json", "/v3/api-docs", "/api-docs",
    "/swagger/v1/swagger.json", "/openapi.yaml",
]

_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}


def _concrete_path(path: str) -> str:
    """Replace OpenAPI path templates ({id}, {user_id}) with a probe value."""
    return re.sub(r"\{[^/}]+\}", "1", path)


def _join(base: str, path: str) -> str:
    return base.rstrip("/") + "/" + path.lstrip("/")


def parse_openapi(spec: dict, base_url: str) -> list[InjectionPoint]:
    """Turn an OpenAPI/Swagger spec into InjectionPoints (pure).

    Query/path/header parameters and JSON requestBody fields all become points
    (query ones get injection-tested; path ones feed IDOR; body ones are tested
    under the state-changing gate). Path templates are made concrete (/users/{id}
    -> /users/1) and the id is also recorded as a path param.
    """
    if not isinstance(spec, dict):
        return []
    paths = spec.get("paths")
    if not isinstance(paths, dict):
        return []

    out: list[InjectionPoint] = []
    seen: set = set()

    def add(method: str, url: str, name: str, loc: str):
        key = (method, url, name, loc)
        if key not in seen:
            seen.add(key)
            out.append(InjectionPoint(method, url, name, loc, source="openapi"))

    for raw_path, item in paths.items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        url = _join(base_url, _concrete_path(raw_path))
        for method, op in item.items():
            if method.lower() not in _METHODS or not isinstance(op, dict):
                continue
            m = method.upper()
            params = list(shared) + (op.get("parameters") or [])
            for prm in params:
                if not isinstance(prm, dict):
                    continue
                name = prm.get("name")
                loc = prm.get("in")
                if name and loc in ("query", "path", "header", "cookie"):
                    add(m, url, str(name), str(loc))
            # JSON requestBody -> body params (top-level schema properties)
            body = op.get("requestBody")
            if isinstance(body, dict):
                content = body.get("content", {})
                if isinstance(content, dict):
                    for ctype, media in content.items():
                        schema = (media or {}).get("schema", {}) if isinstance(media, dict) else {}
                        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
                        if isinstance(props, dict):
                            for pname in props:
                                add(m, url, str(pname), "body")
    return out


def fetch_spec(base_url: str, send: Callable) -> Optional[dict]:
    """Try the common spec paths via the sender; return the first valid JSON spec.

    Only JSON is parsed here (YAML specs are noted but not parsed in v1). A spec
    is 'valid' if it carries an ``openapi``/``swagger`` version and a ``paths`` map.
    """
    for path in COMMON_SPEC_PATHS:
        url = base_url.rstrip("/") + path
        try:
            r = send("GET", url)
        except Exception:
            continue
        if not getattr(r, "ok", False) or r.status != 200 or not r.body:
            continue
        try:
            spec = json.loads(r.body)
        except (ValueError, TypeError):
            continue
        if isinstance(spec, dict) and ("openapi" in spec or "swagger" in spec) \
                and isinstance(spec.get("paths"), dict):
            return spec
    return None


def discover(base_url: str, send: Callable) -> tuple[list[InjectionPoint], Optional[Finding]]:
    """Fetch + parse an API spec. Returns (points, coverage_finding).

    The finding discloses what happened: a spec imported (with counts) or no spec
    found (so the absence is visible, not silent).
    """
    spec = fetch_spec(base_url, send)
    if spec is None:
        return [], Finding(
            title="No OpenAPI/Swagger spec found",
            target=base_url, source_tool="dast",
            evidence={"type": "coverage", "stage": "openapi", "found": False,
                      "tried": COMMON_SPEC_PATHS},
            severity="informational", confidence=0.6, status="candidate",
            description=("No machine-readable API spec was found at the common paths; "
                         "API parameter discovery falls back to the crawler only. "
                         "Not a clean result — the API surface may be undiscovered."),
        )
    points = parse_openapi(spec, base_url)
    params = len({(p.method, p.url, p.param) for p in points if p.param})
    endpoints = len({p.url for p in points})
    title = spec.get("info", {}).get("title", "API") if isinstance(spec.get("info"), dict) else "API"
    return points, Finding(
        title=f"OpenAPI spec imported: {endpoints} endpoint(s), {params} parameter(s)",
        target=base_url, source_tool="dast",
        evidence={"type": "attack-surface", "stage": "openapi", "found": True,
                  "endpoints": endpoints, "parameters": params, "api_title": str(title)},
        severity="informational", confidence=0.9, status="candidate",
        description=(f"Imported the API's own OpenAPI/Swagger spec ('{title}'): {endpoints} "
                     f"endpoint(s), {params} parameter(s) added to the attack surface for testing."),
    )
