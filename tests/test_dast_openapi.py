"""OpenAPI/Swagger surface import (B2.8) — pure parse + fetch with fake sender."""

import json

from drag0n_engine.dast import openapi
from drag0n_engine.dast.http import Resp


_LOGIN_BODY = {
    "requestBody": {
        "content": {
            "application/json": {
                "schema": {"properties": {"email": {}, "password": {}}}
            }
        }
    }
}

_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "YCTP API"},
    "paths": {
        "/rest/products/search": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
        "/api/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}},
        "/auth/login": {"post": _LOGIN_BODY},
    },
}


def test_parse_query_path_body_params():
    pts = openapi.parse_openapi(_SPEC, "http://127.0.0.1:4444")
    got = {(p.method, p.location, p.param, p.url) for p in pts}
    assert ("GET", "query", "q", "http://127.0.0.1:4444/rest/products/search") in got
    assert ("GET", "path", "id", "http://127.0.0.1:4444/api/users/1") in got   # {id} -> 1
    assert ("POST", "body", "email", "http://127.0.0.1:4444/auth/login") in got
    assert ("POST", "body", "password", "http://127.0.0.1:4444/auth/login") in got
    assert all(p.source == "openapi" for p in pts)


def test_parse_rejects_non_spec():
    assert openapi.parse_openapi({}, "http://h") == []
    assert openapi.parse_openapi({"paths": "nope"}, "http://h") == []
    assert openapi.parse_openapi("notadict", "http://h") == []


def test_concrete_path_substitutes_templates():
    assert openapi._concrete_path("/users/{id}/orders/{order_id}") == "/users/1/orders/1"
    assert openapi._concrete_path("/static") == "/static"


def test_fetch_spec_finds_openapi_json():
    def send(method, url, **kw):
        if url.endswith("/openapi.json"):
            return Resp(status=200, body=json.dumps(_SPEC), url=url)
        return Resp(status=404, body="not found", url=url)
    spec = openapi.fetch_spec("http://127.0.0.1:4444", send)
    assert spec is not None and spec["info"]["title"] == "YCTP API"


def test_fetch_spec_none_when_absent():
    def send(method, url, **kw):
        return Resp(status=404, body="nope", url=url)
    assert openapi.fetch_spec("http://127.0.0.1:4444", send) is None


def test_fetch_spec_ignores_non_spec_json():
    def send(method, url, **kw):
        # a 200 that is JSON but NOT an OpenAPI spec must not be accepted
        return Resp(status=200, body=json.dumps({"hello": "world"}), url=url)
    assert openapi.fetch_spec("http://h", send) is None


def test_discover_reports_import():
    def send(method, url, **kw):
        if url.endswith("/openapi.json"):
            return Resp(status=200, body=json.dumps(_SPEC), url=url)
        return Resp(status=404, body="", url=url)
    pts, finding = openapi.discover("http://127.0.0.1:4444", send)
    assert pts and finding.evidence["found"] is True
    assert finding.evidence["type"] == "attack-surface"
    assert "imported" in finding.title.lower()


def test_discover_reports_absence_honestly():
    def send(method, url, **kw):
        return Resp(status=404, body="", url=url)
    pts, finding = openapi.discover("http://h", send)
    assert pts == []
    assert finding.evidence["found"] is False
    assert "No OpenAPI" in finding.title
    assert "not a clean result" in finding.description.lower()
