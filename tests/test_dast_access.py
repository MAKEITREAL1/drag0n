"""Broken access control / IDOR (B2.4b) — three-way differential, hermetic."""

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import access
from drag0n_engine.dast.http import Resp


# --- pure helpers -----------------------------------------------------------

def test_is_object_ref():
    assert access.is_object_ref("https://h/api/order/100")       # numeric path seg
    assert access.is_object_ref("https://h/p?id=5", "id")        # id-like param
    assert access.is_object_ref("https://h/u?user_id=9")         # id-like in query
    assert not access.is_object_ref("https://h/about")           # no object ref
    assert not access.is_object_ref("https://h/search?q=term", "q")


def test_denied_detection():
    assert access._denied(Resp(status=403, body="forbidden"))
    assert access._denied(Resp(status=302, body=""))
    assert access._denied(Resp(status=200, body="Please log in to continue"))
    assert not access._denied(Resp(status=200, body="here is your order #100"))


def _A(body="private-data" * 50):
    return Resp(status=200, body=body)


def test_classify_validated_clean_triple():
    v, _ = access.classify(_A(), Resp(status=403, body="nope"), _A())
    assert v == "validated"


def test_classify_public_not_flagged():
    # unauth also sees the same resource -> public, NOT idor
    v, _ = access.classify(_A(), _A(), _A())
    assert v == "none"


def test_classify_protected_not_flagged():
    v, _ = access.classify(_A(), Resp(status=403, body="nope"), Resp(status=403, body="nope"))
    assert v == "none"


def test_classify_per_user_not_flagged():
    # B sees its OWN different content -> correctly scoped
    v, _ = access.classify(_A(), Resp(status=403, body="nope"), Resp(status=200, body="B-own" * 50))
    assert v == "none"


def test_classify_candidate_when_unauth_inconclusive():
    v, _ = access.classify(_A(), Resp(ok=False, error="blocked"), _A())
    assert v == "candidate"


# --- runner with three fake senders ----------------------------------------

def _pt(url):
    return [InjectionPoint("GET", url, "", "path")]


def _sender(resp_for):
    def send(method, url, **kw):
        return resp_for(url)
    return send


def test_runner_validated_idor_redacts_body():
    url = "https://example.invalid/api/order/100"
    owner_body = "SECRET ORDER DETAILS " * 40
    send_a = _sender(lambda u: Resp(status=200, body=owner_body, url=u))
    send_u = _sender(lambda u: Resp(status=403, body="forbidden", url=u))
    send_b = _sender(lambda u: Resp(status=200, body=owner_body, url=u))  # B reads A's order

    res = access.run_idor_checks(_pt(url), None, send_a, send_b, send_u)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-idor"]
    assert hits and hits[0].status == "validated" and hits[0].cwe == "CWE-639"
    ev = hits[0].evidence
    assert ev.get("poc") and ev.get("evidence_ids")
    # REDACTION: the leaked body must appear nowhere in the finding
    blob = (str(ev) + hits[0].description + hits[0].title)
    assert "SECRET ORDER DETAILS" not in blob
    assert "redacted" in ev["poc"].lower()


def test_runner_protected_endpoint_no_finding():
    url = "https://example.invalid/api/order/100"
    send_a = _sender(lambda u: Resp(status=200, body="owner", url=u))
    send_u = _sender(lambda u: Resp(status=403, body="forbidden", url=u))
    send_b = _sender(lambda u: Resp(status=403, body="forbidden", url=u))  # B correctly denied
    res = access.run_idor_checks(_pt(url), None, send_a, send_b, send_u)
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-idor"]


def test_runner_public_page_not_flagged():
    url = "https://example.invalid/product/5"
    body = "public product page " * 30
    s = _sender(lambda u: Resp(status=200, body=body, url=u))
    res = access.run_idor_checks(_pt(url), None, s, s, s)  # everyone sees it
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-idor"]


def test_runner_skips_non_object_endpoints():
    url = "https://example.invalid/about"   # not an object ref
    calls = []

    def s(method, u, **kw):
        calls.append(u)
        return Resp(status=200, body="x", url=u)
    res = access.run_idor_checks(_pt(url), None, s, s, s)
    assert calls == []  # never probed
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-idor"]


def test_runner_blocked_owner_is_inconclusive():
    url = "https://example.invalid/api/order/100"
    send_a = _sender(lambda u: Resp(url=u, ok=False, error="blocked"))
    send_u = _sender(lambda u: Resp(status=403, body="x", url=u))
    send_b = _sender(lambda u: Resp(status=200, body="y", url=u))
    res = access.run_idor_checks(_pt(url), None, send_a, send_b, send_u)
    assert res.inconclusive >= 1
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-idor"]
