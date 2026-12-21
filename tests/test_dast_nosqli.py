"""NoSQL injection detection (B2.19) — error-based, boolean verdict, runner."""

from urllib.parse import parse_qs, urlparse

from drag0n_engine.adapters.katana import InjectionPoint
from drag0n_engine.dast import nosqli
from drag0n_engine.dast.http import Resp


def _id(url):
    return parse_qs(urlparse(url).query).get("id", [""])[0]


def _r(status=200, body=""):
    return Resp(status=status, body=body)


def test_detect_nosql_error_on_signature():
    base = _r(body="<ul><li>item</li></ul>")
    probe = _r(status=500, body="MongoError: unterminated string in $where")
    ok, sig = nosqli.detect_nosql_error(base, probe)
    assert ok and sig


def test_detect_nosql_error_none_when_baseline_also_has_it():
    base = _r(body="MongoError everywhere")
    probe = _r(body="MongoError everywhere")
    assert nosqli.detect_nosql_error(base, probe)[0] is False


def test_boolean_verdict_validated_either_orientation():
    base = _r(body="x" * 100)
    # TRUE diverges, FALSE matches baseline (Mongo || true opens the filter)
    assert nosqli.nosql_boolean_verdict(base, _r(body="y" * 900), _r(body="x" * 100))[0] == "validated"
    # FALSE diverges, TRUE matches baseline (other orientation)
    assert nosqli.nosql_boolean_verdict(base, _r(body="x" * 100), _r(body="y" * 900))[0] == "validated"


def test_boolean_verdict_status_flip_is_not_injection():
    base = _r(200, "x" * 100)
    v, note = nosqli.nosql_boolean_verdict(base, _r(200, "x" * 100), _r(422, "y" * 900))
    assert v == "none" and "status" in note.lower()


def _pt(url="https://ex.invalid/reviews?id=1"):
    return [InjectionPoint("GET", url, "id", "query")]


def test_runner_error_based_validated():
    def fake(method, url, **kw):
        v = _id(url)
        if any(c in v for c in "'\"`") and "||" not in v:
            return Resp(status=500, body="MongoError: SyntaxError unterminated string", url=url)
        return Resp(status=200, body="<ul><li>r</li></ul>", url=url)
    res = nosqli.run_nosqli_checks(_pt(), None, fake)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-nosqli"]
    assert hits and hits[0].status == "validated" and hits[0].cwe == "CWE-943"


def test_runner_boolean_reproduced_is_candidate():
    def fake(method, url, **kw):
        s = _id(url).replace(" ", "").replace("'", "")
        if any(t in s for t in ("||true", "||4==4", "||1==1", "||7==7")):
            return Resp(status=200, body="r" * 900, url=url)      # tautology opened the filter
        return Resp(status=200, body="r" * 50, url=url)           # baseline / false
    res = nosqli.run_nosqli_checks(_pt(), None, fake)
    hits = [f for f in res.findings if f.evidence.get("type") == "dast-nosqli"]
    assert hits and hits[0].status == "candidate"   # reproduced boolean, no error proof


def test_runner_clean_param_no_finding():
    def fake(method, url, **kw):
        return Resp(status=200, body="<ul><li>r</li></ul>", url=url)   # ignores injection
    res = nosqli.run_nosqli_checks(_pt(), None, fake)
    assert not [f for f in res.findings if f.evidence.get("type") == "dast-nosqli"]
