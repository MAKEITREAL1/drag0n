"""Phase D-2 — SBOM license-risk flagging."""

import json

from drag0n_engine.sbom_license import check, classify_expression


# --- expression evaluation (the precision-critical part) ---------------------

def test_bare_identifiers_map_to_tiers():
    assert classify_expression("AGPL-3.0") == "network"
    assert classify_expression("GPL-2.0") == "strong"
    assert classify_expression("GPL-3.0-only") == "strong"
    assert classify_expression("GPL-2.0-or-later") == "strong"
    assert classify_expression("GPL-2.0+") == "strong"
    assert classify_expression("LGPL-2.1") == "weak"
    assert classify_expression("MPL-2.0") == "weak"
    assert classify_expression("MIT") == "permissive"
    assert classify_expression("Apache-2.0") == "permissive"


def test_or_is_dual_license_pick_least_restrictive():
    # you may elect MIT -> not a copyleft risk
    assert classify_expression("GPL-2.0 OR MIT") == "permissive"
    assert classify_expression("(MIT OR GPL-3.0)") == "permissive"
    assert classify_expression("AGPL-3.0 OR Apache-2.0") == "permissive"


def test_and_takes_most_restrictive():
    assert classify_expression("MIT AND GPL-2.0") == "strong"
    assert classify_expression("Apache-2.0 AND LGPL-2.1") == "weak"


def test_with_linking_exception_relaxes_gpl_to_weak():
    # node:14's libgcc/libstdc++ ship exactly this — must not flood as strong GPL
    assert classify_expression("GPL-3.0 WITH GCC-exception-3.1") == "weak"
    assert classify_expression("GPL-2.0 WITH Classpath-exception-2.0") == "weak"
    # exception without strong copyleft base is unchanged
    assert classify_expression("MIT WITH some-exception") == "permissive"


def test_unknown_expressions():
    assert classify_expression("") == "unknown"
    assert classify_expression("NOASSERTION") == "unknown"
    assert classify_expression("NONE") == "unknown"


def _sbom(components):
    return {"metadata": {"component": {"name": "my-project"}},
            "components": components}


def _lic(id_=None, name=None, expr=None):
    if expr is not None:
        return {"expression": expr}
    obj = {}
    if id_:
        obj["id"] = id_
    if name:
        obj["name"] = name
    return {"license": obj}


# --- check() over a CycloneDX SBOM -------------------------------------------

def test_check_flags_copyleft_and_unknown_not_permissive(tmp_path):
    sbom = _sbom([
        {"name": "aglib", "version": "1.0", "licenses": [_lic(id_="AGPL-3.0")]},
        {"name": "gpllib", "version": "2.0", "licenses": [_lic(id_="GPL-3.0-only")]},
        {"name": "lgpllib", "version": "3.0", "licenses": [_lic(id_="LGPL-2.1")]},
        {"name": "mitlib", "version": "1.2", "licenses": [_lic(id_="MIT")]},
        {"name": "dual", "version": "0.1", "licenses": [_lic(expr="GPL-2.0 OR MIT")]},
        {"name": "gcclib", "version": "8.3", "licenses": [_lic(expr="GPL-3.0 WITH GCC-exception-3.1")]},
        {"name": "mystery", "version": "9.9", "licenses": []},
    ])
    p = tmp_path / "sbom.json"
    p.write_text(json.dumps(sbom))
    findings = check(str(p), "code:.")

    tiers = {f.evidence.get("risk") for f in findings}
    # AGPL -> network, GPL -> strong, LGPL + gcc-exception -> weak, undeclared -> unknown
    assert tiers == {"network", "strong", "weak", "unknown"}

    # MIT and the dual-licensed (electable MIT) produce NO finding
    titles = " ".join(f.title for f in findings)
    assert "mitlib" not in titles
    joined_components = [c for f in findings for c in f.evidence.get("components", [])]
    assert "dual@0.1" not in joined_components  # dual-license is not a risk

    # gcc-exception component is weak, grouped with LGPL under weak tier
    weak = [f for f in findings if f.evidence.get("risk") == "weak"]
    weak_comps = [c for f in weak for c in f.evidence["components"]]
    assert "gcclib@8.3" in weak_comps and "lgpllib@3.0" in weak_comps


def test_all_license_findings_are_informational_not_vulns(tmp_path):
    # honesty guard: never impersonate a security severity, never carry a CWE
    sbom = _sbom([
        {"name": "a", "version": "1", "licenses": [_lic(id_="AGPL-3.0")]},
        {"name": "b", "version": "1", "licenses": []},
    ])
    p = tmp_path / "s.json"
    p.write_text(json.dumps(sbom))
    for f in check(str(p), "image:x"):
        assert f.severity == "informational"
        assert f.source_tool == "sbom-license"
        assert f.cwe is None
        assert f.status == "candidate"


def test_grouping_and_cap(tmp_path):
    comps = [{"name": f"pkg{i}", "version": "1", "licenses": [_lic(id_="GPL-2.0")]}
             for i in range(30)]
    p = tmp_path / "s.json"
    p.write_text(json.dumps(_sbom(comps)))
    findings = check(str(p), "code:.")
    gpl = [f for f in findings if f.evidence.get("risk") == "strong"]
    assert len(gpl) == 1                              # one grouped finding
    assert gpl[0].evidence["component_count"] == 30
    assert len(gpl[0].evidence["components"]) == 20    # capped
    assert gpl[0].evidence["components_truncated"] == 10


def test_missing_or_malformed_sbom_returns_empty(tmp_path):
    assert check(str(tmp_path / "nope.json"), "code:.") == []
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert check(str(bad), "code:.") == []
    notdict = tmp_path / "arr.json"
    notdict.write_text("[]")
    assert check(str(notdict), "code:.") == []


def test_clean_sbom_produces_no_findings(tmp_path):
    sbom = _sbom([
        {"name": "a", "version": "1", "licenses": [_lic(id_="MIT")]},
        {"name": "b", "version": "2", "licenses": [_lic(id_="Apache-2.0")]},
        {"name": "c", "version": "3", "licenses": [_lic(expr="BSD-3-Clause OR MIT")]},
    ])
    p = tmp_path / "s.json"
    p.write_text(json.dumps(sbom))
    assert check(str(p), "code:.") == []
