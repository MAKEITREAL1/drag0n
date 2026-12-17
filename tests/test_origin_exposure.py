"""Origin-exposure detector — passive CDN/origin reasoning, loopback only logic."""
from __future__ import annotations

from drag0n_engine import origin_exposure as oe
from drag0n_engine.findings import Finding


def _sub(host, ips):
    return Finding(title=f"Subdomain in scope: {host}", target=host, source_tool="subdomains",
                   evidence={"type": "subdomain", "host": host, "ips": ips},
                   severity="informational", confidence=0.6, status="candidate",
                   description=f"Resolved in-scope subdomain {host} ({', '.join(ips)})")


def _httpx_cf(host):
    return Finding(title="Home", target=host, source_tool="httpx",
                   evidence={"host": host, "url": f"https://{host}",
                             "webserver": "cloudflare", "tech": ["Cloudflare"]},
                   severity="informational", confidence=0.8, status="candidate",
                   description="httpx probe")


def _spf(domain, spf):
    return Finding(title="SPF Record - Detection", target=domain, source_tool="nuclei",
                   evidence={"host": domain, "response": spf},
                   severity="informational", confidence=0.7, status="candidate",
                   description="SPF")


def test_classify_ip_cloudflare_vs_origin():
    assert oe.classify_ip("104.21.74.205") == "Cloudflare"      # 104.16.0.0/13
    assert oe.classify_ip("172.67.162.220") == "Cloudflare"     # 172.64.0.0/13
    assert oe.classify_ip("2606:4700:3033::6815:4acd") == "Cloudflare"
    assert oe.classify_ip("95.217.88.190") is None              # Hetzner origin
    assert oe.classify_ip("127.0.0.1") is None


def test_exposed_origin_from_spf_and_direct_subdomain():
    # alraziuni shape: www behind Cloudflare, mail direct, SPF leaks the origin.
    findings = [
        _httpx_cf("www.alraziuni.edu.ye"),
        _sub("www.alraziuni.edu.ye", ["104.21.74.205", "172.67.162.220"]),
        _sub("mail.alraziuni.edu.ye", ["95.217.88.190"]),
        _spf("alraziuni.edu.ye",
             "v=spf1 +a +mx +ip4:95.217.88.190 +ip4:95.217.88.177 ~all"),
    ]
    out = oe.detect(findings)
    exposed = [f for f in out if f.evidence["type"] == "exposed-origin"]
    cdn = [f for f in out if f.evidence["type"] == "cdn-fronting"]
    assert len(exposed) == 1 and len(cdn) == 1
    ips = exposed[0].evidence["candidate_origin_ips"]
    assert "95.217.88.190" in ips and "95.217.88.177" in ips
    assert exposed[0].severity == "medium"
    # www is CDN-fronted; mail (direct origin) is not labelled as fronted
    assert "www.alraziuni.edu.ye" in cdn[0].evidence["hosts"]
    assert "mail.alraziuni.edu.ye" not in cdn[0].evidence["hosts"]


def test_hidden_origin_reports_protected_not_a_failure():
    # Fully Cloudflare, no SPF/direct leak -> no exposed-origin, honest verdict.
    findings = [
        _httpx_cf("app.example.com"),
        _sub("app.example.com", ["104.21.1.1", "172.67.1.1"]),
    ]
    out = oe.detect(findings)
    assert not any(f.evidence["type"] == "exposed-origin" for f in out)
    cdn = [f for f in out if f.evidence["type"] == "cdn-fronting"]
    assert len(cdn) == 1 and cdn[0].severity == "informational"
    assert "not be determined" in cdn[0].description or "appears effective" in cdn[0].description


def test_no_cdn_means_no_finding():
    findings = [_sub("host.example.com", ["95.217.88.190"])]
    assert oe.detect(findings) == []


def test_report_renders_origin_exposure_en_and_ar():
    from drag0n_engine.report.model import _model_from_findings
    from drag0n_engine.report import report as report_mod
    findings = oe.detect([
        _httpx_cf("www.alraziuni.edu.ye"),
        _sub("www.alraziuni.edu.ye", ["104.21.74.205"]),
        _spf("alraziuni.edu.ye", "v=spf1 +ip4:95.217.88.190 ~all"),
    ])
    model = _model_from_findings("run-oe", findings, engagement="test",
                                 domains=["alraziuni.edu.ye"], repo_paths=[], images=[],
                                 artifacts_dir="")
    en = report_mod._render(model, "en")
    assert "Exposed origin behind CDN" in en and "95.217.88.190" in en
    ar = report_mod._render(model, "ar")
    assert "خادم الأصل" in ar
