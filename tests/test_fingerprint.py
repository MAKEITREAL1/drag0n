"""Tests for product/version fingerprint extraction (adapters.fingerprint)."""
from drag0n_engine.adapters import fingerprint as fp


def _pv(fps):
    return {(f.product, f.version) for f in fps}


def test_tomcat_error_page_footer():
    # the header-suppressed case: version read from the 403/404 page footer
    out = fp.extract("HTTP Status 403 – Forbidden ... Apache Tomcat/9.0.91")
    assert _pv(out) == {("tomcat", "9.0.91")}
    assert out[0].evidence == "Apache Tomcat/9.0.91"


def test_server_header_apache_not_confused_with_tomcat():
    assert _pv(fp.extract("Server: Apache/2.4.41 (Ubuntu)")) == {("apache", "2.4.41")}
    # "Apache Tomcat/x" must resolve to tomcat only, never a bogus apache match
    assert _pv(fp.extract("Apache Tomcat/9.0.91")) == {("tomcat", "9.0.91")}


def test_colon_separator_from_tech_detect():
    # httpx -td emits "Name:version"
    assert _pv(fp.extract("Apache Tomcat:9.0.91")) == {("tomcat", "9.0.91")}


def test_openssh_banner():
    assert _pv(fp.extract("SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5")) == {("openssh", "8.2p1")}


def test_nginx_and_php_and_jquery():
    assert _pv(fp.extract("nginx/1.18.0")) == {("nginx", "1.18.0")}
    assert _pv(fp.extract("X-Powered-By: PHP/7.4.3")) == {("php", "7.4.3")}
    assert _pv(fp.extract("jQuery v3.5.1")) == {("jquery", "3.5.1")}


def test_multiple_products_in_one_text():
    out = fp.extract("Apache Tomcat/9.0.91 behind nginx/1.18.0 with PHP/8.1.0")
    assert _pv(out) == {("tomcat", "9.0.91"), ("nginx", "1.18.0"), ("php", "8.1.0")}


def test_deduplicates_same_product_version():
    out = fp.extract("nginx/1.18.0", "Server: nginx/1.18.0", "nginx/1.18.0 again")
    assert len(out) == 1


def test_no_version_yields_nothing():
    # a bare product name can't be correlated -> skipped (no fabricated version)
    assert fp.extract("Dovecot ready") == []
    assert fp.extract("Server: cloudflare") == []


def test_extract_from_evidence_dict():
    ev = {"webserver": "Apache/2.4.41", "tech": ["PHP:7.4.3", "jQuery:3.5.1"],
          "title": "Welcome"}
    assert _pv(fp.extract_from_evidence(ev)) == {
        ("apache", "2.4.41"), ("php", "7.4.3"), ("jquery", "3.5.1")}


def test_extract_from_evidence_tolerates_junk():
    assert fp.extract_from_evidence(None) == []
    assert fp.extract_from_evidence({"tech": None, "webserver": 123}) == []
