"""Tests for the favicon fingerprint matcher — pure, hermetic (injected map)."""

import json

import pytest

from drag0n_engine.adapters import favicon


@pytest.fixture
def sigmap(tmp_path, monkeypatch):
    """Inject a hermetic signature map so tests never depend on the shipped
    (intentionally claim-free) seed. Returns the map path."""
    m = {
        "_about": "test map",
        "116323821": {"name": "AcmePanel", "note": "default admin icon.",
                      "source": "test-fixture"},
        "_example": {"name": "skipme", "note": "x", "source": "x"},
    }
    p = tmp_path / "favsigs.json"
    p.write_text(json.dumps(m), encoding="utf-8")
    monkeypatch.setenv("DRAG0N_FAVICON_SIGS", str(p))
    favicon._load_map.cache_clear()
    yield str(p)
    favicon._load_map.cache_clear()


def test_normalize_hash_variants():
    assert favicon.normalize_hash("116323821") == "116323821"
    assert favicon.normalize_hash(116323821) == "116323821"
    assert favicon.normalize_hash("-247388890") == "-247388890"
    assert favicon.normalize_hash("  42 ") == "42"


def test_normalize_hash_rejects_junk():
    assert favicon.normalize_hash(None) is None
    assert favicon.normalize_hash("") is None
    assert favicon.normalize_hash("   ") is None
    assert favicon.normalize_hash("deadbeef") is None  # not an int → abstain


def test_match_hit(sigmap):
    sig = favicon.match("116323821")
    assert sig is not None
    assert sig.name == "AcmePanel"
    assert sig.source == "test-fixture"
    # int spelling matches the same key
    assert favicon.match(116323821).name == "AcmePanel"


def test_match_miss_is_abstain(sigmap):
    assert favicon.match("999999") is None       # unknown hash
    assert favicon.match("notanint") is None      # unusable
    assert favicon.match(None) is None


def test_underscore_keys_are_not_signatures(sigmap):
    """Documentation keys (_about, _example) must never match live traffic."""
    loaded = favicon._map()
    assert "_about" not in loaded
    assert "_example" not in loaded
    assert set(loaded.keys()) == {"116323821"}


def test_shipped_map_makes_no_unverified_claims(monkeypatch):
    """The seed file ships with zero live-matching signatures on purpose."""
    monkeypatch.delenv("DRAG0N_FAVICON_SIGS", raising=False)
    favicon._load_map.cache_clear()
    assert favicon._map() == {}
    favicon._load_map.cache_clear()
