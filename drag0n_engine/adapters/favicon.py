"""Favicon fingerprinting — a passive, corroboration-only tech hint.

Many stacks serve a recognisable default favicon. The mmh3 (MurmurHash3)
hash of that icon's base64 body is a stable, widely-published fingerprint
(the "Shodan/FOFA favicon hash"). httpx already computes it for us when the
probe is run with ``-favicon``; this module turns that hash into a *candidate*
technology hint by matching it against a locally-curated signature map.

Honesty rules this module obeys:

* A match is a ``candidate`` hint, never a validated verdict. The same favicon
  can be reused, white-labelled, or served by a reverse proxy, so the hint
  always says "corroborate before relying on it".
* A miss is an **abstain**, not a "clean" result. No signature match means the
  hash is simply recorded in the probe evidence and nothing is asserted.
* The signature map ships curated and provenance-tagged. drag0n never invents a
  hash->product mapping it cannot stand behind, because a wrong signature would
  manufacture a false fingerprint — the exact dishonesty this tool exists to
  avoid. Operators extend the map with their own verified signatures.

Pure and offline: it only normalises a hash string and looks it up in a dict.
It never touches the network (httpx did the one favicon GET, through the scope
proxy).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

_SIG_PATH = Path(__file__).with_name("rules") / "favicon-signatures.json"


@dataclass(frozen=True)
class FaviconSignature:
    hash: str          # canonical mmh3 hash (signed 32-bit int, as a string)
    name: str          # human product/tech label
    note: str          # what the match suggests / how to corroborate
    source: str        # provenance of the signature (never "trust me")


def normalize_hash(raw) -> Optional[str]:
    """Return the canonical mmh3 hash string, or None if there is nothing usable.

    httpx emits the favicon hash as a signed 32-bit integer, sometimes as an
    int and sometimes as a string ("-247388890"). We canonicalise to the
    base-10 string of that signed int so map keys and probe output always match
    regardless of spelling. A non-numeric or empty value yields None (abstain).
    """
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    try:
        return str(int(s))
    except (TypeError, ValueError):
        return None


@lru_cache(maxsize=1)
def _load_map(path_key: str) -> dict:
    """Load and cache the signature map from JSON.

    Keys beginning with ``_`` (``_about``, ``_schema``) are documentation and
    are skipped. A malformed or missing file yields an empty map — the feature
    degrades to "record the hash, assert nothing", never to a crash.
    """
    try:
        data = json.loads(Path(path_key).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict = {}
    for k, v in data.items():
        if k.startswith("_") or not isinstance(v, dict):
            continue
        norm = normalize_hash(k)
        if norm is None:
            continue
        out[norm] = {
            "name": str(v.get("name", "")).strip() or "unknown",
            "note": str(v.get("note", "")).strip(),
            "source": str(v.get("source", "")).strip() or "unspecified",
        }
    return out


def _map() -> dict:
    """Resolve the active signature map.

    ``DRAG0N_FAVICON_SIGS`` overrides the shipped file (used by tests to inject a
    hermetic map without depending on the curated seed's exact values).
    """
    override = os.getenv("DRAG0N_FAVICON_SIGS")
    return _load_map(override if override else str(_SIG_PATH))


def match(raw_hash) -> Optional[FaviconSignature]:
    """Match a favicon hash against the signature map.

    Returns a FaviconSignature on a hit, or None on a miss or an unusable hash.
    A miss is an abstain — the caller still records the hash as evidence.
    """
    norm = normalize_hash(raw_hash)
    if norm is None:
        return None
    hit = _map().get(norm)
    if not hit:
        return None
    return FaviconSignature(
        hash=norm, name=hit["name"], note=hit["note"], source=hit["source"]
    )
