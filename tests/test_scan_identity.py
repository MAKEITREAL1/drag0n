"""Identifiable-access args — label scan traffic so an authorized client can
allowlist drag0n. Opt-in, additive, never evasion."""
from __future__ import annotations

import pytest

from drag0n_engine.scan_identity import identify_args, HeaderFormatError


def test_empty_returns_no_args():
    assert identify_args(None, None) == []
    assert identify_args("", []) == []
    assert identify_args(None, ["", "   "]) == []


def test_user_agent_becomes_header():
    assert identify_args("drag0n/0.3 (ust-2026)") == ["-H", "User-Agent: drag0n/0.3 (ust-2026)"]


def test_headers_validated_and_passed_through():
    args = identify_args(None, ["X-Drag0n-Engagement: ust-2026", "X-Auth-Scan:yes"])
    assert args == ["-H", "X-Drag0n-Engagement: ust-2026", "-H", "X-Auth-Scan: yes"]


def test_ua_and_headers_combine_in_order():
    args = identify_args("scanUA", ["X-A: 1"])
    assert args == ["-H", "User-Agent: scanUA", "-H", "X-A: 1"]


def test_malformed_header_raises():
    with pytest.raises(HeaderFormatError):
        identify_args(None, ["no-colon-here"])
    with pytest.raises(HeaderFormatError):
        identify_args(None, [": empty-name"])


def test_header_injection_newline_rejected():
    with pytest.raises(HeaderFormatError):
        identify_args(None, ["X-Evil: a\r\nX-Smuggled: b"])


def test_user_agent_newlines_stripped():
    # A UA can't smuggle a second header line.
    assert identify_args("a\r\nb") == ["-H", "User-Agent: ab"]
