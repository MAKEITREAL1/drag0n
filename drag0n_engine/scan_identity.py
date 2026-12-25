"""Identifiable scan traffic — the honest way through an authorized WAF.

When an authorized client's own WAF/rate-limiter blocks the scan (e.g. Wordfence
on uni-a.example), drag0n does NOT evade it. The professional, in-scope answer is
to make drag0n's traffic *more* identifiable, not less, so the client can
allowlist it: a stable User-Agent and/or an engagement header the client adds to
their WAF allow rule (or filters their logs by).

This module turns an operator-supplied User-Agent and header list into the
``-H`` arguments that both httpx and nuclei accept (User-Agent is just the
``User-Agent`` header to both tools). It is opt-in: with nothing supplied it
returns ``[]`` and the tools keep their default behaviour. It adds headers only;
it never rotates, randomizes, or disguises anything, and it cannot bypass a
control — it only labels the traffic so an authorized party may permit it.
"""

from __future__ import annotations

from typing import Iterable, Optional


class HeaderFormatError(ValueError):
    """Raised when a --scan-header value is not 'Name: Value'."""


def _validate_header(h: str) -> str:
    """Return the cleaned 'Name: Value' header, or raise HeaderFormatError.

    Rejects anything without a colon-separated name, and strips CR/LF so a
    header value can't inject extra request lines."""
    if "\n" in h or "\r" in h:
        raise HeaderFormatError(f"header may not contain newlines: {h!r}")
    if ":" not in h:
        raise HeaderFormatError(
            f"header must be 'Name: Value' (got {h!r})")
    name, _, value = h.partition(":")
    name = name.strip()
    value = value.strip()
    if not name:
        raise HeaderFormatError(f"header name is empty in {h!r}")
    return f"{name}: {value}"


def identify_args(user_agent: Optional[str] = None,
                  headers: Optional[Iterable[str]] = None) -> list[str]:
    """Build the ``-H`` argument list that labels drag0n's probes.

    ``user_agent`` becomes ``-H "User-Agent: <ua>"``; each ``headers`` entry is
    validated as 'Name: Value' and added as its own ``-H``. Returns [] when
    nothing is supplied, so callers can unconditionally extend a command. Raises
    HeaderFormatError on a malformed header (fail loud — a silently dropped
    identifying header would defeat the allowlist it was meant to enable)."""
    args: list[str] = []
    if user_agent:
        ua = user_agent.replace("\r", "").replace("\n", "").strip()
        if ua:
            args += ["-H", f"User-Agent: {ua}"]
    for h in (headers or []):
        if h is None or not str(h).strip():
            continue
        args += ["-H", _validate_header(str(h))]
    return args
