"""Access-interference detection — the honest counterpart to "why did we find less?"

When a target's WAF or rate-limiter starts returning block/challenge pages
instead of normal content, a scan silently finds *fewer* things — version
headers vanish, hosts look quiet — and a reduced result can be misread as a
cleaner target. That is a honest-coverage hole, the same class as a scanner that
errored. This module classifies a probe response as a block/rate-limit page and
lets the supervisor record which hosts interfered, so the report discloses it.

This does NOT evade anything. drag0n's job when it is blocked is to SAY SO — so
the operator coordinates an allowlist or throttles — never to hide from the
control. Detection is read-only: it only inspects responses already collected.
"""
from __future__ import annotations

from typing import Optional


def classify(evidence: dict) -> Optional[str]:
    """Return a short reason if `evidence` (an httpx finding's evidence) looks
    like a WAF/rate-limit block or challenge, else None. Conservative: only
    well-known, unambiguous signatures trigger, so a normal 403/503 from the app
    itself is not mistaken for interference."""
    if not isinstance(evidence, dict):
        return None
    status = evidence.get("status_code")
    title = (evidence.get("title") or "").lower()

    # HTTP 429 is unambiguous: the server is explicitly rate-limiting.
    if status == 429:
        return "rate-limited (HTTP 429 Too Many Requests)"

    # Wordfence "your access has been limited" lock page (what blocked us at ust).
    if "access to this site has been limited" in title or "wordfence" in title:
        return f"Wordfence rate-limit/block page{_code(status)}"

    # Cloudflare challenge / managed-block interstitials.
    if any(s in title for s in ("attention required", "just a moment",
                                "cloudflare", "checking your browser")):
        return f"Cloudflare challenge/block page{_code(status)}"

    # ModSecurity's default deny is 406 Not Acceptable.
    if status == 406 and "not acceptable" in title:
        return "possible ModSecurity block (HTTP 406 Not Acceptable)"

    # Generic WAF block-page titles.
    if any(s in title for s in ("access denied", "request blocked",
                                "you have been blocked", "ip has been blocked",
                                "request rejected", "blocked by")):
        return f"WAF block page{_code(status)}"

    return None


def _code(status) -> str:
    return f" (HTTP {status})" if status else ""


def detect_blocks(findings) -> dict:
    """Map host -> interference reason, scanning httpx findings only. Keeps the
    first reason seen per host (findings are already severity-ordered)."""
    blocked: dict = {}
    for f in findings:
        if getattr(f, "source_tool", None) != "httpx":
            continue
        ev = getattr(f, "evidence", None) or {}
        # The block page's <title> is the key signal. Some adapter versions
        # surface it only as the finding's display title, not in evidence, so
        # fall back to that — otherwise a Wordfence/Cloudflare lock page (whose
        # status is 503/403, not 429) slips past classify() and a blocked host
        # reads as "clean". (honest-coverage invariant.)
        if not ev.get("title"):
            ft = getattr(f, "title", "") or ""
            if ft and not ft.startswith("Live host:"):
                ev = {**ev, "title": ft}
        reason = classify(ev)
        if not reason:
            continue
        host = ev.get("host") or ev.get("url") or getattr(f, "target", None) or "?"
        blocked.setdefault(str(host), reason)
    return blocked
