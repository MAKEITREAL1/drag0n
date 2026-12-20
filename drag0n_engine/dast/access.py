"""Broken access control — horizontal IDOR/BOLA (B2.4b), three-way differential.

The honesty hazard in IDOR testing is the public page: if you only check "can
another user read this URL?", every genuinely public resource looks like a leak.
drag0n avoids that with a THREE-way check per object-referencing endpoint:

    owner (identity A)   — does A see the resource?        (expect 200)
    unauth (no session)  — is it denied without a login?   (expect 401/403/redirect)
    other user (B)       — does B see A's exact resource?  (the actual test)

A finding is `validated` ONLY when: A sees it, unauthenticated access is denied
(so it IS access-controlled), AND B retrieves the *same* resource as A. That
triple is unambiguous — identity B read another user's protected object. A public
page (unauth also sees it) is never flagged; a correctly-scoped endpoint (B gets a
403, or B gets its OWN different content) is never flagged.

Contract specifics for this check:
* **Redaction.** The proof is another user's private data, so it is NEVER stored.
  Evidence records only the URL, the HTTP statuses, and the body-size match —
  never a byte of the leaked body.
* Read-only GETs; object-id endpoints only (so we don't fuzz non-resources);
  scope-gated via the senders; blocked/errored requests abstain.

Helpers are pure so the logic is tested without network.
"""
from __future__ import annotations

import secrets as _secrets
from typing import Callable
from urllib.parse import parse_qsl, urlparse

from ..findings import Finding
from ..scope import ScopeError
from .active import ActiveResult
from .http import Resp

# Parameter names that typically reference an object by identifier.
_ID_PARAMS = {"id", "uid", "user", "user_id", "userid", "account", "account_id",
              "order", "order_id", "oid", "pid", "product_id", "doc", "document",
              "file", "fid", "record", "rid", "invoice", "ticket"}

_LOGIN_HINTS = ("login", "sign in", "signin", "log in", "authenticate", "unauthorized")


def is_object_ref(url: str, param: str = "") -> bool:
    """True if `url` references a specific object by id — a numeric path segment,
    or an id-like query/param name (optionally with a numeric value). Pure.

    Keeps the IDOR check off non-resource endpoints (``/about``, ``/search?q=x``)
    so we don't manufacture findings on things that aren't per-object at all.
    """
    p = urlparse(url)
    for seg in p.path.split("/"):
        if seg.isdigit():
            return True
    if param and param.lower() in _ID_PARAMS:
        return True
    for k, v in parse_qsl(p.query, keep_blank_values=True):
        if k.lower() in _ID_PARAMS:
            return True
    return False


def _denied(r: Resp) -> bool:
    """A completed response that denies access (auth wall), not a real resource."""
    if r.status in (401, 403):
        return True
    if 300 <= r.status < 400:
        return True
    head = (r.body or "")[:600].lower()
    return any(h in head for h in _LOGIN_HINTS)


def _same(a: Resp, b: Resp, tol: float = 0.02) -> bool:
    """Same status and body length within tolerance — 'the same resource'."""
    if a.status != b.status:
        return False
    la, lb = len(a.body), len(b.body)
    return abs(la - lb) <= max(2, int(tol * max(la, lb)))


def classify(owner: Resp, unauth: Resp, other: Resp) -> tuple[str, str]:
    """Three-way IDOR verdict (pure). Returns (verdict, note).

    validated — owner 200, unauth denied, other == owner (B read A's protected
      object). candidate — owner 200, other == owner, but the unauth probe didn't
      complete, so 'access-controlled' is unconfirmed. none — public (unauth sees
      it too), correctly protected (other denied), or per-user (other differs).
    """
    if owner.status != 200:
        return "none", ""                       # A doesn't own/see it; nothing to leak
    other_sees_owner = (other.status == 200 and not _denied(other) and _same(other, owner))
    if not other_sees_owner:
        return "none", ""                       # B denied, or B sees its own content
    if unauth.ok and _denied(unauth):
        return ("validated",
                "another user's session retrieved the owner's protected resource "
                "(unauthenticated access was denied)")
    if unauth.ok and not _denied(unauth) and _same(unauth, owner):
        return "none", ""                       # genuinely public — not an access-control flaw
    # unauth probe didn't complete (or ambiguous): B read A's resource but we
    # can't confirm it was meant to be protected.
    return ("candidate",
            "another user's session retrieved the owner's resource; protected-vs-public "
            "unconfirmed (unauth probe inconclusive) — review")


def run_idor_checks(points, scope, send_a: Callable, send_b: Callable,
                    send_unauth: Callable, *, max_requests: int = 300) -> ActiveResult:
    """Horizontal access-control (IDOR/BOLA) over object-referencing GET endpoints.

    send_a = owner identity, send_b = a DIFFERENT user identity, send_unauth = no
    session. Only object-ref, query/path points are tested; the leaked body is
    never stored.
    """
    res = ActiveResult()
    seen: set = set()

    for p in points:
        url = p.url
        if url in seen:
            continue
        if p.location not in ("query", "path"):
            continue
        if not is_object_ref(url, getattr(p, "param", "")):
            continue
        seen.add(url)
        if res.requests_made + 3 > max_requests:
            res.capped = True
            break

        try:
            r_a = send_a("GET", url)
            r_u = send_unauth("GET", url)
            r_b = send_b("GET", url)
        except ScopeError:
            res.inconclusive += 1
            continue
        res.requests_made += 3
        if not (r_a.ok and r_b.ok):
            res.inconclusive += 1
            continue

        verdict, note = classify(r_a, r_u, r_b)
        if verdict == "none":
            res.tested += 1
            continue
        res.tested += 1
        sev, conf, status = ("high", 0.9, "validated") if verdict == "validated" \
            else ("medium", 0.5, "candidate")
        # REDACTION: record statuses + size match only — never the leaked body.
        ev = {"type": "dast-idor", "location": p.location, "verdict": verdict,
              "owner_status": r_a.status, "other_status": r_b.status,
              "unauth_status": (r_u.status if r_u.ok else "inconclusive"),
              "body_match": True, "note": note}
        if verdict == "validated":
            ev["poc"] = (f"other-user session retrieved GET {url} -> HTTP {r_b.status}, "
                         f"same resource as owner (HTTP {r_a.status}); unauthenticated "
                         f"access denied (HTTP {r_u.status}). [response bodies redacted]")
            ev["evidence_ids"] = ["idor-" + _secrets.token_hex(4)]
        res.findings.append(Finding(
            title=f"Broken access control / IDOR ({'confirmed' if status == 'validated' else 'candidate'}): {url}",
            target=url, source_tool="dast", evidence=ev,
            cwe="CWE-639", severity=sev, confidence=conf, status=status,
            description=(f"{note}. Verified by a three-way differential (owner / "
                         f"unauthenticated / other-user); the other user's response "
                         f"matched the owner's. Leaked content is NOT stored."),
            remediation="Enforce per-object authorization server-side (check the "
                        "authenticated principal owns/may access the referenced object).",
        ))

    note = (f"IDOR checks: tested {res.tested} object endpoint(s) across "
            f"{res.requests_made} request(s); {res.inconclusive} inconclusive.")
    if res.capped:
        note += f" Request budget {max_requests} reached — coverage partial."
    res.findings.append(Finding(
        title="DAST access-control (IDOR) coverage",
        target="(idor checks)", source_tool="dast",
        evidence={"type": "coverage", "stage": "idor", "tested": res.tested,
                  "inconclusive": res.inconclusive, "requests": res.requests_made,
                  "capped": res.capped},
        severity="informational", confidence=0.9, status="candidate",
        description=note,
    ))
    return res
