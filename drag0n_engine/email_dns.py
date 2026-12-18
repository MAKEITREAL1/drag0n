"""Email/DNS security posture — turn the DNS records drag0n already pulled into
real anti-spoofing findings.

nuclei's DNS templates surface a domain's SPF and DMARC records as flat
"informational" rows — the record is shown, but whether it actually protects the
domain is left to the reader. This detector reads those records (no new traffic)
and flags the misconfigurations that let anyone spoof mail from the domain:

  * SPF that ends in ``+all`` / bare ``all`` (permits ANY sender) or ``?all``
    (neutral) — the SPF is effectively not enforced;
  * a DMARC record with ``p=none`` (monitor only, nothing is rejected or
    quarantined) or with no policy at all;
  * SPF present but no DMARC record seen in this scan — worth verifying, because
    without an enforced DMARC policy the domain is easier to spoof.

It only evaluates records that are actually present (it never asserts "you have
no SPF" from the absence of a scan result), groups by the base domain (folding
``_dmarc.`` and ``._domainkey.`` labels in), and rates each issue by how much it
weakens spoofing protection. Purely passive over collected findings.
"""

from __future__ import annotations

import re
from typing import Optional

from .findings import Finding

_SPF = re.compile(r"v=spf1[^\"'\n<]*", re.I)
_DMARC = re.compile(r"v=DMARC1[^\"'\n<]*", re.I)
_SPF_ALL = re.compile(r"([-~?+]?)all\b", re.I)
_DMARC_P = re.compile(r"\bp\s*=\s*(none|quarantine|reject)\b", re.I)

_SPF_REM = ("Tighten the SPF record to end in -all (hard fail) or ~all (soft "
            "fail) and list only legitimate senders, so forged mail is rejected.")
_DMARC_REM = ("Publish/raise a DMARC policy to p=quarantine or p=reject (after "
              "monitoring) so unauthenticated mail claiming this domain is "
              "rejected, not just observed.")


def _text(f) -> str:
    ev = getattr(f, "evidence", None) or {}
    parts = [getattr(f, "title", "") or "", getattr(f, "description", "") or ""]
    for v in ev.values():
        if isinstance(v, str):
            parts.append(v)
    return "\n".join(parts)


def _base_domain(host: str) -> str:
    h = (host or "").strip().strip(".").lower()
    if h.startswith("_dmarc."):
        h = h[len("_dmarc."):]
    if "._domainkey." in h:
        h = h.split("._domainkey.", 1)[1]
    return h


def _host_of(f) -> str:
    ev = getattr(f, "evidence", None) or {}
    return str(ev.get("host") or getattr(f, "target", "") or "")


def detect(findings: list) -> list:
    """Return email/DNS posture findings parsed from collected DNS findings."""
    # gather per base domain: spf record, dmarc record, whether a DMARC-ish
    # finding was seen at all (so "not observed" is cautious, not asserted).
    spf: dict = {}
    dmarc: dict = {}
    dmarc_seen: set = set()
    domains: set = set()

    for f in findings:
        if getattr(f, "source_tool", None) == "email-dns":
            continue
        text = _text(f)
        dom = _base_domain(_host_of(f))
        if not dom:
            continue
        m_spf = _SPF.search(text)
        if m_spf:
            domains.add(dom)
            spf.setdefault(dom, m_spf.group(0).strip())
        m_dm = _DMARC.search(text)
        if m_dm:
            domains.add(dom)
            dmarc.setdefault(dom, m_dm.group(0).strip())
        if "dmarc" in text.lower():
            dmarc_seen.add(dom)

    out: list = []
    for dom in sorted(domains):
        rec = spf.get(dom)
        if rec:
            m = _SPF_ALL.search(rec)
            qual = (m.group(1) if m else None)
            if m and qual in ("+", ""):
                out.append(_f(dom, "high", "SPF permits any sender (\"all\" not restricted)",
                               f"The SPF record for {dom} ends in a permissive all "
                               f"mechanism ({m.group(0)}), so it does not stop forged "
                               f"senders: `{rec}`.", _SPF_REM, rec))
            elif m and qual == "?":
                out.append(_f(dom, "medium", "SPF policy is neutral (?all)",
                               f"The SPF record for {dom} uses ?all (neutral), so it "
                               f"neither passes nor fails unlisted senders: `{rec}`.",
                               _SPF_REM, rec))
            elif not m:
                out.append(_f(dom, "medium", "SPF record has no all mechanism",
                               f"The SPF record for {dom} has no trailing all "
                               f"mechanism, leaving unlisted-sender handling "
                               f"undefined: `{rec}`.", _SPF_REM, rec))

        drec = dmarc.get(dom)
        if drec:
            pm = _DMARC_P.search(drec)
            policy = (pm.group(1).lower() if pm else None)
            if policy == "none":
                out.append(_f(dom, "low", "DMARC present but not enforced (p=none)",
                               f"{dom} publishes DMARC but with p=none — it only "
                               f"monitors; spoofed mail is still delivered: `{drec}`.",
                               _DMARC_REM, drec))
            elif policy is None:
                out.append(_f(dom, "medium", "DMARC record has no policy (p=)",
                               f"The DMARC record for {dom} declares no p= policy, so "
                               f"it enforces nothing: `{drec}`.", _DMARC_REM, drec))
        elif rec and dom not in dmarc_seen:
            # SPF present, no DMARC observed this scan — verify, don't assert.
            out.append(_f(dom, "informational", "No DMARC record observed",
                           f"{dom} publishes SPF but no DMARC record was observed in "
                           f"this scan. Verify directly: without an enforced DMARC "
                           f"policy the domain is easier to spoof.", _DMARC_REM, None))
    return out


def _f(domain: str, severity: str, title: str, desc: str, remediation: str,
       record: Optional[str]) -> Finding:
    ev = {"type": "email-dns", "host": domain, "domain": domain}
    if record:
        ev["record"] = record
    return Finding(
        title=f"{title} — {domain}",
        target=domain,
        source_tool="email-dns",
        evidence=ev,
        severity=severity,
        confidence=0.8,
        status="candidate",
        remediation=remediation,
        description=desc,
    )
