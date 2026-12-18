# drag0n curated nuclei templates

This directory holds **drag0n's own curated nuclei templates**, used by targeted
validation (`drag0n scan ... ` / `drag0n cve`) as a **fallback**: when the public
nuclei store has no template for a known-vulnerable CVE, drag0n runs the CVE's
template from here instead (`nuclei -t nuclei-templates/ -id <CVE>`), through the
same scope-enforcing proxy. If neither the public store nor this directory has a
template, the CVE stays an honest `candidate` (coverage limit — never "cleared").

## Safety policy — detection only, never weaponization

Every template in this directory MUST obey drag0n's one rule: honest verification,
not exploitation. Concretely:

- **Non-destructive.** A template may only read/observe. It must never write files,
  execute code, change configuration, create or delete accounts/data, or leave any
  artifact on the target. No webshells, no payload drops, no state changes.
- **No working exploit.** Do not encode a functioning exploit chain. A template
  confirms a *condition* (a safe behavioral signature, an exposed artifact, a
  version/endpoint fingerprint), not "attacker achieved RCE here."
- **Safe methods only.** Prefer GET/HEAD/OPTIONS. Any other method must be proven
  non-mutating for the specific case and justified in the template comment.
- **Scope + proxy are not ours to bypass.** Templates run only through the scope
  proxy; never add template logic that reaches a second host, follows off-scope
  redirects, or works around a WAF/rate-limit. A control that blocks us is itself a
  result, recorded honestly — not something to evade.
- **No secrets, no real exploit payloads, no third-party IP** committed here.

If a CVE cannot be confirmed without crossing any of the above, it does **not** get
a template — it stays a version-based candidate ranked by KEV/EPSS. That is the
correct, honest outcome, not a gap to paper over.

## Claim honestly — a match is only as strong as what it checked

A template's `info.severity` and its matchers must reflect *what was actually
observed*, so a match does not overclaim. If a template only confirms a
*precondition* (e.g. "PUT method is enabled") rather than exploitability, say so in
`info.name` and `info.description` and keep the severity at the level of the
observation — do not label a precondition check as proof of the full CVE.

## Authoring

- One file per CVE: `CVE-YYYY-NNNNN.yaml`, with `id: CVE-YYYY-NNNNN` so `-id`
  selects it.
- Include an `info.description` stating exactly what the template observes and what
  a match does and does not prove.
- Validate locally before committing: `nuclei -t nuclei-templates/ -id <CVE> -u <authorized-target>` (through the scope proxy).

This directory is intentionally empty until a template meets every rule above.
