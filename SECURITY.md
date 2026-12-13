# Security Policy

## Responsible use

drag0n is an **offensive-security tool**: it discovers, and where explicitly
authorized attempts to confirm, vulnerabilities in target systems. Use it **only**
against systems you own or for which you hold **written authorization** to test.
Unauthorized scanning or exploitation is illegal in most jurisdictions and is
never a supported use of this project.

drag0n is built to make authorized testing safer, not to remove the operator's
responsibility. Its safety features — network-layer scope enforcement (proxy +
L3), the human approval gates (GATE 1/2/3), the kill switch, and the append-only
audit log — are guardrails, not a licence to point the tool at arbitrary targets.
A scan requires an authorized scope artifact before it will run; exploitation
requires separate explicit authorization and a human in the loop, and results are
never auto-submitted anywhere.

The software is provided "AS IS", without warranty of any kind, as stated in the
[LICENSE](LICENSE). The authors accept no liability for misuse.

## Reporting a vulnerability in drag0n

If you discover a security vulnerability **in drag0n itself** (not in a system you
scanned with it), please report it privately so it can be fixed before public
disclosure:

1. Go to the repository's **Security** tab on GitHub.
2. Choose **Report a vulnerability** to open a **private security advisory**.
3. Include a description, affected version/commit, reproduction steps, and the
   impact as you understand it.

Please do **not** open a public issue for security vulnerabilities.

We aim to acknowledge a report within a few days and will coordinate a fix and
disclosure timeline with you. Please give us a reasonable opportunity to address
the issue before any public disclosure.

## Scope of this policy

This policy covers vulnerabilities in drag0n's own code (the orchestration engine,
adapters, scope enforcement, report generation, and bundled ruleset). Findings
that drag0n reports about a target system are the responsibility of that system's
owner, not of this project.
