"""drag0n DAST — scoped, non-destructive active web testing (Phase B2).

B2.1 (adapters/katana) maps the attack surface. This package runs the active
checks over that surface under the hard safety contract in
``claude/drag0n-b2-dast-design.md`` §1: scope-gated, detection-only
(non-destructive), safe-methods by default with state-changing triple-gated, no
evasion, candidate→validated on reproducible proof, and a blocked/errored check
is always an abstain — never "clean".
"""
