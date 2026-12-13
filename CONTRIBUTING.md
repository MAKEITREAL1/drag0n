# Contributing to drag0n

Thanks for your interest in drag0n. This guide covers how to set up, test, and
submit changes, and the principles the project holds to.

## Project principles (please read first)

drag0n is **proof-driven, offline-first, and honest about what it knows**. A
change that weakens any of these will not be merged, however convenient:

- **Honest verification.** A finding is only `validated` when the engine obtained
  a real, reproducible proof. A missed check is an *abstain*, never a disproof. No
  code path may auto-promote a `candidate` to `validated`, and a tool that errors
  must never be reported as "clean" — surface the failure.
- **Facts stay verbatim.** Identifiers (CVE/CWE/rule ids), tool output, URLs, and
  tool-provided remediation are reproduced exactly, in every language. Reports
  never invent evidence IDs, and CVSS is shown only when a tool supplied it.
- **Offline-first.** Core features work with no network and no telemetry. New
  tool integrations must have a sane offline default and must not phone home.
- **Scope and consent.** Target traffic is enforced at the network layer and
  gated by human approval. Don't add a path that reaches a target outside the
  authorized scope artifact, or that acts without the required gate.

## Development setup

```bash
git clone <your-fork>
cd drag0n
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

The orchestrated scanners (semgrep, trivy, grype, syft, nuclei, httpx, naabu) are
separate programs; install the ones you need on your PATH. The offline brain uses
a local Ollama model.

## Running the tests

```bash
DRAG0N_OFFLINE=1 DRAG0N_MODEL=offline python3 -m pytest -q
```

Tests that need a scanner binary skip cleanly when it isn't installed, so you can
run the suite without every tool present. Please keep new tests **hermetic where
possible** (monkeypatch the subprocess) so they run without external binaries.

## Submitting a change

1. **One logical change per pull request**, with a focused commit message that
   says *what* changed and *why*.
2. **Add or update tests** that pin the behaviour you changed — especially a
   regression test for any bug fix.
3. **Keep report output stable.** Changes to the report must not alter existing
   English output for unrelated findings (byte-identity); add new content behind
   new fields rather than reshaping old ones.
4. **Run the full suite** and make sure it passes before opening the PR.
5. Describe any security-relevant implications in the PR.

By submitting a contribution you agree it is licensed under the project's
[Apache-2.0 License](LICENSE).

## Adding a detection tool (adapter)

Adapters live in `drag0n_engine/adapters/`. A new adapter should:

- check scope before running and raise `ScopeError` if the target is out of scope;
- **surface failures** (non-zero exit with no results → raise) rather than
  returning an empty list that looks like a clean result;
- set a sane, offline-capable default and never send telemetry;
- map tool output to `Finding` objects with `candidate` status and verbatim
  evidence (file:line, rule id, CWE/CVE as the tool reported them).

## Adding SAST rules

The bundled baseline is `drag0n_engine/adapters/rules/semgrep-baseline.yml`. New
rules should be **high-signal and low-false-positive**: prefer precise patterns
with `pattern-not` exclusions for safe forms, include `metadata.cwe` and
`metadata.confidence`, and validate against both vulnerable and safe examples
before submitting.

## Reporting security issues

Do **not** open a public issue for a vulnerability in drag0n. See
[SECURITY.md](SECURITY.md) for private disclosure via GitHub security advisories.
