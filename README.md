# drag0n

[![CI](https://github.com/MAKEITREAL1/drag0n/actions/workflows/ci.yml/badge.svg)](https://github.com/MAKEITREAL1/drag0n/actions/workflows/ci.yml)

**An authorization-gated, offline-capable, proof-driven AI orchestration tool for
security-testing your own projects.**

drag0n runs real security tooling (SAST, SCA, container, and DAST scanners) through a
deterministic pipeline that enforces scope at the network layer, never auto-approves a
human gate, and — above all — **tells you the truth about what it did and didn't
test.** Reports are bilingual (English + Arabic) and the whole thing runs offline.

> **Authorized use only.** drag0n is for testing systems you own or are explicitly
> authorized to assess. It refuses to act on any target outside a signed scope, and it
> will not exploit, submit, or change state without an explicit human gate approval.
> See [SECURITY.md](SECURITY.md) for responsible-use and disclosure guidance.

---

## Why drag0n

Most scanning tools answer "what did you find?". drag0n also answers the harder,
more honest question: **"what did you actually test, and how sure are you?"**

- **A miss is an abstain, never a false "clean."** If a scanner errors or isn't
  installed, the run is marked `PARTIAL FAILURE` and the report says so — it names the
  scanner that didn't run and states that, in the area it covers, *absence of findings
  means untested, not clean*. This holds even when there are zero findings.
- **`candidate` vs `validated`.** A finding is only `validated` when there is a real,
  reproducible proof behind it. Everything else stays `candidate`. The tool never
  promotes a finding on a hunch, and an LLM triage never counts as a validation.
- **Severity and confidence are the detecting tool's own ratings**, stated as such —
  never re-badged as a drag0n judgement. CVSS appears only when a tool supplied it.
- **Scope is enforced at the network layer**, not by politeness. All target traffic
  goes through a scope-enforcing proxy; if the proxy is down, the scanners refuse to
  run rather than silently bypass scope.
- **Human gates are never auto-approved.** GATE 1 (scope), GATE 2 (exploit
  confirmation), and GATE 3 (report release) each require a person.
- **Offline by default.** No registry calls, no telemetry, no silent cloud fallback.
  The optional local-LLM ranking brain runs against your own model server.

---

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[tui]'          # core + the terminal viewer
```

drag0n orchestrates external scanner binaries — install the ones you need and run
`drag0n doctor` to see what's available:

| Role | Tools |
|------|-------|
| SAST (code) | `semgrep` (a bundled offline ruleset ships as the default), `vulnhuntr` (`--deep`) |
| SCA / containers / SBOM | `trivy`, `grype`, `syft` |
| DAST (web) | `portscan`, `httpx`, `banner`, `nuclei` |

A missing scanner is never fatal and is never hidden — the run continues and the
report discloses the gap.

## Quick start

```bash
drag0n doctor                    # sanity-check the environment
drag0n init                      # scaffold a scope.yaml in the current directory
# ... edit scope.yaml: set your authorized target(s) and limits ...

drag0n scan ./my-project             # scan a source tree (SAST + container config)
drag0n scan image:myapp:latest       # or a container image (SCA)
drag0n scan https://my-lab.test --proxy auto   # or a live target (DAST) — one command

drag0n report --run-dir runs/<id> --lang en --report report-en.md
drag0n report --run-dir runs/<id> --lang ar --report report-ar.md --html report-ar.html

drag0n tui                           # browse runs in an offline terminal viewer
```

For a live target, `--proxy auto` starts the scope-enforcing proxy for you, routes the
web tools through it, and stops it when done — so all traffic is scoped and audited with
no second terminal. If you'd rather run the proxy yourself, start it and point the scan
at it:

```bash
drag0n exploit-proxy             # loopback scope-enforcing egress proxy (no exploitation)
DRAG0N_HTTP_PROXY=http://127.0.0.1:8899 drag0n scan https://my-lab.test
```

## Commands

| Command | What it does |
|---|---|
| `drag0n doctor` | Sanity-check the environment (scope, model, tool binaries, grype DB). |
| `drag0n init` | Scaffold a `scope.yaml` and set `authorized: true` so it passes the gate. |
| `drag0n scope show` / `scope check` | Print the loaded scope / test whether targets are in scope. |
| `drag0n scan TARGET` | Scan a URL/host (DAST), repo path (SAST), or `image:` ref (SCA). The main command. |
| `drag0n cve PRODUCT VERSION` | Correlate a known product version against grype's offline DB — candidate CVEs, no target contact. |
| `drag0n report --run-dir …` | Render a bilingual (en/ar) Markdown/HTML report from an existing run. |
| `drag0n tui` | Browse runs in an offline, read-only terminal viewer. |
| `drag0n exploit-proxy` | Start the loopback scope-enforcing proxy on its own (no exploitation). |
| `drag0n version` | Print the version. |

See **[CHEATSHEET.md](CHEATSHEET.md)** for every option, environment variable, and
copy-paste workflow. Run `drag0n <command> --help` for the authoritative flags.

## How it works

drag0n is one tool built from two halves:

- **The chassis** — a deterministic state machine
  (`INTAKE → GATE1 → RECON → RANK → HUNT → GATE2 → QA → REPORT → GATE3 → MEMORY`) that
  is the single source of truth for a run, with budgets, a kill switch, an append-only
  audit log with evidence IDs, and secret masking at capture.
- **The engine** — real tool adapters, a gated dynamic exploit-confirmation layer that
  turns a `candidate` into a `validated` finding only with a reproducible proof, and a
  bilingual, offline report layer.

Every finding is one schema with a proof-gated lifecycle; reports (Markdown, HTML,
SARIF) are rendered from one language-neutral fact model, so English and Arabic can
never drift apart.

## Reports

- **Bilingual**: English and Modern Standard Arabic from the same facts.
- **Formats**: Markdown, HTML, and SARIF.
- **Honest by construction**: a scan-coverage section discloses any scanner that
  didn't run; identifiers, URLs, and tool output are verbatim; all finding text is
  escaped; CVSS only when tool-supplied.

## Project layout

```
drag0n_engine/        the engine: CLI, adapters, verification, exploit, report
  adapters/           SAST / SCA / DAST tool adapters + bundled semgrep baseline
  report/             one fact model -> Markdown / HTML / SARIF, EN + AR
  exploit/            gated dynamic exploit-confirmation engine
  tui.py              offline terminal engagement viewer
tools/                the chassis: deterministic runner, scope proxy, L3 egress,
                      dual-graph, offline Mission Control
schemas/              scope / finding JSON Schemas
tests/                the test suite
```

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md) — how to propose changes.
- [SECURITY.md](SECURITY.md) — responsible use + private vulnerability disclosure.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)

## License & credits

Apache-2.0 © 2026 Galal Mohammed and Ezzaldeen Alshalafi. See [LICENSE](LICENSE),
[NOTICE](NOTICE), and [CREDITS.md](CREDITS.md) (tools orchestrated, and the projects
whose ideas informed the design).
