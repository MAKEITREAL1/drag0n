# drag0n — Command Cheat Sheet

> **drag0n** — test your own projects, help others test theirs.
> Arabic-first · offline-capable · proof-driven. Scope-enforced; a version match is a
> **candidate**, never a confirmed vulnerability, until there's reproducible proof.
>
> **Golden rule:** drag0n refuses to run without a valid `scope.yaml` whose
> `authorized: true` and `authorized_by:` are set. Only scan what you're authorized to.

---

## 0. Install & sanity-check

```bash
pip install -e '.[tui]'          # install (tui extra adds the terminal viewer)
pip install -e '.[dev]'          # + dev tools (pytest, semgrep, textual)

drag0n version                   # print the version
drag0n doctor                    # check env: scope, model, tools (trivy/grype/httpx/naabu/…)
drag0n doctor --scope myscope.yaml
```

`doctor` is the first thing to run on a new box — it tells you which scanners are present
and whether the grype DB is loaded. An offline run needs `DRAG0N_MODEL=offline`.

---

## 1. Scope — authorize before you scan

```bash
# scaffold a scope.yaml (sets authorized: true so it passes the gate)
drag0n init --name "My project" --authorized-by "Your Name" --target example.com
drag0n init --authorized-by "You" --target 10.0.0.0/24 --target ./src --target image:nginx:1.25
drag0n init ... --force          # overwrite an existing scope.yaml

# targets are auto-classified: paths→repo_paths, IP/CIDR→ip_ranges,
#   image:… →images, anything else→domains

drag0n scope show                # print the loaded scope
drag0n scope check example.com portal.example.com 8.8.8.8   # is each target in scope?
```

A `scope.yaml` looks like:

```yaml
version: 1
authorized: true
authorized_by: Your Name
targets:
  domains: ["example.com"]
  allow_subdomains: true         # admits subdomains of a listed domain
  ip_ranges: ["127.0.0.1/32"]
  out_of_scope: []
limits:
  rate_limit_per_host: 10        # requests/second through the proxy
```

---

## 2. scan — the main command

`drag0n scan TARGET` — TARGET is a **URL/host** (portscan + httpx + banner + nuclei),
a **repo path** (semgrep [+vulnhuntr with `--deep`]), or a **container image**
(`image:` ref → trivy/grype/syft). The scope gate runs before any scanner.

### Fastest useful web scan (recommended)

```bash
# ONE command: auto-start the scope proxy, discover subdomains, probe, read versions,
# correlate CVEs — no second terminal, no manual proxy.
drag0n scan https://example.com --proxy auto

# fast recon+probe (skip the slow nuclei stage); still finds disclosed versions→CVEs
drag0n scan https://example.com --proxy auto --only subdomains,httpx,banner \
  --run-dir runs/example --report runs/example/report.en.md
```

### Other target types

```bash
drag0n scan ./my-repo                      # code: semgrep (bundled offline baseline)
drag0n scan ./my-repo --deep               # + vulnhuntr (LLM, billable) for Python
drag0n scan image:nginx:1.25 --sbom sbom.json   # container: trivy/grype/syft + SBOM
```

### Key `scan` options

| Option | What it does |
|---|---|
| `--scope PATH` | scope file (default `scope.yaml`) |
| `--proxy auto\|none` | `auto` starts the scope proxy for you (web); `none` (default) uses your `DRAG0N_HTTP_PROXY` |
| `--only LIST` | run ONLY these steps, e.g. `--only subdomains,httpx,banner` |
| `--skip LIST` | skip these steps, e.g. `--skip portscan,nuclei` |
| `--subdomains / --no-subdomains` | passive subdomain discovery for web targets (default on) |
| `--correlate / --no-correlate` | auto version→CVE from disclosed versions (default on) |
| `--severity LIST` | nuclei severity filter, e.g. `--severity high,critical` |
| `--tags LIST` | nuclei template tags, e.g. `--tags cve,exposure` |
| `--config NAME` | semgrep ruleset: `baseline` (default, offline), `auto` (registry), or a path |
| `--deep` | add vulnhuntr (LLM, billable) for Python code |
| `--report PATH` | write a Markdown report (`.pdf` if a renderer is installed) |
| `--html PATH` | write a self-contained offline HTML report |
| `--lang en\|ar` | report language (`ar` = right-to-left Arabic) |
| `--sarif PATH` | write SARIF 2.1 |
| `--min-confidence F` | hide findings below this confidence from table/SARIF (still stored) |
| `--run-dir runs/NAME` | run directory for findings + ledger (evidence links to its audit.jsonl) |
| `--db FILE` | SQLite findings store (default `drag0n_run.db`) |

**Step names for `--only` / `--skip`:**
`subdomains, portscan, naabu, httpx, banner, nuclei, semgrep, trivy, grype, syft, vulnhuntr`
(web port scanning uses `portscan`, drag0n's native connect scanner; `naabu` is available but off by default).
Deselected steps are disclosed as *skipped* in the report (never silently dropped).

### Exploitation (gated, opt-in — read the fine print)

```bash
drag0n scan https://example.com --exploit --dry-run          # show broker decisions only
drag0n scan https://example.com --exploit                    # read-only confirmation (Phase 4a)
drag0n scan https://example.com --exploit --confirm-state-changing   # + gated POST probes
```

Requires `scope.exploitation.allow_exploitation: true` AND `exploitation.authorized_by`
AND `--exploit`. Every state-changing probe needs per-action human approval; destructive
actions are always blocked. Without the flags, everything is report-only.

---

## 3. cve — version→CVE lookup (no target contact)

Correlate a product+version you already know (from a banner, an error page, a prior scan)
against grype's **offline** DB. Emits **candidate** findings — known-vulnerable version,
not a confirmed exploit.

```bash
drag0n cve tomcat 9.0.91                       # → candidate CVEs for that version
drag0n cve nginx 1.18.0 --vendor f5            # override the CPE vendor
drag0n cve --cpe 'cpe:2.3:a:apache:tomcat:9.0.91:*:*:*:*:*:*:*' tomcat 9.0.91
drag0n cve tomcat 9.0.91 --run-dir runs/mybox  # write into an existing run, then report it
```

---

## 4. report — render from an existing run

No re-scan: reads `findings/*.json` + `scope.json` from a run dir and renders bilingual.

```bash
drag0n report --run-dir runs/example                           # writes report.en.md + .html
drag0n report --run-dir runs/example --lang ar                 # Arabic (RTL)
drag0n report --run-dir runs/example --lang en --report out.md --html out.html
drag0n report --run-dir runs/example --engagement "Client X Q4"
```

---

## 5. tui — browse runs in the terminal

```bash
drag0n tui                       # read-only viewer over ./runs  (needs: pip install textual)
drag0n tui --runs-dir path/to/runs
```

---

## 6. exploit-proxy — standalone scope-enforcing proxy

```bash
drag0n exploit-proxy                              # loopback proxy on 127.0.0.1:8899
drag0n exploit-proxy --scope scope.yaml --port 9000
```

Pins future exploit agents to a proxy that refuses non-scoped hosts. For a normal scan you
usually don't need this — `--proxy auto` handles it. If you run the proxy manually
(`tools/scope_proxy.py` or this command), point the scan at it with `DRAG0N_HTTP_PROXY`.

---

## 7. Environment variables

| Variable | Purpose |
|---|---|
| `DRAG0N_MODEL=offline` | run fully offline (no LLM calls) |
| `DRAG0N_OFFLINE=1` | force offline mode for the correlation/DB paths (no crt.sh, no DB update) |
| `DRAG0N_HTTP_PROXY` | scope proxy URL for web tools when `--proxy none` (default `http://127.0.0.1:8899`) |
| `DRAG0N_SOCKS5_PROXY` | SOCKS5 proxy for **portscan** (e.g. `socks5://127.0.0.1:1080`); `--proxy auto` sets it for you |
| `DRAG0N_SUBS_WORDLIST` | extra subdomain wordlist file (offline) |
| `DRAG0N_SUBS_CT_CACHE` | local certificate-transparency cache file, one host per line (offline) |
| `DRAG0N_HTTPX_BIN` / `DRAG0N_NAABU_BIN` / `DRAG0N_NUCLEI_BIN` / `DRAG0N_GRYPE_BIN` | override a tool binary |

---

## 8. Typical workflows

**Authorized external web scan, one command, offline-friendly:**
```bash
drag0n init --authorized-by "You" --target example.com      # edit scope.yaml, set allow_subdomains
drag0n doctor                                               # confirm tools present
drag0n scan https://example.com --proxy auto \
  --only subdomains,httpx,banner \
  --run-dir runs/example --report runs/example/report.en.md
drag0n report --run-dir runs/example --lang ar              # Arabic version for the client
```

**Full web scan including active nuclei templates** (slower; needs the proxy):
```bash
drag0n scan https://example.com --proxy auto --severity high,critical \
  --run-dir runs/example-full
```

**Code audit of a repo:**
```bash
drag0n scan ./my-service --report code-audit.md --sarif code-audit.sarif
```

**Container image CVEs + SBOM:**
```bash
drag0n scan image:myapp:1.4 --sbom myapp.sbom.json --report image.md
```

**Know the version already? Skip the scan:**
```bash
drag0n cve openssh 8.2p1 --run-dir runs/host1
drag0n report --run-dir runs/host1
```

---

## 9. Reading the output — what "candidate" means

- **candidate** — detected/known-vulnerable, but **not** confirmed exploitable on this
  target. Version→CVE and banner findings are always candidates; applicability depends on
  configuration and was not validated.
- **validated** — only when drag0n obtained a real, reproducible proof (gated exploit path).
- A scanner that **errored** is disclosed as *incomplete coverage* — absence of findings in
  that area means **untested, not clean**.
- Reports include a bilingual "how these were found" note for version-CVE and subdomain
  findings, so readers know they're disclosure-based leads, not confirmed vulns.

**Tip:** use a fresh `--run-dir` per run; reusing one accumulates findings and duplicates rows.

---

_drag0n is Apache-2.0. Use it only against targets you are authorized to test._
