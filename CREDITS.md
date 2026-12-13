# Credits

drag0n was designed and built by **Galal Mohammed** and **Ezzaldeen Alshalafi**.

## Design inspiration (ideas, not code)

drag0n's architecture was informed by studying two prior offensive-security
projects at the source level. **No code from either project was copied into
drag0n** — only ideas and design patterns influenced our own independent
implementation:

- **ptai** (MIT-licensed) — inspired the *proof capsule* idea: a portable,
  integrity-hashed artifact (finding + verification recipe + receipt) that makes
  a validated finding independently replayable.
- **numasec** (AGPL-licensed) — studied for its orchestration model. We
  deliberately did **not** reuse its code, in part to keep drag0n under a
  permissive Apache-2.0 license; the AGPL would have been incompatible with that
  goal.

## Orchestrated tools

drag0n invokes the following tools as **separate programs** over the command
line. They are not redistributed with drag0n; each must be installed
independently and retains its own license:

| Tool | Role | Project |
|------|------|---------|
| semgrep | SAST (code) | returntocorp/semgrep |
| vulnhuntr | SAST (deep, LLM, Python) | protectai/vulnhuntr |
| trivy | SCA / IaC / config | aquasecurity/trivy |
| grype | SCA (vulnerabilities) | anchore/grype |
| syft | SBOM | anchore/syft |
| nuclei | DAST (templated) | projectdiscovery/nuclei |
| httpx | HTTP probing | projectdiscovery/httpx |
| naabu | Port scanning | projectdiscovery/naabu |
| Ollama | Local LLM runtime (offline brain) | ollama/ollama |

## Bundled content

The default SAST ruleset (`drag0n_engine/adapters/rules/semgrep-baseline.yml`)
is a set of rules written for drag0n and licensed under Apache-2.0 with the rest
of the project. It runs fully offline with no access to the semgrep registry.
For deeper coverage online, pass `--config p/default` (or any semgrep ruleset /
local path) to layer in the full registry instead.

drag0n vendors **Cytoscape.js** (`web/vendor/cytoscape.min.js`, MIT-licensed,
© The Cytoscape Consortium) so the offline Mission Control graph renders with no
network access. It is redistributed unmodified under its MIT license.
