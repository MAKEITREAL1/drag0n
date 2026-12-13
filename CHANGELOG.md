# Changelog

All notable changes to drag0n are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/), and the project aims to follow
semantic versioning once it reaches 1.0.

## [Unreleased]

### Added
- Unified engine: a deterministic orchestration runner (state machine with human
  GATE 1/2/3), network-layer scope enforcement (scope proxy + L3 egress), a
  shared asset/exploration dual-graph with a coverage metric, and an offline
  FastAPI console (Mission Control) with a live bilingual report panel.
- Detection adapters: semgrep, vulnhuntr (SAST), trivy, grype, syft (SCA/
  containers/SBOM), nuclei, httpx, naabu (DAST).
- Gated dynamic exploit-confirmation engine with a portable, integrity-hashed
  proof capsule; a finding becomes `validated` only via a real, replayable proof.
- Offline brain: a fail-closed LLM ranking refiner (local Ollama) that only
  re-orders real candidates and never promotes, gates, or confirms.
- Bilingual (Arabic + English) PTES/OSCP-style reports — Markdown and RTL HTML —
  rendered from one language-neutral fact model so the two never drift.
- Bundled offline SAST baseline ruleset (Apache-2.0), the default for code scans:
  no semgrep registry, no telemetry, deterministic.

### Notes
- Reports group repeated findings across files, frame tool severities honestly,
  and never mark a finding `validated` without proof.
- Pre-1.0: interfaces and output may change. Pin a commit for reproducible runs.
