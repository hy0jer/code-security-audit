<div align="center">

<img src="assets/logo.svg" alt="Code Security Audit" width="140" height="140"/>

# Code Security Audit

**A professional AI-driven security research system** — a code security audit skill for AI agents, covering the full loop from vulnerability discovery to responsible disclosure.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.0.0-0aa2a5.svg)](#)
[![Skill](https://img.shields.io/badge/type-agent--skill-0e5a7d.svg)](#)

[简体中文](README.md) | **English**

</div>

## Core Capabilities

- **Architecture & threat modeling**: build the architecture and attacker models first; enumerate entry points ranked by reachability
- **Patch history analysis**: spot incomplete fixes and backport gaps; strict deduplication against GHSA/NVD/OSV
- **Multi-strategy discovery**: reverse tracing from dangerous sinks, forward tracing from entries, permission matrices, variant analysis
- **Call-chain tracing & attack-path reasoning**: hop-by-hop evidence; findings modeled as a capability graph for minimum-privilege paths
- **Multi-agent coordination**: six roles, YAML handoff contracts, evidence ledger separating facts/inferences/unknowns
- **Independent falsification & isolated reproduction**: baseline/proof/negative-control; runnable PoC proving real impact
- **Severity & fix regression**: dual CVSS vectors, four-axis variant search, patches with regression tests
- **Any language, any scale**: mainstream languages covered; sharded audits with coverage ledger for large codebases

## Coverage

- **Targets**: GitHub / GitLab / Gitee open-source projects, archives, local directories, individual PRs / diffs, client-commissioned code
- **Vulnerability classes**: OWASP Top 10 / API / LLM / Agentic, memory safety, CI/CD supply chain, business logic
- **Modes**: full audit, targeted audit, diff review, report verification, rapid assessment

## Audit Workflow

A complete audit proceeds in the following order; each phase's output is the next phase's input:

**Preparation** — Select the target and version, confirm the project is still maintained, review the disclosure policy in SECURITY.md, and define audit scope and exclusions.

**Comprehension** — Build the architecture and threat models, enumerate attack-surface entry points graded by reachability, and analyze historical vulnerabilities and patches to mark incompletely fixed areas.

**Mining** — Search for candidate defects with multiple strategies in parallel: reverse tracing from dangerous operations, forward tracing from entry points, permission-matrix verification, and patch variant analysis. Trace each candidate's cross-module call chain hop by hop and reason about composable attack paths.

**Verification** — Independently falsify with counterexamples and reproduce dynamically in an isolated environment, confirming impact with baseline / proof / negative-control comparison; anything that cannot be reproduced is downgraded to a candidate.

**Rating and expansion** — Findings that pass the eight quality gates receive CVSS scoring and strict deduplication, followed by variant search for same-class issues.

**Delivery** — Bilingual reports, fix patches with regression tests, and submission sheets formatted for the target platform; whether and when to submit is a human decision.

## Eight Quality Gates

A confirmed finding must pass all of the following:

1. Attacker identity and privilege are explicit
2. Input is controllable and the call chain is complete
3. Existing defenses cannot stop it
4. It crosses a security boundary with real CIA impact
5. Triggerable on a supported version under reasonable configuration
6. Verified successfully in a local isolated environment
7. **A runnable PoC proves real impact**
8. **Strict deduplication recorded; not publicly known**

## Installation

### Muse

```bash
git clone https://github.com/hy0jer/code-security-audit.git ~/workspace/custom-skills/code-security-audit
```

### Other Agents (Claude Code / Codex, etc.)

Copy `SKILL.md`, `references/`, `scripts/`, and `assets/` into the corresponding agent's skills directory. `SKILL.md` is the entry point; references are loaded on demand.

### .skill Package

Download `code-security-audit-v2.skill` from Releases and install it using your platform's skill import mechanism.

## Usage

Ask the agent:

- "Audit this project" — full audit
- "Audit this module for SQL injection" — targeted audit
- "Review whether this PR introduces security issues" — diff review
- "Verify this vulnerability report" — per-finding falsification / confirmation

Reports are bilingual by default. Each finding includes: title, CWE, CVSS 4.0 / 3.1, affected versions, root cause, call chain (file:line), prerequisites, reproduction steps, actual output, impact proof, fix patch, regression tests, confidence, and deduplication record.

## Repository Layout

```
SKILL.md            Entry point: audit workflow, quality gates, safety boundaries
references/         22 topical references (threat modeling, multi-agent, evidence ledger, variant analysis, etc.)
scripts/            Reconnaissance and dangerous-sink scanning tools (read-only static analysis)
assets/             Report templates and logo
```

## License

MIT
