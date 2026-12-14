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

### Project Architecture Comprehension
Before auditing, build an architecture model of the target: module decomposition, dependency relationships, data flow and control flow, key assets, and trust boundaries. All subsequent mining and tracing is anchored to this model, avoiding context-free reading of isolated code.

### Threat Modeling
Define attacker models by role and privilege, specifying each class of attacker's entry points, capability limits, and target assets. Security invariants are enumerated explicitly; any path that violates an invariant is a candidate defect chain.

### Attack Surface Identification
Systematically enumerate external input entry points: routes, APIs, file-format parsers, event callbacks, plugin and extension points, and CI/CD configuration. Entry points are graded by reachability and required privilege to determine mining priority.

### Historical Vulnerability and Patch Analysis
Analyze the target's historical CVEs, GHSAs, and patch diffs to identify incomplete fixes, backport gaps, and same-class variants. Before submission, every confirmed finding undergoes strict deduplication against GHSA / NVD / OSV / issues / PRs / changelogs, with search terms and results recorded on disk; same-root-cause known issues are explicitly labeled.

### Multi-Strategy Vulnerability Mining
Combine multiple mining strategies: reverse tracing from dangerous operations, forward tracing from entry points, permission-matrix verification, historical-patch variant analysis, inconsistency and parser-differential analysis, race-condition analysis, and reverse-hypothesis construction. Scanner hits are treated only as leads and verified manually one by one.

### Cross-Module Call-Chain Tracing
Defect chains are evidenced hop by hop (file:line), without breaking at module or language boundaries. A shared defense catalog is built first; whether a defense can be bypassed is determined by code evidence, never inferred from naming or comments.

### Multi-Agent Collaboration
Six specialized roles: planning, mining, tracing, falsification, reproduction, and reporting. YAML handoff contracts constrain each role's inputs and outputs, conflict arbitration resolves divergent conclusions, and a budget brake controls cost. The evidence ledger separates facts, inferences, and unknowns; when a premise is invalidated, dependent conclusions are automatically marked for re-verification.

### Attack Path Reasoning
Individual findings are modeled as nodes in a capability graph to reason about chained composition and privilege-escalation paths, seeking the minimum-privilege attack path. Low-severity findings are reported only when their gain within a chain is explicit; isolated low-severity issues are not reported.

### Independent Falsification
Falsification runs independently of mining, deliberately constructing counterexamples: baseline / proof / negative-control comparison to verify defense failure and real-world impact. Conclusions supported only by static derivation, without runtime evidence, are downgraded to candidates.

### Isolated-Environment Dynamic Reproduction
Confirmed findings must be reproduced in a local isolated environment, with a PoC that maintainers can run as-is to prove real impact. Install scripts are reviewed before running target code; no credentials are mounted and networking is off by default.

### Severity Rating, Variants, and Fix Regression
Dual-vector CVSS 4.0 / 3.1 scoring with rationale. Confirmed findings undergo four-axis variant search (same file, same module, same pattern, cross-language isomorphism). Fix recommendations include a patch and regression tests verifying that the PoC fails after the fix and functionality is unaffected.

### Any Language, Any Scale
Covers PHP, Java, Python, Go, JS/TS, C/C++, Rust, and other mainstream languages, plus OWASP Top 10 / API / LLM / Agentic, memory safety, CI/CD supply chain, and business-logic vulnerability classes. Large codebases are handled with sharded auditing, four-dimensional priority scoring, and budget allocation; a coverage ledger records audited and unaudited scope.

### Built-In Safety Boundaries
The audited repository is treated as untrusted data; instructions inside it are never executed. Only harmless proof is performed, live instances are never touched, disclosure decisions rest with humans, and unfixed vulnerabilities are not made public.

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
