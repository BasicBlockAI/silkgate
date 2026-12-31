# SilkGate — AI Agent Collaboration Charter

SilkGate is an ultra-lightweight (`< 10 MiB` static binary), zero-intrusion, post-quantum AI & bot traffic gateway written in pure Rust (`Tokio + Rustls + Hyper 1.x`).

## 1. Proactive Intent-to-Skill Routing

Proactively load and execute the matching repository skill(s) based on user intent, behavioral impact, and touched files—do NOT wait for the user to type `$skill-name`:

| User Intent & Common Phrasings | Required Skill(s) |
| :--- | :--- |
| Requirement evaluation, bug triage, implementation, refactoring, code review, doc updates, or verification (e.g., *"look into this bug"*, *"update config/proxy"*, *"fix Admin UI copy/layout"*, *"verify this change"*, *"continue"*) | [silkgate-dev](.agents/skills/silkgate-dev/SKILL.md); stack [silkgate-ui](.agents/skills/silkgate-ui/SKILL.md) (plus `$agent-browser` when available) for `web/**` or UI flows, and `$rust-skills` / `$clean-code` if installed in your agent environment |
| Authoring/auditing cookie cryptography, polymorphic WASM probes, `X-Silkgate-Sig` replay windows, TLS/`FCrDNS` fingerprinting, rate limits, or red/blue false-positive testing | [silkgate-security](.agents/skills/silkgate-security/SKILL.md) + [silkgate-dev](.agents/skills/silkgate-dev/SKILL.md); stack `$constant-time-analysis` and `$zeroize-audit` (if installed) when touching or auditing cryptographic comparisons, key derivation, or memory wiping |
| Preparing, opening, updating, reviewing, or replying to a GitHub PR (e.g., *"open a PR"*, *"review this PR"*, *"can we merge?"*, *"address PR comments"*) | [silkgate-github-pr](.agents/skills/silkgate-github-pr/SKILL.md); stack domain skills (`silkgate-dev` / `silkgate-ui` / `silkgate-security`) when reviewing or modifying implementation |
| Drafting, filing, triaging, deduplicating, or replying to a GitHub Issue (e.g., *"file an issue"*, *"turn this feedback into an issue"*, *"check this false-positive report"*) | [silkgate-github-issue](.agents/skills/silkgate-github-issue/SKILL.md) |
| Version planning, release-readiness checks, `CHANGELOG.md` / release notes, cutting alpha/beta/RC/stable tags, or verifying release artifacts | [silkgate-release](.agents/skills/silkgate-release/SKILL.md) |

### Skill Loading & Authorization Discipline
- **Read in Full on First Match**: Read the matched `SKILL.md` completely on first activation together with its mandatory references ([CONTRIBUTING.md](CONTRIBUTING.md), [docs/architecture.md](docs/architecture.md)). Never rely on 1-line skill descriptions or skip rules because a diff looks small.
- **Incremental Atomic Local Commits**: Commit each self-contained, `cargo xtask verify`-green change set locally using English Conventional Commits (`feat(...)`, `fix(...)`, `docs(...)`, `chore(...)`) so every step is cleanly tracked and revertible.
- **Strict Action Boundaries**:
  - Local `git commit` does NOT authorize remote `git push` or PR creation; debugging or fixing code does NOT automatically publish a GitHub Issue.
  - Code/PR reviews (*"review this"*, *"can we merge?"*) and release readiness checks are **read-only by default** and do NOT authorize remote pushes, comments, tags, or merges unless explicitly requested.
  - Passing local verification (`cargo xtask verify`) is required before completion, **not** maintainer approval.

## 2. Language & Internationalization Policy (Strict)

- **Codebase & Engineering Governance (100% English)**: All source files, `//!` and `///` docstrings, inline comments, error types, CLI output, logs, Conventional Commits, PRs/Issues, `AGENTS.md`, `CONTRIBUTING.md`, `.agents/skills/*`, and [docs/architecture.md](docs/architecture.md) MUST be written in clear, concise English.
- **Built-In i18n Targets ONLY**:
  1. **Web Admin UI (`web/admin/`) & Challenge Widget (`web/challenge/`)**: Route every user-facing string through compile-time typed locale dictionaries (`en`, `zh-CN`, extensible). Never hardcode display copy inside UI components.
  2. **README, User Guides & Website**: Keep [README.md](README.md) (`en`) + [README.zh-CN.md](README.zh-CN.md) (`zh-CN`), `docs/guide/{en,zh-CN}/`, `website/{docs,zh/docs}/`, and [deploy/silkgate.example.toml](deploy/silkgate.example.toml) synchronized whenever user-visible behavior or `silkgate.toml` keys change.

## 3. Non-Negotiable Engineering Guardrails & Session Continuity

1. **Zero Default Upstream Mutation & Zero False Positives**: Never mutate upstream HTML/JS/JSON served to verified humans by default (only explicit operator opt-in `security.auto_inject_sdk = true` may splice `<script src="/__silkgate/sdk.js">` into reverse-proxied `200 OK` HTML `<head>`); degrade ambiguous signals to the Level 2 Checkbox rather than issuing hard `403` blocks.
2. **Compiler & Architecture DAG Locks**: Workspace lints forbid `unsafe_code` (except justified WASM ABI exports) and deny `unwrap_used`, `expect_used`, `panic`, and `indexing_slicing`. `crates/silkgate/src/core/` MUST stay 100% free of network/control-plane imports (`crates/silkgate/tests/architecture.rs`).
3. **Living Documentation**: `docs/` describes ONLY the current system state and contracts; only `CHANGELOG.md` records historical version changes.
4. **Single-Command Verification Gate**: Always run `cargo xtask verify` (and `$agent-browser` when available for UI changes) before concluding an implementation task, and stop expanding scope once authorized requirements and checks pass.
5. **Context Continuity**: Across long tasks or compactions, preserve the user goal, authorization scope, active phase, loaded skills/constraints, exact verification commands/results against HEAD, and remaining verification gaps.
