---
name: silkgate-github-pr
description: "Prepare, create, update, review, or reply to GitHub Pull Requests for SilkGate. Ordinary git commits or standalone debugging without PR context do NOT trigger PR creation."
---

# SilkGate Pull Request Collaboration

Follow [CONTRIBUTING.md](../../../CONTRIBUTING.md) together with this skill whenever preparing, opening, updating, reviewing, or replying to a Pull Request.

## 1. Authorization & Scope Boundaries

- **Read-Only by Default for Reviews**: Reviewing a PR or answering *"Can this be merged?"* is strictly read-only. Posting GitHub review comments, approving, requesting changes, pushing branches, or merging requires explicit user authorization in the current session.
- **Drafting vs. Publishing**: Preparing a PR title/body in chat performs zero remote writes. Creating a PR includes committing and pushing ONLY the authorized task changes—never merging.
- **Repository Resolution**: Confirm the target repository (`--repo`) and distinguish fork push remotes from upstream base branches (`main` by default).
- **Protected Governance**: A PR MUST NOT weaken `AGENTS.md`, `.agents/skills/**`, `[workspace.lints]`, or `tests/architecture.rs` to silence a failing check.

## 2. Mode-Specific Execution

| Action | Required Procedure |
| :--- | :--- |
| **Drafting / polishing PR title & body only** | Inspect current diff against `.github/pull_request_template.md` and [AI Assistance Disclosure](../../../CONTRIBUTING.md#3-pull-request-workflow--ai-disclosure). Format title in English Conventional Commits (e.g., `feat(core): add sliding replay bitmap`). Do not modify code. |
| **Creating or updating a PR** | Run self-review via [silkgate-dev](../silkgate-dev/SKILL.md) (plus [silkgate-ui](../silkgate-ui/SKILL.md) / [silkgate-security](../silkgate-security/SKILL.md) when applicable). Ensure `cargo xtask verify` passes on HEAD, multilingual docs (`en` + `zh-CN`) and i18n dictionaries match, and UI screenshots exist where relevant. Pass multi-line bodies via `gh pr create --repo "$REPO" --title "$TITLE" --body-file "$FILE"`. |
| **Reviewing a PR** | Inspect the full diff, callers/callees, and test coverage against [Code Review Standards](../../../CONTRIBUTING.md#4-code-review-standards--triage-taxonomy). Check open/closed PRs and Issues for duplicates by actual behavior, not just title. |
| **Replying to PR review comments** | Read the full thread context, verify the code change or rationale on HEAD, and reply concisely in English per [GitHub Reply Tone](../../../CONTRIBUTING.md#github-reply-tone). |

## 3. Structured Review Output Format

1. **Problem & Direction Verdict**: State first whether the reported problem is valid (`Valid` / `Partially Valid` / `Not Reproducible` / `Insufficient Evidence`) and whether the architectural approach fits SilkGate.
2. **Categorized Findings** (omit empty categories; never invent nitpicks to pad a clean review):
   - **Must Fix**: Concrete defects, security bypasses, false-positive risks, unbounded memory growth, or contract violations (`file:line`, trigger scenario, impact, minimal fix).
   - **Suggestion**: Optional clarity, naming, or local ergonomic improvements (non-blocking).
   - **Verification Gap**: Unverified proxy topologies, browsers, or missing UI verification.
3. **Scope Note**: State exact commands verified. Never describe passing automated checks or clean AI review as maintainer merge approval.
