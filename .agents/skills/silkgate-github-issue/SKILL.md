---
name: silkgate-github-issue
description: "Draft, create, triage, deduplicate, or reply to GitHub Issues (bugs, false positives, feature requests). Standalone debugging or code fixes do NOT auto-publish an Issue."
---

# SilkGate GitHub Issue Workflow

Follow [CONTRIBUTING.md](../../../CONTRIBUTING.md#2-filing-issues--community-communication-tone) whenever drafting, filing, updating, or replying to GitHub Issues.

## 1. Scope & Publishing Guardrails

- **Draft First Unless Authorized**: Automatic activation of this skill does NOT grant remote write permission. Only run `gh issue create` / `gh issue comment` / `gh issue edit` when the user explicitly asks to publish or update the remote Issue; otherwise return the ready-to-post English markdown draft in chat.
- **Target Repo Check**: Confirm `--repo` from user URLs or `git remote -v`, distinguishing upstream from personal forks. Never close, reopen, or relabel third-party Issues without explicit maintainer authorization.

## 2. Deduplication & Template Alignment

1. **Search Existing Issues & PRs**: Before filing or answering, search open and closed Issues/PRs for the same underlying symptom or root cause. Distinguish *"merged on `main`"* from *"shipped in a published release tag"*.
2. **Select the Matching Form**:
   - Crashes, proxy I/O, config reload, or Admin UI bugs -> [`.github/ISSUE_TEMPLATE/bug-report.yml`](../../../.github/ISSUE_TEMPLATE/bug-report.yml)
   - Real browsers, mobile dual-stack networks, SPAs, or SEO bots unexpectedly challenged -> [`.github/ISSUE_TEMPLATE/false-positive-report.yml`](../../../.github/ISSUE_TEMPLATE/false-positive-report.yml)
   - New capabilities or bot policies -> [`.github/ISSUE_TEMPLATE/feature-request.yml`](../../../.github/ISSUE_TEMPLATE/feature-request.yml)
3. **Structure & Completeness**: Follow the YAML template's `attributes.label` sections in order. Clearly separate observed behavior, expected behavior, SilkGate version/commit, proxy topology, and unverified root-cause hypotheses. Do not output raw YAML or placeholder checkboxes.
4. **Technical Triage**: When diagnosing root cause or proposing a fix inside an Issue reply, load [silkgate-dev](../silkgate-dev/SKILL.md) (and [silkgate-security](../silkgate-security/SKILL.md) for false-positive/bypass reports) first so recommendations respect module boundaries.

## 3. Mandatory Secret Redaction & Safe CLI Submission

- Strip `MASTER_SECRET`, `master.key` contents, raw cookie payloads, admin passwords, and sensitive internal hostnames/IPs from all logs and config snippets before drafting or posting.
- When authorized to publish, pass multi-line UTF-8 content via `--body-file` rather than inline shell escaping:

```bash
gh issue create --repo "$REPO" --title "$TITLE" --body-file "$BODY_FILE"
```

- Read back the created/updated URL to confirm remote state and report the link to the user.
