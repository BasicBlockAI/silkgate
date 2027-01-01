# Contributing & Review Standards

Contributions to SilkGate must solve a verified problem while preserving our non-negotiable guarantees: **zero false positives for legitimate humans, zero default upstream HTML/JS/JSON mutation, sub-microsecond hot-path determinism, and ultra-small binary/WASM budgets**.

Authors, automated checks, and AI/human reviewers apply this exact same standard. Module boundaries and embedded UI / i18n contracts live in [docs/architecture.md](docs/architecture.md).

---

## 1. Evidence-First Problem & Design Basis

Before writing code, opening a PR, or proposing a rule exception:

1. **Verify the Symptom & Root Cause**: Distinguish the deployed version, current `main` behavior, proxy topology (Standalone HTTPS vs. behind Nginx vs. behind terminating CDN), and the intended change. Never treat an unverified hypothesis or third-party workaround as ground truth.
2. **Upstream & Protocol Authority**: When handling TLS handshakes (`Rustls`), HTTP/1.1 & HTTP/2 (`Hyper 1.x`), `SSE`, `WebSocket` (`101 Upgrade`), `FCrDNS`, or browser standards (`Fetch Metadata`, `Shadow DOM`, `Content-Security-Policy`), verify against official RFCs and browser engine behavior. Default to transparent forwarding and minimal adaptation.
3. **Evaluate Dual-Sided Risk**: For every anti-bot check, fallback, or rate threshold, explicitly evaluate BOTH:
   - What concrete automated attack vector it stops; AND
   - Which legitimate traffic could accidentally hit it (e.g., dual-stack IPv4/IPv6 `Happy Eyeballs` mobile roaming, corporate TLS-inspecting proxies, Brave/Firefox privacy protections, password managers, Next.js `<Link>` prefetching, or parallel SPA `Promise.all` bursts).

---

## 2. Filing Issues & Community Communication Tone

### Issue Templates
Select the matching form under `.github/ISSUE_TEMPLATE/`:
- **Bug Report** (`bug-report.yml`): Functional crashes, proxy forwarding regressions, config reload errors, or Admin UI bugs.
- **False-Positive / Site Compatibility Report** (`false-positive-report.yml`): Legitimate browsers, mobile networks, SPAs, or verified SEO crawlers unexpectedly challenged or blocked.
- **Feature Request** (`feature-request.yml`): Concrete use cases, operational pain points, and desired behavior.

**Redaction Rule**: Include only the minimal sanitized config/header snippet required to reproduce. Never upload `MASTER_SECRET`, `master.key`, raw pass cookie secrets, or private tokens.

### GitHub Reply Tone
- Reply in clear, concise, direct, and respectful English. Lead with the factual answer or actionable step.
- Separate verified reproduction results from code inference. Ask follow-up questions ONLY when missing information directly changes the diagnosis and cannot be checked locally.

---

## 3. Pull Request Workflow & AI Disclosure

- **Focused Scope**: One logical feature or fix together with its regression tests per PR. Keep unrelated refactors, formatting sweeps, or dependency bumps separate.
- **Language & Commits**:
  - Code, comments (`//!` and `///`), internal specs, commit messages, and PR titles MUST be 100% English.
  - Commit messages and PR titles follow **Conventional Commits** (e.g., `feat(core): bind 60-char pass cookie to adaptive TLS profile`, `fix(proxy): preserve chunked SSE flush behind ForwardAuth`).
  - When user-facing behavior or `silkgate.toml` keys change, update `README.md` + `README.zh-CN.md`, `website/{docs,zh/docs}/`, `docs/guide/{en,zh-CN}/`, and `deploy/silkgate.example.toml` in the same PR (`crates/silkgate/tests/doc_sync.rs` verifies schema parity and TOML examples automatically).
  - When Web Admin or Challenge UI copy changes, update all typed locale dictionaries (`en`, `zh-CN`) and verify real browser rendering (`en` + `zh-CN`, light/dark where relevant).
- **Protected Governance Files**: Changes to `Cargo.toml [workspace.lints]` or `crates/silkgate/tests/architecture.rs` MUST NOT weaken safety gates simply to make a build pass.
- **AI Assistance Disclosure**:
  - Commits co-authored with an AI agent include `Co-authored-by: <Agent/Model Name> <email>` alongside human authors.
  - PR descriptions state the exact model identifier used (e.g., `Claude Opus 4.6`, `GPT-5`, `Gemini 2.5 Pro`)—never just a generic IDE/CLI wrapper name—and summarize what was human-verified vs. automated.

---

## 4. Code Review Standards & Triage Taxonomy

Reviews evaluate **whether the underlying problem is valid**, **whether the approach respects SilkGate's architecture**, and **whether implementation & verification are complete**. Passing CI never substitutes for architectural reasoning.

| Dimension | Key Review Checks |
| :--- | :--- |
| **Architecture & DAG** | Respects `proto -> core -> proxy/admin` one-way flow; zero network/OS imports in `core/`; single source of truth for config (`ArcSwap`). |
| **Zero False Positives** | Ambiguous signals degrade to Level 2 Checkbox instead of hard `403`; dual-stack IPv4/IPv6, multi-tab concurrency, and CSR SPAs remain unbroken. |
| **Security & Crypto** | Trusted-proxy boundary enforced before reading `X-Forwarded-For`; zero client-side `if is_bot` oracle in WASM; checked arithmetic at input boundaries; zero secret leakage in logs. |
| **Performance & Budgets** | Lock-free `ArcSwap` policy reads & atomic counters; capacity-bounded sharded state with zero unbounded allocations; stripped WASM `<= 16 KiB`; Admin UI `<= 140 KiB` gzipped. |
| **UI & i18n** | Zero hardcoded UI strings in components; keyboard (`Tab + Space`) & touch accessibility preserved. |
| **Living Documentation** | Docs describe ONLY the current system state (no historical changelog prose inside `docs/`); `en` and `zh-CN` user guides remain synchronized. |

Categorize every review finding explicitly into one of three buckets (do not pad empty reviews):
1. **Must Fix**: Concrete bugs, security bypasses, false-positive regressions, unbounded memory risks, or violations of architecture/lint contracts. Cite `file:line`, trigger scenario, impact, and minimal fix.
2. **Suggestion**: Non-blocking readability, naming, or local simplification ideas. Personal style preferences must never block a valid PR.
3. **Verification Gap**: Scenarios, proxy topologies, or UI states not yet backed by test or runtime evidence.

---

## 5. Verification & Stopping Criteria

Run the single-command gate before concluding development or review:

```bash
cargo xtask verify
```

- Skipped tests do not count as passing.
- Build success does not substitute for runtime behavior verification on proxy/UI changes.
- Once the authorized scope passes implementation, self-review, and required verification—stop expanding scope and report exact commands run, results, and any remaining verification gaps.
