---
name: silkgate-dev
description: "SilkGate Rust backend, post-quantum cookie crypto, polymorphic WASM probe, proxy I/O, and adversarial verification guidelines. Always load when editing crates/ or xtask/."
---

# SilkGate Backend & Security Development Guide

Apply this guide (alongside `$rust-skills` and `$clean-code` if installed in your agent environment) for all work in `crates/` and `xtask/`. Idiomatic Rust error propagation (`Result<T, E>` with `?`, zero panics, and cohesive `15-60` line functions without artificial pass-through fragmentation) is mandatory across the workspace.

## 1. Crate & Module Boundaries

- **`crates/silkgate-proto` (`#![no_std]`)**: Shared wire structs, bytecode opcodes, stream-cipher obfuscation helpers, `RFC 6479` `ReplayWindow`, and fixed-size payload codecs used by BOTH the Linux server (`crates/silkgate`) and browser probe (`crates/silkgate-wasm`). Zero heap or OS dependencies.
- **`crates/silkgate-wasm` (`#![no_std]`, `wasm32-unknown-unknown`)**: Stack-based micro-VM interpreter, headless environment probes, and optional `X-Silkgate-Sig` per-request signer. Target binary budget: **`<= 16 KiB`** stripped. Never branch on `if is_bot` on the client (zero client oracle).
- **`crates/silkgate` (`Edition 2024`)**: Single cohesive server crate divided strictly into:
  - `src/core/`: Pure deterministic algorithms (`cookie`, `challenge`, `api_shield`, `bots`, `agent_readiness`, `gearbox`, `diagnostics`, `metrics`). **MUST NOT** import `hyper`, `rustls`, or `tokio::net`.
  - `src/proxy/`: Async network adapters (`Tokio + Rustls + Hyper 1.x`), 3-tier adaptive TLS/header fingerprint extractor, `FCrDNS` verifier with trusted-proxy checks, `ForwardAuth` endpoint, listener connection guards, and zero-buffer streaming reverse proxy (preserving `SSE` and `101 WebSocket` upgrades).
  - `src/admin/`: Embedded Web Admin API (`rust-embed`), atomic `silkgate.toml` read/write, and `ArcSwap` hot reload.

## 2. Rust 1.99+ & Edition 2024 Rules

- Every `.rs` file (including tests and `xtask`) MUST begin with a concise English `//!` module docstring stating its single responsibility and boundaries.
- **Edition 2024 reminders**:
  - `gen` is a reserved keyword in Edition 2024; never name variables or functions `gen` (use `generator` or `rng`).
  - `extern` blocks require `unsafe extern` if ever used (note: workspace forbids `unsafe_code` by default).
- **Lock-Free Hot Reload**: Always read runtime configuration through `ArcSwap<SilkGateConfig>` (`config.load()`). Never wrap hot-path configuration in a `Mutex` or `RwLock`.
- **Platform Hygiene**: Ship Linux-first (`x86_64` / `aarch64` static binaries & rootless `UID 1000` Docker), while keeping paths in `std::path::PathBuf` and gating Unix domain sockets behind `#[cfg(unix)]` so cross-platform compilation remains frictionless.

## 3. Human-Grade Modularity & Readability Standard

Write code shaped like a pragmatic senior systems engineer—split along genuine domain boundaries, never out of mechanical line-count anxiety:

- **Soft Targets vs. Anti-Extreme Hard Caps**:
  - **Files**: Aim naturally for `150-400` production lines per cohesive module. Hard guardrail in `tests/architecture.rs` triggers only on egregious "God files" (`> 700` production lines or `> 1,000` total lines; extract large test suites to a sibling `tests_*.rs` rather than trimming test coverage). Never treat the `700`-line CI ceiling as the target size—proactively split modules along real domain seams once they grow past `~450-500` lines.
  - **Functions**: Keep functions single-purpose and readable at a glance (typically `15-60` lines). Hard Clippy caps (`clippy.toml`) trigger only on runaway functions (`> 140` lines, cognitive complexity `> 30`, `> 7` arguments, or `> 3` boolean flags) so clean, flat `match` dispatch tables are never forced into awkward artificial fragments.
- **Self-Documenting Identifier Naming**:
  - Write full, clear English identifiers (`challenge`, `submission`, `telemetry`, `coalesced_count`, `approach_decel_score`, `header_value`, `config`, `accumulator`).
  - Standard domain acronyms (`ip`, `tls`, `url`, `uri`, `dns`, `ttl`, `rpm`, `id`, `ms`, `px`, `wasm`, `rgba`, `hkdf`, `aead`, `gcm`, `spa`, `sse`, `cdp`) are idiomatic; cryptic ad-hoc abbreviations (`rx`, `hk`, `cp`, `mp`, `coal`, `decel`, `chal`, `tel`, `hv`, `xrw`) are forbidden.
- **Fixed-Size Binary Unpacking (`indexing_slicing = "deny"`)**:
  - Unpack fixed-size wire payloads using `split_first()`, `split_first_chunk::<N>()`, `first_chunk::<N>()`, `last_chunk::<N>()`, or `.as_chunks::<N>()`. Never write element-by-element array destructuring walls (`let [b0, b1, ..., b44] = wire;`).
- **Context Structs Over Lint Suppression**:
  - Group cohesive parameters into a domain struct (e.g., `RequestSecurityContext`, `GateEvalInput`) instead of annotating functions with `#[expect(clippy::too_many_arguments)]`.

## 4. Zero-False-Positive Pre-Commit Checklist

Verify all four invariants before finishing any security or proxy change:

1. **Human Transparency**: Does a verified human receive 100% byte-identical upstream responses (including CSR SPAs, `SSE` streams, and strict `CSP` pages)?
2. **Mobile & Concurrency Safety**: Does cookie verification survive dual-stack IPv4/IPv6 (`Happy Eyeballs`) roaming, and does sequence replay checking tolerate out-of-order concurrent `Promise.all` requests via the `2,048`-packet sliding bitmap?
3. **Graceful Degradation**: Do ambiguous network/environment mismatches (e.g., corporate TLS inspection proxies or open DevTools) degrade to the Level 2 One-Click Checkbox rather than issuing a hard `403` block?
4. **Bounded Memory**: Are every `DashMap`, replay window, DNS cache, peer connection tracker, and log ring buffer strictly bounded in entry count?

## 5. Verification Loop

Always run:

```bash
cargo xtask verify
```

Do not consider a change complete until `cargo xtask verify` exits with code `0`.
