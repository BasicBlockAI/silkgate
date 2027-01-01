---
name: silkgate-release
description: "Plan versions, verify release readiness, draft bilingual release notes, audit binary/WASM/UI size budgets, tag releases, and recover failed builds for SilkGate."
---

# SilkGate Release Engineering

Use this skill for version planning, release-readiness checks, release notes, pre-release (`alpha`/`beta`/`rc`) or stable tagging, and release recovery. Routine local builds or service restarts are NOT releases.

## 1. Authorization & Channel Safety

- **Read-Only Readiness Check vs. Live Publish**: Evaluating *"Are we ready to release v0.1.0?"* or drafting release notes performs ZERO commits, tags, or remote pushes. Only commit version bumps, push Git tags, or publish GitHub Releases when explicitly authorized.
- **Channel Isolation**:
  - Stable releases (`vX.Y.Z`) and pre-releases (`vX.Y.Z-beta.N`, `vX.Y.Z-rc.N`) cut from `main`.
  - Pre-releases MUST be marked `--prerelease` on GitHub and MUST NEVER overwrite the `latest` GitHub Release badge or `latest` OCI/Docker container tag.
- **Immutable Published Tags**: Never force-move or delete an already public release tag. If a release fails *after* public tagging, cut the next patch/pre-release version (`vX.Y.Z+1` or `-rc.N+1`).

## 2. Mandatory Pre-Release Gate Checklist

Every release candidate MUST pass all five checks before tagging:

1. **Workspace Verification Gate**: `cargo xtask verify` and `npm --prefix website run build` pass with zero warnings on clean HEAD.
2. **Artifact Size & Footprint Budgets (`cargo xtask release --skip-assets`)**:
   - Browser WASM probe (`silkgate_wasm.wasm`): **`<= 16 KiB`** (`16,384 bytes`, zero plaintext probe names).
   - Challenge HTML / Dynamic API SDK (`sdk.js`): **`<= 4 KiB`** (`4,096 B`) / **`<= 3 KiB`** (`3,072 B`) gzipped.
   - Embedded Web Admin UI assets: **`<= 140 KiB`** (`143,360 B`) gzipped.
   - Stripped Linux static release binary (`silkgate`): **`<= 15 MiB`** (`15,728,640 bytes`, zero embedded path/toolchain metadata leaks).
3. **Container & Rootless Sanity**: Verify `deploy/Dockerfile` (rootless `UID 1000:1000`, `< 25 MiB` idle RSS) and `deploy/Dockerfile.nginx` (`silkgate-nginx` drop-in supervisor) build cleanly.
4. **Documentation & i18n Parity**: Confirm `README.md`, `README.zh-CN.md`, `docs/guide/en/`, `docs/guide/zh-CN/`, `website/{docs,zh/docs}/`, `deploy/silkgate.example.toml`, and UI locale dictionaries (`en`, `zh-CN`) match all shipped config keys and defaults.
5. **Security & Compatibility Disclosure**: Explicitly note any cookie wire-format changes, `silkgate.toml` schema additions, or Nginx header snippet updates in the upgrade notes.

## 3. Release Notes (`CHANGELOG.md`)

- Write clear, concise release notes under `## vX.Y.Z (YYYY-MM-DD)` in English, grouped into `Added`, `Changed`, `Fixed`, and `Security & Compatibility Notes`.
- Describe only actual user-observable changes since the previous tag—never dump raw `git log` noise.
- Remember: `CHANGELOG.md` is the ONLY file that records version history; all files under `docs/` remain strictly single-state living documentation.
