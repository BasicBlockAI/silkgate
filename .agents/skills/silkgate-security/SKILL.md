---
name: silkgate-security
description: "Author, audit, or red-team SilkGate cryptographic cookies, polymorphic WASM probes, TLS fingerprint bindings, FCrDNS checks, rate limits, and false-positive protections."
---

# SilkGate Adversarial Security & Zero-False-Positive Audit Guide

Load this skill alongside [silkgate-dev](../silkgate-dev/SKILL.md) (and `$constant-time-analysis` / `$zeroize-audit` if available in your environment when touching cryptographic tag checks, key derivation, or secret wiping) whenever modifying or reviewing:
- Cookie cryptography (`HKDF-SHA384`, `AES-256-GCM`, epoch rotation, `MASTER_SECRET` persistence)
- Browser WASM micro-VM opcodes, string stream-encryption, or headless probes
- Per-request dynamic API signing (`/__silkgate/sdk.js`, `RFC 6479` `ReplayWindow`)
- Adaptive TLS / Nginx `$ssl_ciphers` & `$ssl_curves` fingerprinting, `FCrDNS`, or `X-Forwarded-For` trust boundaries
- Auto-Gearbox, per-session rate limiters, or listener connection bulkheads

## 1. Cryptographic & Wire Invariants

1. **Kerckhoffs's Principle**: Assume the attacker has `git clone`d the entire open-source SilkGate repository. Security MUST rely solely on `MASTER_SECRET` + per-instance/hourly seeded polymorphism + server-side one-time nonces—never on static hardcoded magic numbers.
2. **Zero Client Oracle**: Client WASM (`crates/silkgate-wasm`) MUST NEVER execute `if is_bot { reject() }`. It unconditionally folds all probe measurements and the server `Nonce` into an authenticated `64-byte` sealed payload; all pass/escalate verdicts execute inside server memory (`< 1 us`) without revealing which probe failed to the visitor.
3. **Stateless Inline Challenge Tokens**: Never store pending challenge nonces in a shared browser cookie (prevents parallel-tab clobbering reload loops). Bind `challenge_token` to `(nonce_id, issued_at_ms, tls_profile_hash)` with a strict TTL and server-side single-use replay table committed atomically after proof verification.
4. **Trusted Proxy Boundary First**: Never inspect `X-Forwarded-For`, `Forwarded`, `X-Real-IP`, `real_ip_header`, or `X-Silkgate-TLS-*` headers unless the physical peer socket matches `server.trusted_proxies` (loopback, Unix domain socket, or explicit CDN CIDRs). Otherwise spoofing `X-Forwarded-For: 66.249.66.1` bypasses `FCrDNS`.

## 2. Mandatory Red-Team vs. Blue-Team Matrix

Every new detection probe, signature check, or rate rule MUST be tested against BOTH columns:

| Blue Team (MUST Pass with `0%` Friction / Breakage) | Red Team (MUST Catch / Escalate / Reject) |
| :--- | :--- |
| Dual-stack iPhone/Android switching IPv6 <-> IPv4 (`Happy Eyeballs`) or Wi-Fi <-> 5G | Exporting a real Chrome pass cookie into Python `requests`, `curl`, or Go scraper |
| `Promise.all` firing 50 out-of-order concurrent `fetch()` requests across multiple open tabs | Replaying a captured `POST /__silkgate/verify` or `X-Silkgate-Sig` packet a second time |
| `Brave` (Shields Up Canvas/Audio noise), Firefox ETP Strict, `uBlock Origin`, `1Password` | `Playwright` / `Puppeteer` + `stealth` (`Window` vs. `Blob WebWorker` mismatch, `SwiftShader`, CDP side channels) |
| Corporate employee behind SSL-inspecting proxy (degrades gently to Level 2 Checkbox, NEVER `403`) | Python `OpenSSL` / Go `crypto/tls` claiming Chrome `User-Agent` (cross-layer TLS downgrade/cipher mismatch) |
| Pure CSR React/Vue `<div id="root">` SPA & quiet `SSE` (`text/event-stream`) / `101 WebSocket` streams | Fake `Googlebot` UA failing `FCrDNS` `PTR -> A/AAAA` round-trip, or rogue remote CIDR feed advertising `/0` |

## 3. Fuzzing & Bounded Resource Discipline

- Add `proptest` / malformed-byte tests for every binary parser (`silkgate-proto`, cookie decoder, signature header parser) proving zero panics and checked arithmetic on arbitrary adversarial bytes.
- Enforce hard capacity caps and TTL eviction on `VerifiedCookieCache`, `ReplayWindow` tables, challenge nonce tables, `SessionRouteRateLimiter`, `FCrDNS` caches, `AdminAuthGuard` login queues, and `JSONL` event-log rings.
