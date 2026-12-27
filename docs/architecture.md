# SilkGate — Comprehensive Architecture & Technical Specification

> **Positioning**: An ultra-lightweight (`< 10 MiB` single static binary), zero-intrusion **AI & Bot Traffic Gateway** written in pure Rust (`Tokio + Rustls + Hyper 1.x`, `Edition 2024`, Rust `1.99+` / LLVM 23).

This document is the authoritative architecture and wire specification for **SilkGate**:
- **Core System Baseline**: Stateless `60-char` (`45-byte`) AEAD adaptive TLS-bound pass cookies (with optional RFC 6265 subdomain-safe `cookie_domain` sharing), `#![no_std]` in-WASM browser-stack & `64-byte` sealed-checkbox micro-VM gate (`< 16 KiB`, NAT-safe stateless token admission, background zero-delay asymmetric Checkbox puzzle, server-negotiated 10-language visitor UI + `<noscript>` notice + optional `[challenge]` appeal email & `Impressum` legal footer), opt-in zero-backend-code `/__silkgate/sdk.js` (`< 2 KiB` gzipped) per-request `X-Silkgate-Sig` dynamic API signing (`SipHash-2-4-128` Encrypt-then-MAC + `RFC 6479` `2,048`-packet `ReplayWindow`), opt-in NAT-safe per-session (`session_id`) route rate limiting (`session_rpm`), opt-in `protection_mode = "observe"` dry-run onboarding mode, opt-in `O(log N)` (`~15 ns`) `allow_ips` / `deny_ips` IP/CIDR access control, zero-trust `FCrDNS` + official CIDR crawler verification, zero-account offline `.mmdb` ASN/Country intelligence (`silkgate geoip update`) with automatic `Silent -> Checkbox` cloud-datacenter ASN escalation, opt-in unspoofable `X-Silkgate-*` upstream identity & `GeoIP`/ASN headers (`expose_identity_headers`), opt-in **`[Experimental]` Origin-Aware Auto-Gearbox** (`Dual-EWMA` + Schmitt trigger), streaming `Hyper 1.x + Rustls` reverse proxy across `http://`, `https://` (Nginx-style `Host`/`SNI` controls, custom internal CA, or opt-in self-signed skip-verify), and `unix://` domain-socket origins (`SSE` & `101 WebSocket`), dual-dialect `ForwardAuth` sidecar (`silkgate init --nginx | --caddy | --traefik`), `SIGHUP` zero-downtime hot reload, built-in container self-probe (`silkgate healthcheck`), rolling 60s & Prometheus telemetry, `silkgate top`, and embedded zero-DB bilingual (`en` / `zh-CN`) Web Admin (`< 100 KiB` gzipped).

---

## 1. System Scope & Architectural Boundaries

### 1.1 Architectural Role
SilkGate operates at Layer 7 in front of web origins and APIs (either directly terminating HTTPS on `:443`, chained behind local Nginx/Caddy over HTTP or a Unix domain socket, or acting as a `ForwardAuth` decision engine):
- **Browser & Protocol Verification**: Evaluates first-time browser requests with a same-origin `#![no_std]` WebAssembly micro-VM (`<= 16 KiB` stripped, `< 15 ms` local execution without client-side Proof-of-Work hashing) and an accessible closed Shadow-DOM one-click checkbox when signals are ambiguous.
- **Stateless Protocol-Bound Session Passes**: Mints `60-char` (`45-byte`) symmetric `HKDF-SHA384 + AES-256-GCM` pass cookies bound to the available TLS handshake or HTTP client profile (`~100 ns` repeat verification), tolerating IPv4/IPv6 dual-stack switching and mobile network handovers by default while rejecting cross-tool cookie export when protocol profiles differ.
- **Per-Session Quotas & Dynamic API Request Signing**: Enforces per-`session_id` route rate limits (`session_rpm`) so users sharing an office or campus NAT egress do not share a single IP quota, and optionally verifies single-use `X-Silkgate-Sig` request headers (`/__silkgate/sdk.js`, `< 2 KiB` gzipped) across a `2,048`-packet per-tab sliding replay window (`~150 ns`).
- **Single-Binary Control Plane**: Embeds the bilingual (`en` / `zh-CN`) Web Admin UI (`< 100 KiB` gzipped) directly on the main listener under a random 18-character sub-path with zero-restart `ArcSwap` hot reload and zero external database or Redis dependencies.

### 1.2 Explicit Non-Goals
- **Not a Global Static Caching CDN or Volumetric L3/L4 DDoS Scrubber**: Static asset edge caching and volumetric L3/L4 bandwidth scrubbing remain the responsibility of upstream CDNs or network providers, which compose cleanly in front of SilkGate.
- **Not a Request-Body SQLi / XSS Payload WAF**: SilkGate inspects transport metadata, protocol fingerprints, crawler identities, and verification proofs without buffering or parsing arbitrary upstream request/response bodies.
- **No Native Mobile App SDKs**: Non-browser callers (native iOS/Android apps, mini-programs, payment webhooks, and server-to-server integrations) are exempted declaratively via top-ordered `level = "exempt"` routes, `allow_ips`, or `X-Silkgate-Bypass` tokens while retaining origin authentication.
- **No LLMs or Blocking Disk/Network I/O on the Hot Path**: Hot-path policy reads use wait-free `ArcSwap` snapshots and in-memory bounded caches (`FCrDNS` lookups run asynchronously off-band with Singleflight deduplication).

---

## 2. Core Engineering Invariants

Every module upholds these operational invariants:

1. **No Global Per-Session Page-View Caps**: Legitimate SPAs (such as viewport `<Link>` prefetching, photo galleries loading hundreds of thumbnails, or live dashboards) issue bursts of parallel requests. SilkGate never revokes a valid pass based on total page count; high-cost endpoints opt into explicit per-route `[[routes]] session_rpm` quotas instead.
2. **Single-Shot HTTP `POST` Verification**: Browser challenge submissions use a standard `HTTP POST` (`/ __silkgate/verify`) rather than a WebSocket handshake, avoiding extra round trips on high-latency mobile links and `Upgrade`-header misconfigurations behind intermediate proxies.
3. **Passive Origin Latency Observation**: Origin latency is sampled passively for diagnostics and the optional `[gearbox]` Dual-EWMA baseline (`SSE` and `101 WebSocket` streams excluded) without serializing concurrent requests from normal sessions.
4. **Zero Upstream Payload Mutation**: Verified human traffic is streamed byte-for-byte untouched—preserving React/Vue SSR hydration markup, streaming `text/event-stream` (`SSE`) flushes, `101 WebSocket` upgrades, and strict `Content-Security-Policy` headers.
5. **Inline Stateless Challenge Tokens & Cookie-Drop Circuit Breaker**: Pending challenge nonces (`challenge_token`) are encrypted and embedded inline inside the challenge page rather than stored in a shared temporary cookie that parallel tabs could overwrite. If cookies are disabled in the browser or stripped by an upstream proxy, a `cookieEnabled` + `sessionStorage` guard halts reload loops cleanly.
6. **RFC-Grounded Protocol Exemptions Only**: Protected routes default to zero-trust verification regardless of `User-Agent` prefix. Automatic unauthenticated exemptions are limited strictly to standard wire handshakes (RFC 9309 `/robots.txt`, RFC 9116 `/.well-known/security.txt`, single-segment RFC 8555 `/.well-known/acme-challenge/<token>`, W3C CORS `OPTIONS` preflights, Git Smart HTTP), operator-overridable catch-all static media extensions (`security.exempt_static_assets`), or `FCrDNS` / CIDR-verified crawlers. Application-specific callbacks (`/rss.xml`, `/api/webhook/*`) live exclusively in `[[routes]]`.
7. **Linux-First Static Delivery, Portable Pure-Rust Core**: Official prebuilt binaries target Linux (`x86_64` and `aarch64` static `musl` + `mimalloc` ELF and rootless `UID 1000` containers), while keeping file paths in `std::path::PathBuf` and gating Unix domain sockets behind `#[cfg(unix)]`.

---

## 3. End-to-End Request Pipeline & Deployment Topologies

```mermaid
flowchart TD
    Req["Incoming HTTP/HTTPS Request"] --> TrustIP["0. Trusted Proxy Check<br/>(Resolve true Client IP & TLS headers safely)"]
    TrustIP --> FastExempt{"1. RFC / Route Exemption?<br/>(Explicit [[routes]] / ACME HTTP-01 / CORS Preflight / Git / Static Media)"}
    FastExempt -- "Yes (0ms)" --> Origin["Upstream Origin Server<br/>(Zero-buffer HTTP / SSE / 101 WebSocket)"]

    FastExempt -- "No" --> CookieVerify{"2. Valid 60-Char (45B) Pass Cookie?<br/>(HKDF Adaptive TLS Profile + AES-256-GCM, ~100ns)"}
    CookieVerify -- "Valid (or SPA Expired Grace)" --> ApiSig{"Dynamic API Sig Required<br/>on this route?"}
    ApiSig -- "No (99.9% traffic)" --> SessionLimit["Optional Per-Session Route Rate Limit (session_rpm)"]
    ApiSig -- "Yes" --> ReplayCheck["Verify X-Silkgate-Sig + 2048-Packet Tab Replay Bitmap (~150ns)"]
    ReplayCheck -- "Valid" --> SessionLimit
    SessionLimit --> Origin

    CookieVerify -- "Missing / Profile Mismatch" --> BotClassify{"3. Verified Machine / Crawler?<br/>(Cached FCrDNS / Official CIDR)"}
    BotClassify -- "Allowed SEO / AI Search / Social Preview" --> Origin
    BotClassify -- "Denied AI Training / Spoofed Crawler" --> Deny403["403 Forbidden (or Observe Log)"]

    BotClassify -- "Unverified Visitor" --> Gearbox["4. Route Policy + Datacenter ASN / Auto-Gearbox Step-Up"]
    Gearbox -- "Level 1: Silent" --> WasmGate["Same-Origin <=16 KiB Polymorphic WASM Gate (<15ms, 200ms zero-flash)"]
    Gearbox -- "Level 2: Interactive" --> CheckboxGate["Closed Shadow-DOM One-Click Checkbox (Mouse/Touch/Keyboard)"]

    WasmGate -- "0 Hard Vetoes" --> Mint["Mint 60-Char (45B) Protocol-Bound Pass Cookie"]
    WasmGate -- "Veto Hit / TLS Mismatch" --> CheckboxGate
    CheckboxGate -- "Verified (<1us)" --> Mint
```

### Supported Deployment Topologies
0. **Drop-In All-in-One `silkgate-nginx` Container (`deploy/Dockerfile.nginx` + `silkgate nginx supervise`)**:
   - Layers the single `PT_INTERP`-free static `silkgate` binary onto any official `nginx` image (`alpine` or Debian across `amd64`/`arm64`) with zero custom Nginx C compilation. Weaves a read-only runtime configuration tree under `/run/silkgate/nginx` wiring `auth_request /__silkgate/auth`, Tier-2 `$ssl_ciphers`/`$ssl_curves` passthrough, and the same-port secret `/<18-char-slug>/` Web Admin over pooled `unix:/run/silkgate/silkgate.sock` (starting in `protection_mode = "observe"` by default and persisting `/var/lib/silkgate`).
1. **Sidecar `ForwardAuth` Mode (`Nginx auth_request` / `Caddy forward_auth` / `Traefik` / `Ingress-NGINX`)**:
   - Exposes `GET /__silkgate/auth` with explicit per-integration metadata authority: default `Nginx auth_request` subrequest dialect (`X-Original-URI` + `X-Original-Method`, returning `200` / `401` / `403`, mapping `429` via `X-Silkgate-Retry-After` so Nginx never hits `500 auth request unexpected status`, emitting `X-Silkgate-Challenge-Url` exclusively for HTML browser navigations, and emitting `403` + `X-Silkgate-Mitigated: challenge` externally via `@__silkgate_unauthorized`) and explicit `?dialect=caddy` / `?dialect=traefik` / `?mode=redirect` dialect (`X-Forwarded-Uri` + `X-Forwarded-Method`, emitting `302 Found` redirects on HTML navigations, `403 JSON` + `X-Silkgate-Mitigated: challenge` on async `fetch/XHR`, and native `429` on session rate limits). Missing, conflicting, or cross-convention headers fail closed instead of falling back to `"/"`.
   - `silkgate init <--nginx | --caddy | --traefik>` prints ready-to-paste snippets sanitizing competing forwarded-URI headers, stripping `X-Silkgate-Bypass` / `X-Silkgate-Sig` and client-spoofed `X-Silkgate-*` headers before origin forwarding, propagating authoritative `X-Silkgate-*` identity headers, and delivering silent-renewal cookies where the proxy middleware supports browser response cookie forwarding (`Nginx auth_request_set` and Traefik v3 `addAuthCookiesToResponse`; Caddy `forward_auth` copies headers to the upstream request only, so mid-session silent renewal requires reverse-proxy chaining).
2. **Local Chain Reverse Proxy (`HTTP` or `#[cfg(unix)]` Unix Domain Socket Listener & Origin)**:
   - Sits directly behind local Nginx/Caddy over `unix_socket = "/run/silkgate/silkgate.sock"` and/or forwards upstream directly to `target = "unix:///run/app/origin.sock"` (or internal `https://` origins with `preserve_host`, `target_host`, `target_sni`, `target_ca_cert_file`, and `target_insecure_skip_verify`) with zero TCP loopback port overhead.
3. **Standalone Public HTTPS Reverse Proxy**:
   - Terminates TLS 1.3 (`h2` and `http/1.1` ALPN, coalescing split RFC 9113 §8.2.3 HTTP/2 `Cookie` headers before HTTP/1.1 forwarding) directly via `Rustls` (enabling hybrid key exchange `X25519MLKEM768` from configured PEM `cert_file` / `key_file` while natively passing through RFC 8555 `/.well-known/acme-challenge/<token>` for external `Certbot` / `acme.sh` renewals) and extracts raw `ClientHello` fingerprints natively.

---

## 4. Stateless 60-Char (`45-Byte`) AEAD Pass Cookie & 3-Tier Adaptive Binding

### 4.1 Symmetric `HKDF-SHA384 + AES-256-GCM` Key Hierarchy (`~100 ns` Verification)
Avoids asymmetric `Ed25519` JWT verification overhead and bulky multi-kilobyte asymmetric cookie headers while keeping pass-cookie verification portable across nodes without an external database:

1. **Master Secret Persistence**: `MASTER_SECRET` (`32 bytes`) is loaded from `SILKGATE_MASTER_SECRET` or auto-generated and persisted (`0600` permissions) at `security.master_secret_file`. Guarantees **zero-drop pass cookies across restarts and multi-container horizontal scaling** without Redis (while single-use challenge nonces, per-tab `X-Silkgate-Sig` replay windows, and `session_rpm` counters remain bounded instance-local memory structures; pair multi-node deployments with session/cookie affinity or per-instance rate budgets when cluster-wide replay/quota non-duplication is required).
2. **Hourly Epoch Key**:
   $$K_{\text{epoch}}(h) = \text{HKDF-SHA384}(\text{MASTER\_SECRET},\; \text{"sg-epoch"} \parallel h_{\text{u64}})$$
   where $h = \lfloor \text{unix\_ts} / 3600 \rfloor$. Verification accepts $h$ and $h - 1$ for seamless hourly rollover.
3. **Per-Cookie Derived Key with Adaptive Protocol Binding**:
   $$K_{\text{cookie}} = \text{HKDF-SHA384}(K_{\text{epoch}}(h),\; \text{Salt}_{16\text{B}} \parallel H_{\text{proto}})$$
4. **Compact Wire Layout (`45 bytes` binary -> `60 chars` Base64url without padding)**:
   - `epoch_lsb (1B)` + `salt (16B)` + `payload_ciphertext (12B)` + `aes_256_gcm_tag (16B)` = **`45 bytes` (`60` Base64url characters)**!
   - *(Note: Because each `K_cookie` is uniquely derived from a fresh cryptographic `16-byte` random `salt` via HKDF, a fixed deterministic 96-bit nonce `[0u8; 12]` per unique single-use `K_cookie` is cryptographically sound under NIST SP 800-38D, saving 12 bytes on the wire!)*
   - Encrypted `12-byte` plaintext struct: `{ expires_at_unix: u32, session_id: u64 }`, paired with an HKDF-authenticated step-up assurance tier (`GateLevel::Silent` vs. `GateLevel::Checkbox`) so a `Silent` pass automatically steps up to `Checkbox` on `level = "checkbox"` routes and upgrades in place while preserving `session_id`.

### 4.2 Three-Tier Adaptive Protocol Fingerprint ($H_{\text{proto}}$) & Mobile Dual-Stack Safety
SilkGate computes $H_{\text{proto}}$ automatically from the richest signal available on the connection:
- **Tier 1 (Standalone `Rustls`)**: Hash of raw `ClientHello` cipher-suite order (filtering dynamic GREASE values to canonical GREASE presence flag), supported elliptic-curve/KEM groups order, ALPN (`h2` vs. `http/1.1`), and browser `User-Agent + Sec-CH-UA` family. Automatically skipped when the physical TCP peer belongs to `server.trusted_proxies` and forwards an outer client request (so HTTPS origin pulls from an upstream CDN or internal proxy never mistake the CDN/proxy `ClientHello` for the visitor's browser).
- **Tier 2 (Behind Trusted Reverse Proxy via `X-Silkgate-TLS-*`)**: Hash of reverse-proxy TLS handshake traits (`X-Silkgate-TLS-Ciphers` + `X-Silkgate-TLS-Curves` + `X-Silkgate-HTTP-Proto` + `User-Agent + Accept-Encoding`, matched case-insensitively across Nginx `$ssl_ciphers`/`$ssl_curves`, HAProxy `ssl_fc_*`, Envoy, OpenResty, and Apache). **Requires zero third-party proxy C modules** and defeats same-machine Cookie export from Chrome (`X25519MLKEM768` + `HTTP/2.0`) into Python `requests` / `curl` (`OpenSSL` curves + `HTTP/1.1`). When `X-Silkgate-TLS-Peer` (`$remote_addr` on the TLS-terminating Nginx) identifies an intermediate `server.trusted_proxies` hop corroborated in the right-hand `X-Forwarded-For` / `Forwarded` chain (e.g. a TLS-terminating CDN doing HTTPS origin pulls into `silkgate-nginx`), SilkGate automatically skips the CDN's back-to-origin OpenSSL traits and falls back cleanly to Tier 3.
- **Tier 3 (Behind Terminating Public CDN or Minimal Proxy)**: Smoothly falls back to `User-Agent + Sec-CH-UA* + Accept-Encoding` algorithm order (`zstd, br, gzip` vs. `gzip, deflate`).
- **Dual-Stack IPv4/IPv6 (`Happy Eyeballs`), High-Speed Roaming & Orthogonal Anti-Pool Design**:
  - By default (`strict_ip_binding = false`), IP address is **omitted** from $H_{\text{proto}}$ with **zero magic subnet-count revocation thresholds**—so phones and laptops switching across IPv6, IPv4, Wi-Fi, 5G, high-speed rail CGNAT handovers, multi-WAN NAT pools, or privacy relays preserve their existing pass cookie as long as $H_{\text{proto}}$ stays consistent, while repeat hits verify in `~100 ns` via a bounded `16,384`-entry sharded `VerifiedCookieCache`.
  - Distributed proxy-pool cookie sharing gains zero throughput advantage on a SilkGate instance: cross-tool export is blocked cryptographically by $H_{\text{proto}}$, multi-IP fan-out shares the single `session_id`'s instance `session_rpm` quota (`1,000` proxy IPs sharing `1` cookie still share `1` session's RPM budget on that node), high-value APIs enforce monotonic `X-Silkgate-Sig` `ReplayWindow` sequence numbers via `sdk.js`, and strict `/24` (IPv4) / `/48` (IPv6) subnet lock remains available as a pure stateless `HKDF` input via `security.strict_ip_binding = true`.
- **RFC 6265 Subdomain-Safe `cookie_domain` Sharing**:
  - Defaults to `None` (strict Host-only cookie). When `security.cookie_domain` is configured (e.g. `"example.com"`), startup validation rejects bare TLDs (`"com"`), `"localhost"`, or IP literals, and runtime `Set-Cookie` emission attaches `; Domain=example.com` **only** when the effective client `Host` equals `example.com` or ends with `.example.com`—enabling single-pass verification across `www.example.com` and `api.example.com` while blocking spoofed-`Host` cookie tossing.

---

## 5. High-ROI Sub-15ms WASM Gate & Multi-Tier Challenge Engine

### 5.1 First-Visit Lifecycle & Zero-Flash UX (`< 120 ms` End-to-End)
1. Unverified browser requests `/article/1` -> SilkGate serves a self-contained challenge response on the existing TCP/TLS connection (`0` cross-origin DNS/TLS handshakes: `< 4 KiB` gzipped HTML/CSS/JS shell template plus the embedded `~15.6 KiB` `#![no_std]` WASM micro-probe, `~21 KB` Base64 inline) containing an inline `10s` encrypted `challenge_token` (`AES-256-GCM(K_epoch, { nonce_id, issued_at_ms, H_proto })`).
2. CSS applies `opacity: 0; animation-delay: 200ms` before showing any status card.
3. Browser compiles the WASM probe (`~2 ms`), executes the environment audit (`~10 ms`), `POST`s the sealed proof to `/__silkgate/verify`, receives `Set-Cookie`, and calls `location.replace()`—typically completing in **`~80-120 ms`** on low-RTT links before the `200ms` reveal timer fires.

### 5.2 Multi-Layer Browser & Protocol Verification (`< 15 ms` Local Execution, Privacy-Browser Compatible)
Avoids Canvas/Audio user-uniqueness fingerprinting that commonly triggers anti-fingerprinting randomization in `Brave` or Firefox ETP:
1. **Cross-Thread Execution Parity**: Audits main-thread vs. worker execution contexts inside WASM to detect main-window environment monkey-patching frameworks.
2. **Rendering & Layout Engine Integrity**: Distinguishes real browser GPU/compositor and native C++ layout engines from headless container software rasterizers and lightweight DOM emulators.
3. **Automation Control Side-Channel Audit**: Detects active automation-protocol instrumentation hooks and degrades gently to the Level 2 Checkbox so developers working with DevTools open are never hard-blocked.
4. **Cross-Layer TLS Handshake vs. Claimed Browser Check (In-Memory Server-Side)**: Detects clients claiming a modern browser `User-Agent` while negotiating downgraded protocols or non-browser TLS cipher/extension profiles. Degrades to the Level 2 Checkbox (preserving access for employees behind corporate TLS-inspection gateways) while stopping headless HTTP/TLS script clients.

### 5.3 Zero-Bloat Anti-Reversing Design
1. **Binary `#![no_std]` WASM (`< 16 KiB`) + Ephemeral Stream-Cipher Strings**: Zero plaintext probe identifiers in the `.wasm` binary or HTML; strings are unmasked ephemerally in WASM linear memory on use and zeroized immediately.
2. **Hourly `MASTER_SECRET`-Seeded Opcode Permutation (`Polymorphic Micro-VM`)**: Permutes virtual instruction opcodes and mixing constants hourly per installation so scraper frameworks cannot rely on a static universal packet format.
3. **Zero Client-Side Branching (`Zero Client Oracle`) & 64-Byte Sealed Wire Proof**: WASM never branches on `if is_bot`; it seals all probe outputs, optional Level 2 Checkbox telemetry + preimage nonce, and the hourly micro-VM authentication tag into a single opaque `64-byte` (`128` hex chars) `SealedProbeTelemetry` payload (`POST /__silkgate/verify` carries `{ challenge_token, sealed_proof_hex }` with zero plaintext flags or checkbox JSON). Server validates the proof before committing `nonce_id` (and any checkbox trajectory digest) atomically into a `65,536`-entry single-use replay filter retained through the token's full acceptance horizon (`10s` for `Silent` / `120s` for `Checkbox`, preserving live consumed nonces at capacity), evaluates verdicts in `< 1 us`, and defaults to NAT-safe stateless admission (`verify_rate_limit_per_min = 0` so shared campus/office NAT subnets suffer zero `429` collateral damage).

### 5.4 Level 2 Accessible One-Click Checkbox
- **Closed Shadow-DOM Verification Sandbox**: Isolated inside a closed Shadow Root (`host.attachShadow({ mode: "closed" })`), supporting mouse, touch, WCAG keyboard (`Tab` + `Space`/`Enter`), and screen-reader (`VoiceOver` / `NVDA`) activation across a 2-minute interactive window. Pre-computes an asymmetric cryptographic preimage puzzle asynchronously during natural human visual reaction time (`0 ms` perceived delay) and seals trusted-event integrity, environment checks, pointer kinematics, and a single-use gesture trajectory digest inside WASM (`< 1 us` server verification).

---

## 6. Signature Functional & Operational Capabilities

### 6.1 Verified Crawlers & AI Traffic Microscope
- **Five-Category Zero-Trust Machine Classification**: Combines async cached `FCrDNS` (`IP -> PTR domain suffix -> forward A/AAAA match`, `< 50 ns` cache hit), coalesced `O(log N)` (`~15 ns`) `SortedIpSet` binary search over built-in/static `verified_bot_cidrs`, and non-blocking `ETag/304` remote official CIDR feed synchronization (`auto_sync_official_feeds` + `[[bots.remote_feeds]]`, guarded by `/12` IPv4 & `/24` IPv6 anti-poisoning and SSRF locks with `./data/bot-feeds-cache.json` offline persistence) so unverified `User-Agent` strings NEVER receive an unlimited bypass:
  1. `Verified SEO Engines` (`Googlebot`, `Bingbot`, `Baiduspider`, `Applebot`, `YandexBot`, `DuckDuckBot` — `FCrDNS`-verified, default `Allow`);
  2. `Social Link Previews` (`WeChat`, `Feishu`, `Slack`, `Telegram`, `X`, `Discord` — default `Allow`, strictly rate-capped per subnet by `social_preview_rpm = 12`);
  3. `Referral AI Search` (`OAI-SearchBot`, `PerplexityBot`, `DuckAssistBot` — verified via `FCrDNS` or official/configured CIDRs; spoofed IPs fall through to `spoofed_bots = Deny`);
  4. `AI Coding & Reader Tools` (`Cursor`, `Claude-User`, `ChatGPT-User` — default `Challenge`; strictly capped per subnet by `ai_coding_rpm = 10` even when an operator opts into `Allow`);
  5. `AI Training & Spoofed Scrapers` (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, failed-`FCrDNS` spoofers — default `Deny` `403`).
- **On-Demand Origin Agent-Readiness Discovery & Zero-Allocation `Content-Signal` Header (`crates/silkgate/src/core/agent_readiness.rs` & `crates/silkgate/src/admin/origin_discovery.rs`)**:
  - Control-plane `POST /<slug>/api/bots/discover-origin` probes the configured upstream origin on demand (`0` background threads, `0` hot-path parsing) for `/robots.txt`, `/llms.txt`, `/llms-full.txt`, `/.well-known/api-catalog` (RFC 9727), and `/.well-known/mcp.json` (`3 s` timeout, `64 KiB` cap, rejecting SPA soft-200 HTML fallbacks), deterministically extracts RFC 9309 `Sitemap:` paths, explicit crawler `User-agent:` root directives, `Content-Signal:` directives, and `/llms.txt` same-origin `.md`/`.txt` companion links, and offers 1-click route exemption + `[bots]` alignment in Policy Studio.
  - Opt-in `[bots] emit_content_signals = true` (`false` by default) maps `seo_engines`, `ai_search`, and `ai_training` 1:1 onto a compile-time `&'static str` `HeaderValue::from_static` (`Content-Signal: search=..., ai-input=..., ai-train=...`, `0` heap allocations) on reverse-proxy and `ForwardAuth` `200 OK` responses whenever the origin did not already supply `Content-Signal`.

### 6.2 `[Experimental — Opt-In]` Origin-Aware Auto-Gearbox & NAT-Safe Per-Session API Rate Limiting
- **`[Experimental — Opt-In]` Origin-Aware Auto-Gearbox (`[gearbox] enabled = false` by default, `crates/silkgate/src/core/gearbox.rs`)**:
  - **Dimensionless Dual-EWMA Ratio (Zero Site-Specific Magic Numbers)**: Passively samples non-streaming origin responses (automatically excluding `101 WebSocket` upgrades and `text/event-stream` `SSE` responses), comparing trailing 10-second latency/error rates against a slow `~5-minute` healthy-only steady-state EWMA ($L_{\text{base}}$, floored at `25 ms` and frozen whenever $S_{\text{origin}} \ge 1.0$ to prevent baseline poisoning).
  - **New-Flow Attribution & Schmitt-Trigger Hysteresis**: Shifts from `D1 Normal` to `D2 Escalated` (`Silent -> Checkbox`) only when origin stress ($S_{\text{origin}} \ge 1.0$) coincides with a `>= K_surge` unverified/new-session influx (`>= 15%` share) across `3` consecutive seconds—never misfiring on existing-user slowdowns or dumb WASM-failing floods—and recovers cleanly after a `20s` minimum hold plus `15s` at $S_{\text{origin}} < 0.5$.
- **NAT-Safe Per-Session (`session_id`) Route Rate Limiter (`[[routes]] session_rpm`, `crates/silkgate/src/core/session_rate.rs`)**: Optional per-minute route budgets keyed by `(session_id, route_index)` rather than shared NAT IP (`32,768`-slot bounded `DashMap`), returning `HTTP 429 Too Many Requests` + `Retry-After` (or `observe_rate_429` in `Observe` mode) without penalizing unrelated users sharing an office or campus NAT IP.

### 6.3 Opt-In Zero-Backend-Code Per-Request Dynamic API Shield (`/__silkgate/sdk.js`)
Upgrades high-value JSON APIs (`[[routes]] require_dynamic_sig = true`) against same-IP `curl_cffi` cookie theft, packet replay, URL parameter tampering, and unattended DevTools `for`-loop scraping with **zero backend business code changes**:
- Same-origin `<script src="/__silkgate/sdk.js"></script>` (placed before application bundles in `<head>`, `< 2 KiB` gzipped, `CSP 'self'` compliant, reusing a stable `sessionStorage` tab ID across reloads and strictly skipping cross-origin URLs so third-party CORS preflights are never touched) pairs with `GET /__silkgate/sdk-init` and WASM `sg_sign_api_req` to seal `{ epoch_lsb, webdriver_bit, human_idle_u15, timestamp_u32, tab_id_u32, seq_u32 }` + `FNV-1a 64-bit` request-target hash into a `32-byte` (`64`-hex) `SipHash-2-4-128` Encrypt-then-MAC `X-Silkgate-Sig` header, verified in constant time via `RFC 6479` `2,048`-packet `ReplayWindow` ring bitmaps (`<= 32` active tabs per `session_id`, `32,768` global windows retained across the `300s` clock-skew horizon without evicting live windows) in `~150 ns` and stripped before forwarding upstream.

### 6.4 Embedded Zero-DB Multilingual Web Admin
- **Embedded Web Admin (`< 100 KiB` gzipped via `rust-embed`, Same-Port Random Secret Sub-Path)**:
  - **Zero-Tunnel Same-Port Security Entrance (`sgadmin` + Salted `PBKDF2-HMAC-SHA384`)**: Mounted by default (`admin.enabled = true`) exclusively on the gateway listener (`server.bind` / `server.unix_socket`, with zero extra management ports) under an 18-character CSPRNG URL slug (`/<random>/`, including `/<random>/metrics`, matched on visitor traffic via a wait-free in-memory `ArcSwap` prefix check with `0` hot-path `stat()` syscalls or allocations) with `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex`, `X-Content-Type-Options: nosniff`, and strict `Content-Security-Policy`. First boot initializes username `sgadmin` and a 20-character CSPRNG password printed **once** to stdout and persisted exclusively as a `0600` salted `PBKDF2-HMAC-SHA384` (`600,000` iterations) hash in `admin.cred` (rotatable online via `POST /api/auth/password` or via CLI `silkgate admin <info | reset-password | rotate-path>`). Authentication is mandatory across all source IPs (including loopback `127.0.0.1`), minting a path-scoped `HttpOnly; SameSite=Strict` stateless AEAD session cookie (`HKDF-SHA384` bound to the active password hash so password rotation immediately invalidates all prior sessions persistently across restarts, complemented by in-memory server-side logout revocation for the running process), protected by IPv4 `/32` + IPv6 `/64` subnet-serialized login queues (`<= 2` deep) + a global `PBKDF2` bulkhead (`Semaphore(4)`), brute-force cooldowns (covering password, optional full `auth_token` Bearer headers, and optional read-only `metrics_token` Bearer headers scoped strictly to `/metrics`, `/api/metrics`, and `/api/intercepts`), and strict `X-Silkgate-Admin` / MIME-essence + `Origin` / `Sec-Fetch-Site` same-origin CSRF guards.
  - **Config-as-Source-of-Truth**: Dual-mode Configuration Studio providing both a visual policy builder (with live path-hit simulation and CSPRNG `X-Silkgate-Bypass` monitoring-token generator) and a comment-preserving raw `silkgate.toml` editor/validator (`GET/PUT /api/config/toml`, `POST /api/config/validate`, with automatic `admin.auth_token`, `admin.metrics_token`, and `security.bypass_token` redaction, permission-preserving atomic persistence, and startup-socket/path immutability guards), atomically persisting changes before publishing a new `ArcSwap<SilkGateConfig>` snapshot without restarting.
  - **Funnel Observability, Cold-Path Bounded Snapshot (`telemetry.json`), Non-Blocking `JSONL` Event Stream, & 10-Second Live Inspector**: Hot-path counters remain 100% lock-free in-memory `AtomicU64` (`0` request-path disk I/O), while a cold-path snapshotter atomically persists bounded cumulative counters, Top-ASN/route summaries, and the 200-entry real-IP Live Inspector ring buffer to `<data_dir>/telemetry.json` (`0600`, every `30 s` when dirty and on graceful `SIGTERM`/`SIGINT` exit, with manual operator reset via `POST /api/metrics/reset`), complemented by an opt-in thread-isolated `64 KiB` micro-batched `JSONL` security event stream (`[logging] event_log = "off" | "file" | "stdout"`, `1,024`-slot bounded ring `< 300 KiB` RAM, self-rotating `0600` `.1` files) and 1-click sanitized client-side JSON diagnostic export. Includes funnel-first posture overview, 6-category AI/search crawler distribution, admin-only 20-signal probe escalation/rejection forensics (`verify_detail`, preserving 100% `Zero Client Oracle` on visitor responses), zero-lock passive reverse-proxy/CDN boundary self-diagnostics (`trusted_proxies` / `X-Forwarded-Proto` auto-healing health checks), 1-click browser `.mmdb` GeoIP downloader (`POST /api/geoip/update`), 1-click path allowlisting / IP blocking, Prometheus `/metrics` export, and `silkgate top` terminal UI.
  - **Compile-Time Verified i18n**: Web Admin strings live in typed locale dictionaries (`en`, `zh-CN`, extensible) honoring `admin.default_locale`; the Visitor Challenge Widget (`web/challenge/locales.ts` -> `locales.json`) is compile-time type-checked across 10 major visitor languages (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `es`, `fr`, `de`, `pt`, `ru`) and injected per-request from `Accept-Language` (including localized `<noscript>` prompt and optional `[challenge]` `contact_email` / `legal_url` footer) with zero client HTML bundle growth.

---

## 7. Production Edge-Case Safeguards & Workspace DAG

1. **Trusted Proxy Enforcement**: `X-Forwarded-*`, `RFC 7239 Forwarded`, `X-Real-IP`, external CDN scheme headers (`X-Client-Scheme`, `CloudFront-Forwarded-Proto`), optional multi-tier CDN `server.real_ip_header` (`Ali-CDN-Real-IP`, `EO-Connecting-IP`, `True-Client-IP`, `CF-Connecting-IP`), and `X-Silkgate-TLS-*` are honored **only** when the physical peer socket matches `server.trusted_proxies` (with vendor CDN headers further restricted to verified non-loopback `trusted_proxies` hops), walking hop lists right-to-left to prevent `X-Forwarded-For: 66.249.66.1` or `Ali-CDN-Real-IP: 66.249.66.1` spoofing against `FCrDNS`.
2. **SPA Active Cookie Renewal & Long-Idle Expiry Protection**: Active sessions renew silently past half-TTL on both top-level `Sec-Fetch-Mode: navigate` HTML loads and same-origin SPA `fetch/XHR` subrequests (`Sec-Fetch-Site: same-origin` with `Sec-Fetch-Dest: empty`, keeping multi-hour Vue/React sessions alive without full-page reloads while leaving static image/script CDN caches untouched). If a user leaves a React/Vue tab completely idle past expiry and clicks an async `fetch/XHR` or `POST` form submit, cookies within a short post-expiry grace window whose $H_{\text{proto}}$ still matches are permitted through while flagging the next navigation to refresh; completely unauthenticated or post-grace raw API calls receive RFC 9110-compliant `403 JSON` (`{"error":"silkgate_verification_required"}` + `X-Silkgate-Mitigated: challenge`) instead of `401` or HTML so frontend `res.json()` never crashes and third-party `status === 401` logout interceptors are never falsely triggered.
3. **Zero-Buffer `SSE` & `101 WebSocket` Passthrough**: Authenticated upstream connections support immediate chunked flushing (`text/event-stream` for AI chat apps) and bidirectional `HTTP 101 Switching Protocols` upgrades.
4. **Workspace Crate & Module DAG (`crates/silkgate/tests/architecture.rs`)**:
   - `crates/silkgate-proto` (`#![no_std]`, zero network/OS deps) -> shared by `crates/silkgate-wasm` (`wasm32`, `<= 16 KiB`) and `crates/silkgate` (`core/` -> `config/` -> `proxy/`, `admin/`, `cli/` -> `main.rs`), orchestrated by `xtask` (`cargo xtask verify`).
