# Changelog

All notable user-observable changes to SilkGate are documented in this file.

## v0.1.0 (2026-12-27)

Initial open-source release of **SilkGate**—an ultra-lightweight (`< 10 MiB` single static binary, `< 20 MiB` idle RAM), zero-intrusion AI & Bot Traffic Gateway written in pure Rust (`Tokio + Rustls + Hyper 1.x`).

### Added

- **Sub-15ms Polymorphic WASM Visitor Gate (Zero Proof-of-Work on Silent Path)**:
  - `#![no_std]` `wasm32-unknown-unknown` micro-VM inspector (`<= 16 KiB`) verifying cross-thread execution consistency, rendering and layout engine integrity, automation control side channels, and cross-layer TLS handshake alignment.
  - Ephemeral stream-cipher string masking (`0` plaintext probe identifiers in `.wasm` or `index.html`), hourly `MASTER_SECRET`-seeded opcode permutation, NAT-safe stateless challenge admission (`verify_rate_limit_per_min = 0` by default), and opaque `64-byte` (`128`-hex) sealed wire telemetry (`Zero Client Oracle`).
  - `200 ms` delayed CSS opacity reveal (`< 4 KiB` gzipped HTML, zero visual flash for `95%+` of real visitors) with WCAG-accessible closed-Shadow-DOM Level 2 One-Click Checkbox fallback (mouse, touch, `Tab` + `Space`/`Enter` keyboard, and `VoiceOver`/`NVDA` support across a 2-minute interactive window, hardened with background zero-delay asymmetric preimage verification, trusted-event and pointer-kinematics checks, and single-use trajectory anti-replay hashing).
  - Server-negotiated Top-10 global visitor languages (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `es`, `fr`, `de`, `pt`, `ru`) via RFC 9110 `Accept-Language`, localized `<noscript>` guidance, and optional `[challenge]` `contact_email` & `legal_url` (`Impressum`) compliance footer.
- **Stateless `60`-Character Protocol-Bound AEAD Pass Cookie**:
  - Symmetric `HKDF-SHA384 + AES-256-GCM` (`45-byte` wire / `60-char` Base64url, `~100 ns` verification with bounded `VerifiedCookieCache`) backed by `0600`-persisted `master.key` or `SILKGATE_MASTER_SECRET` for zero-drop restarts and stateless multi-node horizontal scaling.
  - 3-tier adaptive TLS/protocol fingerprint binding (Tier 1 native `Rustls ClientHello` with GREASE canonicalization, Tier 2 stock Nginx `$ssl_ciphers` + `$ssl_curves` + `$server_protocol` with automatic intermediate-CDN origin-pull detection via `X-Silkgate-TLS-Peer`, Tier 3 HTTP header fallback) blocking cookie export to Python/`curl`.
  - Mobile & CGNAT roaming safety (`strict_ip_binding = false` by default so IPv4/IPv6 `Happy Eyeballs`, Wi-Fi/5G handovers, and multi-WAN NATs suffer `0%` cookie drops), optional RFC 6265 subdomain-safe `cookie_domain` sharing, active SPA `fetch/XHR` half-TTL cookie renewal, and RFC 9110 `403 JSON` (`{"error":"silkgate_verification_required"}` + `X-Silkgate-Mitigated: challenge`) on unverified async API calls.
- **Zero-Backend-Code Per-Request Dynamic API Shield & NAT-Safe Session Rate Limiting**:
  - Opt-in `[[routes]] require_dynamic_sig = true` paired with same-origin `<script src="/__silkgate/sdk.js"></script>` (`< 2 KiB` gzipped, placed before application bundles in `<head>`, `0` third-party CORS impact) and WASM `sg_sign_api_req`, stamping one-time `32-byte` `SipHash-2-4-128` Encrypt-then-MAC `X-Silkgate-Sig` tokens verified in `~150 ns` via `RFC 6479` `2,048`-packet `ReplayWindow` ring bitmaps (stopping same-machine `curl_cffi` cookie theft, packet replays, URL parameter tampering, and unattended DevTools `for`-loop floods).
  - Opt-in `[[routes]] session_rpm` NAT-safe per-session (`(session_id, route_index)`) rate limiting returning `HTTP 429 Too Many Requests` + `Retry-After` without punishing coworkers or students sharing an office/campus NAT IP.
- **Zero-Trust Crawler Governance, Agent-Readiness Discovery & Offline GeoIP**:
  - Async cached `FCrDNS` (`PTR -> A/AAAA` round-trip) + coalesced `O(log N)` (`~15 ns`) `SortedIpSet` CIDR verification across `Verified SEO Engines`, rate-capped `Social OpenGraph Previews`, `Referral AI Search` (`OAI-SearchBot`, `PerplexityBot`, `DuckAssistBot`), rate-capped `AI Coding & Reader Tools` (`Cursor`, `Claude-User`, `ChatGPT-User`), and `Bulk AI Training & Spoofed Scrapers`.
  - Non-blocking background `ETag / 304` remote CIDR feed synchronization (`auto_sync_official_feeds`, `[[bots.remote_feeds]]`, `silkgate bots sync`) with `/12` IPv4 & `/24` IPv6 anti-poisoning and SSRF guards plus offline disk snapshot persistence.
  - On-demand origin agent-readiness discovery (`/robots.txt`, `/llms.txt`, sitemaps, `/.well-known/api-catalog`, `/.well-known/mcp.json`) with 1-click exemption & policy alignment, plus opt-in zero-allocation `Content-Signal` response headers (`emit_content_signals`).
  - Zero-account offline Country & ASN `.mmdb` integration (`silkgate geoip update` and 1-click Web Admin download) with automatic `Silent -> Checkbox` cloud-datacenter ASN escalation.
- **Embedded Zero-DB Bilingual Web Admin & Multi-Topology Delivery**:
  - Built-in bilingual (`en` / `zh-CN`) Web Admin (`< 100 KiB` gzipped) mounted on a random secret sub-path of the main gateway listener (`sgadmin` + salted `PBKDF2-HMAC-SHA384` hash in `0600` `admin.cred`), featuring visual Policy Studio, comment-preserving online `silkgate.toml` editor with `0 ms` `ArcSwap` hot reload, 200-event Live Inspector with 20-signal admin forensics, `Observe` dry-run starter mode, `O(log N)` `allow_ips`/`deny_ips`, `X-Silkgate-Bypass` monitoring token, cold-path `telemetry.json` persistence, opt-in micro-batched `JSONL` event stream, Prometheus `/metrics`, and `silkgate top`.
  - Drop-in `silkgate-nginx` container (`deploy/Dockerfile.nginx` + `silkgate nginx supervise`), rootless `UID 1000` single container (`deploy/Dockerfile`), static Linux binaries (`x86_64` / `aarch64`), `ForwardAuth` snippet generator (`silkgate init --nginx | --caddy | --traefik`), and streaming `http://`, `https://` (`X25519MLKEM768` TLS 1.3), and `unix://` reverse proxy preserving `SSE` and `101 WebSocket` upgrades.

### Security & Compatibility Notes

- **Zero Upstream Mutation**: Verified human responses are streamed byte-for-byte without HTML/JS injection, preserving React/Vue SSR hydration and strict `Content-Security-Policy` (`CSP`) headers.
- **RFC 9110 Header Hygiene & Trusted Proxy Boundary**: `X-Forwarded-For`, `X-Real-IP`, vendor `real_ip_header`, and `X-Silkgate-TLS-*` are honored strictly from peers matching `server.trusted_proxies`; catch-all static media exemptions enforce a 4-layer `2xx` dynamic `Content-Type` circuit-breaker against Web Cache Deception.
