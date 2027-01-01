# Changelog

All notable user-observable changes to SilkGate are documented in this file.

## v0.2.3 (2027-01-01)

### Added

- **Multi-Platform Anomaly Webhook Alerts (`[alerts]`)**:
  - Add an opt-in 10-second cold-path anomaly monitor (`0` visitor request-path network I/O) with automatic format detection (`format = "auto"`) for **Feishu / Lark**, **DingTalk**, **WeCom**, **Slack**, **Discord**, **Telegram** (`chat_id` and optional `message_thread_id`), and `HMAC-SHA256`-signed generic JSON webhooks (`X-Silkgate-Timestamp` + `X-Silkgate-Signature`), complete with Feishu/DingTalk bot signing, per-site/rule cooldown suppression (`cooldown_secs`), `[Resolved]` recovery notifications (`notify_resolved`), and one-click Web Console test delivery (`POST /api/alerts/test`).
- **Direct SMTP Email Alerts & 1-Click Provider Presets (`[alerts.email]`)**:
  - Support native `Rustls` Implicit-TLS (`:465`) and mandatory `STARTTLS` (`:587`) SMTP email delivery (`lettre`, multipart plain-text and HTML alert cards with RFC 5322 `Message-ID` headers) independently or alongside webhooks (`webhook_enabled`), with one-click Web Console presets for **Gmail**, **QQ Mail**, **163 Mail**, **Tencent Exmail**, **Alibaba Mail**, and **Feishu Mail**, container environment overrides (`SILKGATE_ALERTS_ENABLED`, `SILKGATE_ALERT_WEBHOOK_URL`, `SILKGATE_ALERT_SECRET`, `SILKGATE_ALERT_SMTP_HOST`, `SILKGATE_ALERT_SMTP_USER`, `SILKGATE_ALERT_SMTP_PASSWORD`, `SILKGATE_ALERT_EMAIL_TO`), and live test delivery (`POST /api/alerts/email/test`).
- **Refined Built-In Signals & Custom Per-Domain / Path Alert Rules (`[[alerts.rules]]`)**:
  - Track enforced `HTTP 403` hard blocks (`blocked_403_per_min`), `HTTP 429` + `X-Silkgate-Sig` API rejections (`api_abuse_per_min`), and failed Web Console logins (`admin_login_failed_per_min`) separately from normal `silent` / `checkbox` browser challenges alongside origin `5xx` errors (`origin_5xx_per_min`) and standalone TLS certificate expiry / ACME renewal warnings (`cert_expiry_days`).
  - Support up to `32` custom `1m` or `5m` rules (`[[alerts.rules]]`) scoped by exact/wildcard domain and path prefix (such as `/api/sms/*`) with per-rule thresholds, cooldowns, and channel routing (`"all" | "webhook" | "email"`).

### Changed

- **Standard Pure-Rust Cold-Path Protocol & CLI Crates**:
  - Replace hand-rolled cold-path SMTP/MIME, RFC 8555 ACME v2 / JWS, ASN.1 DER X.509 SAN/validity, URL/redirect, calendar date, and CLI argument parsers with `lettre`, `instant-acme`, `x509-parser`, `url`, `time`, and `clap` on top of the existing `Tokio + Rustls + aws-lc-rs` stack (`12.1 MiB` stripped `musl` static binary, `129.9 KiB` gzipped Web Console, and explicit CLI diagnostics on unknown flags).

### Security & Compatibility Notes

- **100% Backward-Compatible Configuration, Pass Cookies, & ACME Account Keys**: Existing `v0.1.0`–`v0.2.2` `silkgate.toml` configurations, `master.key` visitor passes, `telemetry.json` snapshots, `./data/acme/account.key` PKCS#8 keys, and documented CLI invocations upgrade in place without migration (`alerts.enabled` defaults to `false`).
- **Outbound Webhook & SMTP Hardening**: Pin pre-validated socket addresses on webhook and SMTP connections against DNS-rebinding TOCTOU, block cloud metadata endpoints (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::254`), refuse unencrypted SMTP password authentication over public IPs, redact `alerts.secret` and `alerts.email.password` across TOML views and URL parse diagnostics, and zeroize credentials in memory on reload.

## v0.2.2 (2026-12-31)

### Added

- **Built-In Automatic Let's Encrypt HTTPS (`[tls].acme_enabled`, RFC 8555 & RFC 8737)**:
  - Issue and renew 90-day ECDSA P-256 certificates automatically in standalone `:443` mode (`acme_enabled`, `acme_domains`, `acme_email`, `acme_directory_url`, `acme_storage_dir`, `http_redirect_bind`) without Certbot or external renewal hooks, persisting `0600` bundles across restarts and renewing 30 days before expiry with zero-downtime `SniCertResolver` hot-swap.
  - Support dual-channel `:443` `TLS-ALPN-01` (`acme-tls/1`) and `:80` `HTTP-01` + open-redirect-safe `308` HTTP-to-HTTPS redirects (`421 Misdirected Request` on unconfigured hosts), automatically falling back to `:443` `TLS-ALPN-01` when external TCP `:80` is blocked by a cloud firewall and auto-including exact public `[[sites]]` domains without custom PEM certificates.
  - Expose live per-domain ACME certificate status, expiry countdowns, and one-click **Retry now** (`POST /api/tls/acme/retry`) in the Web Console.
- **CDN Trusted-Proxy Presets (`[server].trust_cloudflare_ips`) & Zero-Loss `install.sh` Upgrades**:
  - Add `server.trust_cloudflare_ips = true` (`SILKGATE_TRUST_CLOUDFLARE_IPS`) with an embedded snapshot of official Cloudflare IPv4/IPv6 origin-pull CIDRs (plus live `ETag / 304` sync when `bots.auto_sync_official_feeds = true`), alongside Web Console visual controls for `trusted_proxies`, `real_ip_header`, one-click `Cloudflare` / `Alibaba Cloud CDN` / `Tencent EdgeOne` / `Local Nginx` presets, and detected-proxy quick trust.
  - Upgrade `install.sh` for atomic in-place binary replacement, `/usr/local/bin/silkgate.prev` backup, and pre-restart `silkgate check` validation (automatically rolling back without restarting a running service if validation fails) while preserving `silkgate.toml`, `admin.cred`, `master.key`, `telemetry.json`, `.mmdb` databases, and `acme/` certificates.
- **ISO 3166-1 Country & Regional Step-Up Policies (`[geoip]`)**:
  - Support primary audience region policies (`target_countries`, `non_target_action = "none" | "escalate" | "deny"`) and per-country overrides (`escalate_countries`, `deny_countries`) with searchable bilingual ISO country pickers, regional presets, Overview **Countries** telemetry, and one-click Live Inspector country actions (`POST /api/geoip/country-rule`).
  - Preserve verified crawler rules under `non_target_action = "escalate"` and retain existing `session_id` rate-limit quotas when stepping a silent pass up to checkbox confirmation.
- **Cross-Subdomain `sdk.js` Request Signing & Opt-In HTML `<head>` Auto-Injection**:
  - Extend `/__silkgate/sdk.js` and `X-Silkgate-Sig` verification across sibling subdomains (`www.example.com` calling `api.example.com`) via stateless AEAD signing tickets (`POST /__silkgate/sdk-init`, `GET /__silkgate/sdk-boot`) and automatic sibling CORS `Access-Control-Allow-Headers: X-Silkgate-Sig` adaptation when `cookie_domain` or `security.api_sig_domains` covers both hosts (including third-party static frontends via `data-domains`).
  - Add opt-in streaming HTML `<head>` auto-injection (`security.auto_inject_sdk = true`, `SILKGATE_AUTO_INJECT_SDK`) across reverse-proxy mode (including `gzip`-compressed upstream HTML) and drop-in `silkgate-nginx` (`sub_filter`), safely skipping non-HTML responses, `SSE`, existing `sdk.js` tags, HTML5 `<script>`/`<style>` raw-text blocks, and strict nonceless `CSP` pages.

### Changed

- **Progressive-Disclosure Web Console UX Polish**: Compact global diagnostic banners into single-line expandable bars, reveal ACME, disk-logging, per-country override, and manual `<script>` subsections progressively based on active mode, add at-a-glance status pills and active section navigation indicators in Policy Studio, and update static binary size budget ceiling to `15 MiB` (`10.5 MiB` stripped `musl` binary).

### Fixed

- **Observation-Mode Audit Badge Semantics**: Render dry-run `observe_*` records in Disk Audit Logs with the informational observation badge tone rather than enforced error red, while keeping genuine upstream `5xx` statuses red.

### Security & Compatibility Notes

- **100% Backward-Compatible Configuration & Pass Cookies**: Existing `v0.1.0`–`v0.2.1` `silkgate.toml` configurations, `master.key` visitor passes, and `telemetry.json` snapshots upgrade in place without migration.

## v0.2.1 (2026-12-31)

### Added

- **Persistent `24h` & `7d` Global and Per-Site Traffic Trends (`telemetry.json`)**:
  - Track lock-free in-memory `24h` (`1,440` × `1m`) and `7d` (`168` × `1h`) passed, challenged, blocked, and origin `5xx` counts globally and per configured domain (`<= 32` sites) with `k = 3` Space-Saving spike target and source attribution, flushed asynchronously to `<data_dir>/telemetry.json` (`0600`) across restarts and upgrades (`0` request-path disk I/O).
  - Render `1h`, `6h`, `24h`, and `7d` stacked traffic trend charts in **Overview** with domain filtering and one-click bar drill-down into matching retained request logs.
- **Rotating `.jsonl` / `.gz` Request & Compliance Audit Logger (`[logging]`)**:
  - Add a 16-shard non-blocking JSONL request logger (`event_log = "off" | "file" | "stdout"`, `SILKGATE_EVENT_LOG`, `SILKGATE_LOG_SCOPE`, `SILKGATE_LOG_DETAIL`) covering reverse-proxy (`HTTP`, `SSE`, `101 WebSocket`) and `ForwardAuth` traffic.
  - Support selectable record scope (`"security"`, `"blocked"`, or `"all"` full access logs with `exclude_health_checks`, `exclude_static_assets`, and `exclude_paths` filters) and detail tiers (`"minimal"`, `"standard"`, and `"forensic"` with streamed `bytes_out`, `X-Request-Id` propagation, keyed 12-character `session_tag` correlation, and automatic URL query redaction for `token`, `key`, `secret`, `password`, `code`, `jwt`, `sig`, and `auth`).
  - Provide built-in size-capped rotation (`max_file_size_mb`, `max_files`) with background `.1.gz` … `.N.gz` `flate2` compression as well as external `logrotate` compatibility (`max_file_size_mb = 0` + `SIGHUP` / `systemctl reload silkgate` inode reopen).
- **Web Console Disk Audit Log Search & Resilient CSV/JSONL Export**:
  - Browse, filter (by time window, domain, IP, path, outcome, or HTTP status), and inspect forensic request logs across active `.jsonl` and rotated `.gz` backups under **Live Inspector → Disk audit logs**, and configure all `[logging]` options live under **Policy Studio → Advanced settings → Request Audit & Event Logs (JSONL)**.
  - Stream `CWE-1236`-safe CSV and JSONL exports (`GET /api/logs/export`); if an older rotated `.gz` archive on disk is damaged, SilkGate skips the unreadable archive data, exports readable matching records within the scan limit, and flags the partial scan via `X-Silkgate-Incomplete: true` and a console notice rather than aborting the download.

### Changed

- **Pre-Compressed Embedded Web Console Assets**: Serve pre-compressed `.gz` Admin UI bundles with RFC 9110 §12.5.3 `Accept-Encoding` content negotiation (and automatic identity decompression fallback), keeping the full static `x86_64-unknown-linux-musl` binary at `9.84 MiB` (`< 10 MiB`).

### Security & Compatibility Notes

- **100% Backward-Compatible Configuration & Snapshots**: Existing `v0.1.0` and `v0.2.0` `silkgate.toml` files, pass cookies, and `telemetry.json` snapshots upgrade in place without migration (`event_log` remains `"off"` by default).
- **Strict Audit Log Access Control & Generation-Pinned Reads**: `GET /api/logs` and `GET /api/logs/export` require full administrator session or `admin.auth_token` privileges (read-only `metrics_token` is rejected with `HTTP 403`), enforce bounded `64 MiB` decompressed scan budgets against gzip bombs, and verify `(dev, ino)` file identity snapshots across concurrent rotations.

## v0.2.0 (2026-12-30)

### Added

- **Multi-Domain Virtual Hosts & Per-Site SNI TLS (`[[sites]]`)**:
  - Route exact domains and `*.domain.tld` wildcards (exact match first, longest wildcard suffix next, `[server].target` fallback) to independent `http://`, `https://`, or `unix://` backends with per-site `preserve_host`, `target_host`, and `target_sni` overrides.
  - Support per-site PEM `cert_file` / `key_file` certificates selected via `Rustls` SNI (`RFC 6125` single-label wildcard matching, falling back to `[tls]` or the first certificate-equipped `[[sites]]` entry) with `HTTP 421 Misdirected Request` (`RFC 9110 §15.5.20`) enforcement against cross-certificate HTTP/2 connection coalescing.
- **Domain-Scoped Protection Rules (`[[routes]].host`)**:
  - Optional `host` filter on ordered `[[routes]]` entries (`exempt`, `silent`, `checkbox`, `session_rpm`, `require_dynamic_sig`) across direct reverse-proxy, standalone HTTPS, `ForwardAuth`, and drop-in `silkgate-nginx` deployments.
- **Visual Multi-Site Console & `0 ms` Hot-Reload**:
  - Add, edit, and test `[[sites]]` domains/backends/certificates, default `[server].target`, `[tls]`, and domain-scoped `[[routes]]` directly in the Web Console with `0 ms` atomic `ArcSwap` / `ArcSwapOption` hot-reload (including live HTTP ↔ HTTPS listener transitions without restarting and comment-preserving `[[sites]]` TOML patching).
  - Progressive disclosure keeps single-site route tables single-column and clutter-free until **Add site** or **Per-domain rules** is opened.
- **Domain-Aware Simulator, Templates, Origin Discovery, & Live Inspector**:
  - Preview both matched route rules and resolved `[[sites]]` backends (plus shadowed-rule warnings) in the Route Simulator, scope Quick Templates and Origin Agent-Readiness Discovery (`/robots.txt`, `/llms.txt`, sitemaps, including unsaved draft backends) per domain, and filter Live Inspector streams by exact domain without freezing live events.

### Changed

- **Hostname & Route Telemetry Fidelity**: Preserve full `255`-byte RFC 1035 DNS hostnames across Live Inspector and persisted `telemetry.json` snapshots, qualify Top Origin Routes by domain whenever multi-domain policies are active, and auto-refresh clean Web Console drafts on external `SIGHUP` reloads via `config_revision`.
- **Bilingual Multi-Domain Guides**: Add step-by-step `en` and `zh-CN` setup and troubleshooting guides for multi-domain Nginx/Caddy/1Panel/aaPanel proxies, standalone port `443` SNI HTTPS, `ForwardAuth` / `silkgate-nginx`, and cross-subdomain `cookie_domain` sharing.

### Fixed

- **In-Flight HTTP/2 Certificate Renewal & Same-Path Upstream CA Reload**: Bind connection-level `421` checks to handshake leaf-certificate digests so online certificate renewals do not interrupt active same-host HTTP/2 streams, refresh cached upstream `target_ca_cert_file` trust stores across reloads, and canonicalize uncompressed IPv6 host patterns consistently across Rust and the Web Console.
- **Non-Blocking `SIGHUP` Startup-Binding Deferral**: Preserve active bound listener addresses in memory when `server.bind` or startup credential paths are staged on disk prior to `SIGHUP`, allowing hot-reloadable policy updates and subsequent Web Console saves to succeed cleanly.

### Security & Compatibility Notes

- **100% Backward-Compatible Configuration & Cookie Wire Format**: Existing `v0.1.0` `silkgate.toml` configurations and pass cookies work unchanged without migration.
- **Hardened `ForwardAuth` Host Authority & Scoped Quick Allowlisting**: Enforce fail-closed host consistency across `X-Original-Host`, `X-Forwarded-Host`, and `Forwarded` (`silkgate init --traefik` now strips client-supplied `Forwarded` headers prior to `ForwardAuth`), and require an explicit domain scope for 1-click path allowlisting whenever multi-domain policies are active.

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
