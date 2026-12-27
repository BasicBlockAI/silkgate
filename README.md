<div align="center">

<a href="https://silkgate.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg">
    <img src="./docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>Block scrapers. Let the real Googlebot through.</h3>

<p>
  A self-hosted Rust reverse proxy for websites and APIs. Run it standalone on <code>:443</code> or alongside Nginx, Caddy, or Traefik.<br>
  <strong>9.1 MiB</strong> static Linux binary · <strong>13.1 MiB</strong> idle RSS · <a href="#benchmarks-and-footprint"><strong>112,100 req/s</strong> ForwardAuth / <strong>43,900 req/s</strong> full proxy on 4 workers</a>
</p>

</div>

- **Skip the proof-of-work spinner.** A `15.6 KiB` WebAssembly probe checks the browser in `< 15 ms`. SilkGate waits `200 ms` before showing the challenge card, so most visitors never see it. If the result is unclear, visitors just tick a box.
- **Give each session its own quota.** Rate-limit search, chat, and checkout per `session_id`. One busy user or scraper can’t use up everyone else’s quota on the same office or campus network.
- **Block scripts that reuse stolen cookies or replay API calls.** Pass cookies stay tied to the client’s TLS/HTTP profile even when a phone switches between Wi-Fi and 5G. The optional SDK (`1.98 KiB` gzipped) signs same-origin API calls without any backend changes.
- **Verify crawlers before letting them in.** Use `FCrDNS` or check the crawler’s IP against official CIDR ranges. Allow `Googlebot`, `Bingbot`, `OAI-SearchBot`, and `PerplexityBot` while blocking spoofed `User-Agent`s and AI training crawlers.

<div align="center">

<p>
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="https://github.com/BasicBlockAI/silkgate/releases"><img src="https://img.shields.io/github/v/release/BasicBlockAI/silkgate?style=flat-square&color=10b981" alt="Release"></a>
  <a href="https://github.com/BasicBlockAI/silkgate/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/BasicBlockAI/silkgate/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3b82f6?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="https://github.com/orgs/BasicBlockAI/packages"><img src="https://img.shields.io/badge/ghcr.io-basicblockai%2Fsilkgate-0f172a?style=flat-square&logo=docker" alt="GHCR"></a>
  <a href="https://silkgate.io/playground"><img src="https://img.shields.io/badge/live_lab-silkgate.io-059669?style=flat-square" alt="Live Playground"></a>
</p>

<p>
  <a href="https://silkgate.io/playground"><strong>Try the Playground</strong></a>
  &nbsp;·&nbsp;
  <a href="#benchmarks-and-footprint">Benchmarks</a>
  &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;·&nbsp;
  <a href="#how-it-compares">How It Compares</a>
  &nbsp;·&nbsp;
  <a href="https://silkgate.io/docs/">Documentation</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/BasicBlockAI/silkgate/issues/new/choose">Report an Issue</a>
</p>

</div>

---

<p align="center">
  <a href="https://silkgate.io">
    <img src="./docs/assets/console-en.png" alt="SilkGate web console in English" width="920">
  </a>
</p>

## Why SilkGate?

Give `/api/search` a per-IP limit of 1 request per second in Nginx:

- An office of 50 people behind one NAT gets **1 request per second combined**.
- One scraper rotating 50 residential proxy IPs gets **50 requests per second**.

SilkGate counts requests per verified browser session instead. Set `session_rpm = 60` on `/api/search` and each session gets 60 searches a minute. Only the session that hits the limit gets `HTTP 429`. Everyone else on the same office or campus network keeps working.

What do the alternatives cost?
- **SHA-256 proof-of-work gateways** burn CPU cycles and drain phone batteries before the page renders. A scraper can still copy an unbound pass cookie into Python or `curl` and replay requests to your JSON APIs.
- **Multi-container WAF stacks** use hundreds of megabytes of RAM and leave you with extra services and external databases to maintain.
- **Cloud bot walls** require moving your domain’s DNS and routing traffic through a third party.

SilkGate runs directly at your origin. **One `9.1 MiB` static binary** (`Tokio + Rustls + Hyper 1.x`) includes TLS 1.3 (`X25519MLKEM768`), the WASM browser probe, the API signing SDK, and a bilingual (`en` / `zh-CN`) Web Console. Keep your existing DNS. No Redis, no PostgreSQL.

Verified visitors receive your upstream HTML, JavaScript, and JSON byte for byte. For server-sent events (`SSE`), SilkGate forwards each token as it arrives. WebSocket upgrades (`101 Switching Protocols`) pass straight through.

Start in **`observe` (dry-run) mode**. The Web Console shows which live requests would trigger a browser check, hit a session rate limit, or get blocked.

> [!NOTE]
> SilkGate filters HTTP traffic at Layer 7. Keep your CDN in front to cache static files at the edge. Let your network provider handle volumetric L3/L4 DDoS attacks.

---

## Benchmarks and Footprint

**`112,100` access checks/s · `43,900` fully proxied requests/s · `13.1 MiB` idle RAM · 4 workers.**

The benchmark source is in this repository ([`crates/silkgate/examples/bench.rs`](./crates/silkgate/examples/bench.rs)). Reproduce the numbers on your own machine with one command:

```bash
cargo run --release -p silkgate --example bench
```

*Reference environment: Linux (`x86_64`), AMD EPYC 7642, Rust `1.99.1` (`--release` with fat LTO).*

### End-to-end HTTP throughput (4 gateway workers · 64 keep-alive connections)

```text
HTTP path                     Throughput (req/s)                       p50       p99

ForwardAuth (/__silkgate/auth)  ############################  112,100   0.55 ms   1.19 ms
Full streaming reverse proxy    ###########                    43,900   1.42 ms   2.23 ms
```

- **ForwardAuth** measures `GET /__silkgate/auth` with a verified pass cookie. Nginx, Caddy, and Traefik use this subrequest to check access.
- **Full streaming reverse proxy** measures the complete `Client -> SilkGate -> Origin -> Client` round trip, including pass cookie verification, HTTP header processing per RFC 9110, and response streaming.

### Crypto and policy checks on one core

| Operation | Time / op | Operations / sec (1 core) | What runs on each call |
| :--- | ---: | ---: | :--- |
| **CIDR IP lookup** (`8,192` IPv4 `/24` prefixes) | **`23.2 ns`** | **`43.1 M/s`** | `O(log N)` binary search over merged ranges in `SortedIpSet` (`0` allocations) |
| **Verify a pass cookie** (cache hit) | **`133.4 ns`** | **`7.50 M/s`** | Base64url decode + sharded ticket lookup + TLS/HTTP profile binding |
| **Verify `X-Silkgate-Sig` and check for replays** | **`1.09 µs`** | **`915 K/s`** | `HKDF-SHA384` + `SipHash-2-4-128` MAC + `2,048`-slot `RFC 6479` replay bitmap |
| **Verify a pass cookie** (cache miss, full decryption) | **`3.15 µs`** | **`317 K/s`** | `HKDF-SHA384` per-cookie key derivation + `AES-256-GCM` AEAD open |

### Binary & memory footprint

With the TLS stack, WASM probe, signing SDK, and Web Console built in, the static Linux binary is just **`9,556,968 bytes` (`9.1 MiB`)**.

| Component | Measured | CI Ceiling & Notes |
| :--- | ---: | :--- |
| **Static Linux binary (`silkgate`)** | **`9.1 MiB`** | **`< 10 MiB`** CI limit (`musl` static PIE, stripped, zero dynamic libraries) |
| **Idle resident memory (`VmRSS`)** | **`13.1 MiB`** | Read from `/proc/<pid>/status` on 4 vCPUs (`< 20 MiB` target, no Redis or database) |
| **Active resident memory (`VmRSS`)** | **`29.4 MiB`** | Measured at `112k req/s` across 64 concurrent connections (`< 50 MiB` with Country + ASN `.mmdb`) |
| **Browser WASM micro-VM** | **`15.6 KiB`** | **`<= 16 KiB`** CI limit (`#![no_std]`, ephemeral stream-masked strings) |
| **Challenge HTML / API SDK / Web Console** | **`3.9 KiB` / `1.98 KiB` / `70.9 KiB`** | **`<= 4 KiB` / `<= 2 KiB` / `<= 100 KiB`** gzipped CI limits (`rust-embed`) |

---

## How It Compares

| Approach | What it checks | What visitors experience | What you run |
| :--- | :--- | :--- | :--- |
| **Nginx per-IP limits** | Request rate per IP address | Everyone behind one office/campus NAT shares one quota | Your existing Nginx |
| **SHA-256 proof-of-work proxy** | Whether the client spent enough CPU time hashing | Visitors watch a spinner while the browser hashes. Scrapers can replay API requests with unbound cookies. | A challenge proxy daemon |
| **Cloud bot filtering** | Provider-managed signals and IP reputation | Provider-managed challenges | Point your DNS or CNAME at the provider |
| **Multi-container WAF** | Request signatures, payload rules, and rate thresholds | Depends on which rules you enable | Multiple services, often with an external database |
| **SilkGate** | Browser WASM signals, TLS-bound cookies, crawler checks via `FCrDNS` or CIDR, optional API request signatures | Silent WASM check in `< 15 ms`. The card stays hidden for `200 ms`. Checkbox for uncertain results. Separate quotas per session. | **One `9.1 MiB` binary (`13.1 MiB` idle RAM) at your origin** |

### Which one fits your stack?

- **Just need a per-IP limit?** Stock Nginx `limit_req` already does that well.
- **Serving static files worldwide or fending off volumetric L3/L4 DDoS attacks?** Keep your CDN in front.
- **Want to run bot filtering on your own servers?** SilkGate verifies browsers, applies your rules to verified search and AI crawlers, and signs API requests to stop replays. Sessions behind the same NAT get separate limits.

---

## Quick Start

All three setups start in **`observe` (dry-run) mode**. Check live traffic in the Web Console and exempt non-browser clients before switching to `enforce`.

### 1. Static Linux binary (`x86_64` or `arm64`)

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh

# Point `target` in /etc/silkgate/silkgate.toml to your origin (default http://127.0.0.1:3000), validate, and start:
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate

# Copy the random /<console-slug>/ URL and one-time `sgadmin` password printed on first boot:
sudo journalctl -u silkgate -n 30 --no-pager
```

### 2. Rootless Docker container (`UID 1000`)

```bash
# Option A: Origin reachable on host port 3000 (0.0.0.0:3000 or published container port on macOS/Windows/Linux):
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

# Option B: Linux host where the origin listens only on 127.0.0.1:3000:
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # read the one-time `sgadmin` password & `/<console-slug>/` path
```

### 3. Nginx, Caddy, or Traefik integration

- **Nginx in Docker Compose:** Replace `image: nginx:*` with `ghcr.io/basicblockai/silkgate-nginx:latest` and keep your existing `nginx.conf`, TLS certificates, and ports untouched (see [`deploy/compose.nginx.yaml`](./deploy/compose.nginx.yaml)).
- **Behind Nginx on the host:** Point `proxy_pass` at `http://127.0.0.1:8080` and forward `$ssl_ciphers` and `$ssl_curves`.
- **ForwardAuth sidecar (`112k req/s`):** Your proxy still forwards the traffic. Run `silkgate init` to generate the `auth_request` or `forward_auth` snippet:
  ```bash
  silkgate init --nginx     # also supports --caddy and --traefik
  ```

For **standalone HTTPS on `:443`**, set `bind = "0.0.0.0:443"` under `[server]` and configure `cert_file` and `key_file` under `[tls]` in `silkgate.toml`.

### Configure rules in 25 lines (`silkgate.toml`)

Edit rules in the Web Console or in `silkgate.toml`. SilkGate uses `ArcSwap` to reload them without dropping connections:

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"

[security]
protection_mode = "observe"   # Check which rules match live requests in the Web Console, then switch to "enforce"

[bots]
seo_engines = "allow"         # FCrDNS-verified Googlebot, Bingbot, Baiduspider, Applebot
ai_search = "allow"           # Verified OAI-SearchBot, PerplexityBot, DuckAssistBot
ai_training = "deny"          # Block GPTBot, ClaudeBot, Bytespider, CCBot
spoofed_bots = "deny"         # Block scripts faking Googlebot/Bingbot User-Agents

[[routes]]
pattern = "/api/webhook/*"
level = "exempt"              # List webhook and mobile app routes above /*

[[routes]]
pattern = "/api/search"
level = "silent"
session_rpm = 60              # 60 req/min per browser session_id (NAT-safe)
require_dynamic_sig = true    # Require one-time X-Silkgate-Sig from /__silkgate/sdk.js

[[routes]]
pattern = "/*"
level = "silent"
```

> [!IMPORTANT]
> **Exempt non-browser clients before switching from `observe` to `enforce`.**
>
> Native iOS/Android apps, mini-programs, partner backend services, payment webhooks, and uptime probes can’t run the WASM browser check. On protected routes they receive `HTTP 403` with `{"error":"silkgate_verification_required"}`. Exempt them by path, IP, or token:
>
> 1. **Dedicated paths (`level = "exempt"`):** SilkGate checks routes from top to bottom and uses the first match. Place `/api/app/*`, `/api/webhook/*`, or `/healthz` **above `/api/*` and `/*`**, or click **Exempt path** in the Web Console’s **Live Inspector**.
> 2. **Trusted server IPs (`allow_ips`):** Add fixed partner or probe IPs/CIDRs under `[security]`.
> 3. **Secret header token (`bypass_token`):** For probes with changing IPs or internal SSR requests, configure `bypass_token` under `[security]` and send `X-Silkgate-Bypass: <token>` on each request. SilkGate compares the token in constant time and removes the header before forwarding the request.

See the [installation and configuration guide](https://silkgate.io/docs/) for complete Nginx TLS header forwarding, Web Console routing, and certificate setup.

---

## Key Capabilities

### Sub-15 ms WASM browser verification (no proof of work)

On the first page load, a `15.6 KiB` `#![no_std]` WebAssembly micro-VM compares the execution environments of the main thread and a Web Worker. It checks page layout and rendering for inconsistencies and detects automation through side channels. The server checks the `User-Agent` against the TLS handshake. The probe takes `< 15 ms` locally, excluding network RTT. Most browsers pass before the challenge card appears at `200 ms`.

A corporate TLS inspection proxy or an open DevTools window can make the result ambiguous. In that case, SilkGate shows a **One-Click Checkbox** in a closed shadow root instead of returning `403`. It works with keyboards and screen readers and supports 10 languages.

### Stateless pass cookies with 3 binding modes

After verification, SilkGate mints a 60-character stateless cookie (`HKDF-SHA384 + AES-256-GCM`) and binds it to the strongest client profile the gateway can see:
1. **On direct HTTPS connections (`:443`)**, SilkGate uses the cipher suites and extensions Rustls reads from the TLS `ClientHello`, with GREASE values normalized.
2. **Behind a trusted proxy**, SilkGate uses forwarded handshake variables such as Nginx `$ssl_ciphers` and `$ssl_curves`.
3. **Over plain HTTP**, SilkGate falls back to normalized HTTP client traits.

Copy a browser cookie into `curl` or Python and it fails verification if the client profiles differ. By default (`strict_ip_binding = false`), the cookie stays valid when a phone switches between Wi-Fi and 5G or a browser switches between IPv4 and IPv6 (`Happy Eyeballs`).

### Sign API requests without changing backend code (`/__silkgate/sdk.js`)

Set `require_dynamic_sig = true` on high-value routes and place `<script src="/__silkgate/sdk.js"></script>` in `<head>` before your application scripts. The SDK (`1.98 KiB` gzipped) wraps same-origin `fetch` and `XMLHttpRequest` calls. It computes `X-Silkgate-Sig` over the HTTP method, path, query parameters, timestamp, tab ID, and monotonic sequence number. It skips cross-origin requests, leaving third-party CORS preflights untouched.

SilkGate verifies each signature and checks its sequence number against a `2,048`-entry `RFC 6479` sliding replay bitmap. Requests in a `Promise.all` batch can arrive out of order without triggering the replay check. SilkGate strips the header before forwarding the request upstream.

### Search and AI crawler checks with offline GeoIP

SilkGate verifies search and AI crawlers asynchronously using Forward-Confirmed Reverse DNS (`FCrDNS`) and `O(log N)` lookups over merged CIDR ranges. You can enable background updates to sync the official IP lists from Google, Bing, Apple, DuckDuckGo, OpenAI, and Perplexity using `ETag` and `304` responses.

Run `silkgate geoip update` to download the Country and ASN `.mmdb` databases for offline use. No account required. With ASN data loaded and `escalate_datacenter_asn = true`, SilkGate raises the check from `silent` to `checkbox` for requests from cloud and VPS datacenters. Residential visitors see no change.

### Built-in Web Console & `silkgate top`

The bilingual Web Console (`70.9 KiB` gzipped) shares the proxy port. On first boot, SilkGate prints the random 18-character console path (`/<slug>/`) and a one-time `sgadmin` password. It stores only a salted `PBKDF2-HMAC-SHA384` hash in a file with mode `0600`. Use Policy Studio to edit rules visually, test which rule matches a path in real time, or edit `silkgate.toml` without losing comments. Live Inspector shows the last 200 events. Exempt a path or block an IP or ASN in one click. Scrape `/metrics` with Prometheus or run `silkgate top` in a terminal.

---

## Request Pipeline

```mermaid
flowchart LR
    Req["Client Request"] --> Exempt{"1. Exempt Route /<br/>IP / Static Asset?"}
    Exempt -- "Yes" --> Origin["Upstream Origin<br/>(HTTP / SSE / WebSocket)"]
    Exempt -- "No" --> Pass{"2. Valid 60-Char<br/>TLS-Bound Pass?"}
    Pass -- "Valid" --> Sig["3. Optional X-Silkgate-Sig<br/>& Session RPM Quota"] --> Origin
    Pass -- "Missing / Mismatch" --> Bot{"4. FCrDNS / CIDR<br/>Crawler Check"}
    Bot -- "Verified SEO / AI Search" --> Origin
    Bot -- "Spoofed / AI Training" --> Block["HTTP 403"]
    Bot -- "Unverified Visitor" --> Gate["5. < 15 ms Silent WASM<br/>or 1-Click Checkbox"] --> Mint["Mint Pass Cookie"]
```

---

## Documentation

- [Online Documentation](https://silkgate.io/docs/) · [Interactive Playground](https://silkgate.io/playground)
- [Quick Start for a Linux VPS](./docs/guide/en/overview.md) · [简体中文](./docs/guide/zh-CN/overview.md)
- [Configuration & Non-Browser Exemptions](./docs/guide/en/configuration.md) · [简体中文](./docs/guide/zh-CN/configuration.md)
- [System Architecture & Wire Format](./docs/architecture.md)
- [Changelog](./CHANGELOG.md)

## Development & Verification

Requires Rust `1.99+` (with `wasm32-unknown-unknown`), Node.js `22+`, and `pnpm` via Corepack.

```bash
# Install frontend & website dependencies once
pnpm --dir web/admin install --frozen-lockfile
npm --prefix website ci && npm --prefix website run build

# Build WASM, run all tests (including UI and website), and check rustfmt, Clippy (-D warnings), architecture, and docs
cargo xtask verify

# Benchmark the hot path and HTTP throughput with 4 workers
cargo run --release -p silkgate --example bench

# Build a stripped, path-remapped release binary (pass --target x86_64-unknown-linux-musl with +crt-static for static musl)
cargo xtask release
```

## Contributing & Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
- Use GitHub Private Vulnerability Reporting to report vulnerabilities or verification bypasses. See [SECURITY.md](./SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
