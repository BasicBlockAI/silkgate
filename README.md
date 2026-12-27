<div align="center">

<a href="https://silkgate.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg">
    <img src="./docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>A reverse proxy for blocking web scrapers.</h3>

<p>
  SilkGate is written in Rust and ships as a single binary, including a web console.<br>
  Run it standalone or alongside Nginx or Caddy.
</p>

</div>

- **Browser checks** detect signs of headless automation in milliseconds, with a checkbox fallback and support for TLS-bound cookies.
- **Crawler verification** uses DNS records or published IP ranges to distinguish legitimate search and AI crawlers from impostors.
- **API protection** lets you set per-session rate limits and require signed requests to prevent replays.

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
  <a href="https://silkgate.io/playground"><strong>Try the playground</strong></a>
  &nbsp;·&nbsp;
  <a href="#quick-start">Quick Start</a>
  &nbsp;·&nbsp;
  <a href="#why-silkgate">How It Compares</a>
  &nbsp;·&nbsp;
  <a href="https://silkgate.io/docs/">Documentation</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/BasicBlockAI/silkgate/issues/new/choose">Report an issue</a>
</p>

</div>

---

## Overview

<p align="center">
  <a href="https://silkgate.io">
    <img src="./docs/assets/console-en.png" alt="SilkGate web console in English" width="920">
  </a>
</p>

A scraper can rotate through a pool of residential IPs. An entire office can share one. SilkGate lets you set a limit on `/api/search` for each browser session, so one user hitting that limit can’t use up everyone else’s quota.

You can try the rules on live traffic before you start blocking requests. The starter configurations use `observe` mode. Open the web console to see which requests would trigger a browser check, hit a rate limit, or be blocked.

SilkGate uses Tokio, Rustls, and Hyper 1.x. It can terminate TLS 1.3 on `:443` or handle access checks for Nginx, Caddy, or Traefik.

The static Linux binary is under 10 MiB and includes the browser check, API signing SDK, and web console. Idle memory use is under 20 MiB with the default configuration. You don’t need Redis or PostgreSQL.

For verified visitors, SilkGate forwards HTML, JavaScript, and JSON byte for byte. It streams server-sent events (SSE) as they arrive, including tokens from chat APIs, and passes through WebSocket upgrades (`101 Switching Protocols`).

> [!NOTE]
> SilkGate filters HTTP requests at the application layer (L7). It doesn't cache static files or absorb volumetric DDoS attacks (L3/L4). You can keep your existing CDN or DDoS protection in front of SilkGate.

---

## Why SilkGate?

The table compares common configurations. Features and timings vary by deployment, device, and policy.

| Feature | SHA-256 proof-of-work proxy | CDN bot filtering | Multi-container WAF | SilkGate |
| :--- | :--- | :--- | :--- | :--- |
| **First visit** | Browser solves a hash puzzle (e.g. `1–3 s`) | May load a cross-origin challenge | May inject scripts or display a prompt | WASM probe runs in `< 15 ms`. The verification card appears after `200 ms` if needed. |
| **Copied cookies** | An unbound cookie can be reused in another client | IP binding can require another check after a network change | Depends on session rules | Checks the client’s TLS or HTTP profile in `~100 ns` |
| **API replay** | Proof of work alone doesn’t sign requests | Requires API rules at the edge | Depends on configured rules | Optional `X-Silkgate-Sig` with a 2,048-request replay window |
| **Shared IPs** | Subnet limits can affect multiple users | IP reputation can affect everyone behind a NAT | IP limits share one quota | Each `session_id` gets its own quota |
| **Routing** | Can use existing DNS | Usually routes through the provider via DNS or CNAME | Can use existing DNS | Can run at the origin with your existing DNS |
| **Deployment** | Local daemon, often configured via YAML or CLI | Managed service | Multiple services, sometimes an external database | One binary under 10 MiB, including the web console |

---

## Key Capabilities

### Browser checks

On a first visit, a WebAssembly probe (`#![no_std]`, under 16 KiB) compares the main thread and worker environments, checks rendering and layout, and looks for signs of automation. SilkGate also compares the browser’s User-Agent with the TLS handshake. The `< 15 ms` figure measures probe execution, excluding network time. The automatic check requires no proof-of-work puzzle.

If the result is inconclusive, SilkGate asks the visitor to check a box. The checkbox runs in a closed Shadow DOM and supports keyboard and screen reader access. Prompts are available in 10 languages.

### Session cookies

After verification, SilkGate issues a 60-character, stateless cookie using HKDF-SHA384 and AES-256-GCM. It binds the cookie to the client profile available at your proxy.

- **Direct HTTPS** uses the TLS `ClientHello` that Rustls receives.
- **Behind a trusted proxy**, SilkGate can use forwarded TLS details such as Nginx’s `$ssl_ciphers` and `$ssl_curves`.
- **When TLS details are unavailable**, SilkGate uses HTTP headers to identify the client profile.

A cookie copied from a browser to `curl` or Python fails verification if the profiles differ. By default, the cookie stays valid when a phone switches between Wi-Fi and 5G or a browser switches between IPv4 and IPv6 (Happy Eyeballs).

### API request signing

To reject replays on a route, set `require_dynamic_sig = true` and add `<script src="/__silkgate/sdk.js"></script>` to `<head>` before your application scripts. The optional SDK (under 2 KiB gzipped) signs same-origin `fetch` and `XMLHttpRequest` calls. Your backend needs no changes.

The `X-Silkgate-Sig` header covers the HTTP method, request path, query parameters, and an increasing sequence number. SilkGate checks for replays with a 2,048-entry sliding bitmap (RFC 6479), which accepts parallel requests that arrive out of order. It verifies the signature in about 150 ns and removes the header before forwarding the request.

### Per-session rate limits

Set `session_rpm` on a route to cap requests per minute for each `session_id`. You can give search, chat, and checkout separate limits. When a session exceeds its limit, SilkGate returns `HTTP 429` with `Retry-After`. Other sessions on the same office or campus network keep their own quotas.

### Search and AI crawlers

SilkGate checks crawler identities using forward-confirmed reverse DNS (FCrDNS) or published IP ranges (CIDR). It runs DNS lookups asynchronously, caches the results, and can sync official IP feeds.

You can allow verified search crawlers such as Googlebot, Bingbot, and Baiduspider, as well as AI search crawlers like OAI-SearchBot and PerplexityBot. Separate rules cover impostors and training crawlers such as GPTBot, ClaudeBot, and Bytespider.

Run `silkgate geoip update` to download local country and ASN databases (`.mmdb`). No account is required. With ASN data available, SilkGate can ask visitors from cloud data centers to check a box on routes that normally use automatic checks.

### Web console

The console supports English and Simplified Chinese and shares the proxy’s port. On first start, SilkGate prints a random 18-character path (`/<slug>/`) and the initial `sgadmin` password. It stores a salted PBKDF2-HMAC-SHA384 password hash in a file with permissions `0600`.

Use Policy Studio or edit `silkgate.toml` directly in the console. The editor preserves comments, and SilkGate applies policy changes through `ArcSwap` without restarting. The Live Inspector shows the latest 200 events. From there you can exempt a path or block an IP address or ASN. For monitoring, use the console’s Prometheus `/metrics` endpoint or run `silkgate top`.

---

## Quick Start

Choose one of the three options below. The starter configurations use **`observe` mode**. Review the requests in the web console and exempt non-browser clients before switching to `enforce`.

### 1. Install the static Linux binary (`x86_64` or `arm64`)

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh

# Point `target` in /etc/silkgate/silkgate.toml to your origin (default http://127.0.0.1:3000), validate, and start:
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate

# Copy the random /<console-slug>/ URL and one-time `sgadmin` password printed on first boot:
sudo journalctl -u silkgate -n 30 --no-pager
```

### 2. Run the rootless Docker container (UID 1000)

```bash
# Option A: Origin reachable on host port 3000 (0.0.0.0:3000 or published container port on macOS/Windows/Linux):
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

# Option B: Linux host where the origin binds strictly to 127.0.0.1:3000:
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # read the one-time `sgadmin` password & `/<console-slug>/` path
```

### 3. Use Nginx, Caddy, or Traefik

- **Nginx container.** Replace `image: nginx:*` with `ghcr.io/basicblockai/silkgate-nginx:latest` in your Compose file. Keep your Nginx configuration, certificates, and ports. See [`deploy/compose.nginx.yaml`](./deploy/compose.nginx.yaml).
- **Existing Nginx proxy.** Point `proxy_pass` at `http://127.0.0.1:8080` and forward the TLS handshake details from `$ssl_ciphers` and `$ssl_curves`.
- **ForwardAuth.** To have your existing proxy call SilkGate for access checks, generate a configuration snippet with the following command.
  ```bash
  silkgate init --nginx     # also supports --caddy and --traefik
  ```

For **standalone HTTPS**, set `bind = "0.0.0.0:443"` under `[server]` and set `cert_file` and `key_file` under `[tls]` in `silkgate.toml`. SilkGate uses Rustls for TLS 1.3 with `X25519MLKEM768`.

> [!IMPORTANT]
> **Exempt non-browser clients before switching from `observe` to `enforce`.**
>
> Native iOS and Android apps, mini-programs, partner services, payment webhooks, and health probes can’t complete the browser check. On protected routes, their API requests receive `HTTP 403` with `{"error":"silkgate_verification_required"}`. Choose an exemption that fits the caller.
>
> 1. **Dedicated paths.** Routes match from top to bottom. Set `level = "exempt"` for paths such as `/api/app/*`, `/api/open/*`, `/api/webhook/*`, and `/healthz` **above `/api/*` and `/*`**. You can also select **Exempt path** in the console’s **Live Inspector**. A path exemption applies to every caller on that path.
> 2. **Fixed IP addresses.** Add trusted server IPs or CIDR ranges to `allow_ips` under `[security]`.
> 3. **Probes with dynamic IPs or internal SSR requests.** Set `bypass_token` under `[security]` and send `X-Silkgate-Bypass: <token>`. SilkGate checks the token in constant time and strips the header before forwarding the request.

See the [installation and configuration guide](https://silkgate.io/docs/) for Nginx examples, console routing, and TLS certificate permissions.

---

## Architecture & Footprint Budgets

```mermaid
flowchart LR
    Req["Client Request"] --> Exempt{"1. Exempt Route /<br/>IP / Static Asset?"}
    Exempt -- "Yes (0 ms)" --> Origin["Upstream Origin<br/>(HTTP / SSE / WebSocket)"]
    Exempt -- "No" --> Pass{"2. Valid 60-Char<br/>TLS-Bound Pass?"}
    Pass -- "Valid (~100 ns)" --> Sig["3. Optional X-Silkgate-Sig<br/>& Session RPM (~150 ns)"] --> Origin
    Pass -- "Missing / Mismatch" --> Bot{"4. FCrDNS / CIDR<br/>Crawler Check"}
    Bot -- "Verified SEO / AI Search" --> Origin
    Bot -- "Spoofed / AI Training" --> Block["HTTP 403"]
    Bot -- "Unverified Visitor" --> Gate["5. < 15 ms Silent WASM<br/>or 1-Click Checkbox"] --> Mint["Mint Pass Cookie"]
```

CI checks the sizes of the embedded assets with `cargo xtask verify` and the binary with `cargo xtask release`. The memory and latency figures below are reference measurements.

| Component / Stage | Budget / Reference Measurement | Verification & Notes |
| :--- | :--- | :--- |
| **Static Linux binary (`silkgate`)** | **`< 10 MiB`** (`~9.3 MiB` stripped release / `~7.5 MiB` `musl`) | CI-enforced release binary budget (`PT_INTERP`-free static PIE on `musl`) |
| **Idle resident memory (`VmRSS`)** | **`< 20 MiB`** (`< 50 MiB` with Country + ASN `.mmdb`) | Measured Linux idle `VmRSS`; every cache, replay ring, and log buffer is capacity-bounded |
| **Browser WASM micro-VM** | **`<= 16 KiB`** (`~15.6 KiB` stripped `#![no_std]`) | CI-enforced in `cargo xtask verify`; ephemeral stream-masked strings |
| **Challenge HTML / API SDK / Admin UI** | **`< 4 KiB` / `< 2 KiB` / `< 100 KiB`** (gzipped) | CI-enforced in `cargo xtask verify`; embedded via `rust-embed` |
| **Hot-path pass & replay verification** | **`~100 ns`** cookie check · **`~150 ns`** `X-Silkgate-Sig` | Single-core in-memory hot-path reference; lock-free `ArcSwap` policy reads |

---

## Documentation

- [Online documentation](https://silkgate.io/docs/) · [Playground](https://silkgate.io/playground)
- [First-time Linux VPS quickstart](./docs/guide/en/overview.md) · [简体中文](./docs/guide/zh-CN/overview.md)
- [Configuration and non-browser exemptions](./docs/guide/en/configuration.md) · [简体中文](./docs/guide/zh-CN/configuration.md)
- [Architecture and wire format](./docs/architecture.md)
- [Changelog](./CHANGELOG.md)

## Development & Verification

You’ll need Rust `1.99+` with the `wasm32-unknown-unknown` target, Node.js `22+`, and `pnpm` via Corepack.

```bash
# Install frontend & website dependencies once (required for Admin UI build and Website SSR checks)
pnpm --dir web/admin install --frozen-lockfile
npm --prefix website ci && npm --prefix website run build

# Run WASM build, UI/Website test suites, rustfmt, strict Clippy (-D warnings), module boundary guard, and all tests
cargo xtask verify

# Build a stripped, path-remapped release binary (pass --target x86_64-unknown-linux-musl with +crt-static for static musl)
cargo xtask release
```

## Contributing & Security

- Read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
- Report vulnerabilities and verification bypasses privately through GitHub Private Vulnerability Reporting. See [SECURITY.md](./SECURITY.md) for instructions.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
