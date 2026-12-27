<div align="center">

<a href="https://silkgate.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>Block scrapers. Let the real Googlebot through.</h3>

<p>
  A self-hosted Rust reverse proxy for websites and APIs, with a built-in Web Console.<br>
  <strong>9.1 MiB</strong> static Linux binary · <strong>13.1 MiB</strong> idle RSS · <a href="#benchmarks"><strong>89,600 req/s</strong> ForwardAuth / <strong>36,500 req/s</strong> full proxy on 4 workers</a>
</p>

</div>

- **Skip the proof-of-work spinner.** A `15.6 KiB` WebAssembly check finishes in `< 15 ms` without burning visitor CPU. Uncertain requests fall back to a simple checkbox.
- **Give each session its own quota.** Rate-limit `/api/search` or `/api/chat` per browser session. One busy user can’t use up everyone else’s quota on the same office or campus Wi-Fi.
- **Block copied cookies and API replays.** Cookies bind to the client’s TLS profile while surviving Wi-Fi ↔ 5G switches. An optional `1.98 KiB` script signs API calls with no backend changes.
- **Verify search and AI crawlers.** Checks DNS and official IP lists so real `Googlebot`, `Bingbot`, `OAI-SearchBot`, and `PerplexityBot` pass through while fake `User-Agent`s and AI training scrapers get blocked.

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
  <a href="#quick-start">Quick Start</a>
  &nbsp;·&nbsp;
  <a href="#benchmarks">Benchmarks</a>
  &nbsp;·&nbsp;
  <a href="#how-it-compares">How It Compares</a>
  &nbsp;·&nbsp;
  <a href="https://silkgate.io/docs/">Documentation</a>
</p>

</div>

---

<p align="center">
  <a href="https://silkgate.io">
    <img src="docs/assets/console-en.png" alt="SilkGate Web Console" width="920">
  </a>
</p>

## Why SilkGate?

Give `/api/search` a per-IP limit of 1 request per second in Nginx: **50 people in one office** share 1 request per second combined, while **1 scraper with 50 residential IPs** gets 50 requests per second. SilkGate counts requests per verified browser session instead. Only the session that hits the limit gets `HTTP 429`; everyone else on the same network keeps working.

SilkGate runs directly at your origin as **one `9.1 MiB` static binary** (`Tokio + Rustls + Hyper 1.x`) with TLS 1.3, the browser probe, the API signing SDK, and the Web Console built in. Keep your existing DNS and CDN. No Redis, no PostgreSQL. Verified visitors get your upstream HTML, JSON, `SSE` token streams, and `WebSocket` upgrades byte for byte.

---

## Quick Start

SilkGate boots in **`observe` (dry-run) mode** out of the box, so nothing is blocked until you review live traffic in the Web Console.

### Option 1: Static Linux binary (`x86_64` / `arm64`)

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
# Point `target` in /etc/silkgate/silkgate.toml to your app port (default http://127.0.0.1:3000), then start:
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 25 --no-pager   # prints your Web Console URL & initial password
```

### Option 2: Docker (`UID 1000`)

```bash
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # prints your Web Console URL & initial password
```

- **Already running Nginx in Docker Compose?** Swap `image: nginx:*` to `ghcr.io/basicblockai/silkgate-nginx:latest` ([example](./deploy/compose.nginx.yaml)). Your `nginx.conf`, certificates, and ports stay untouched.
- **Using host Nginx, Caddy, or Traefik?** Run `silkgate init --nginx` (or `--caddy` / `--traefik`) to generate a paste-ready integration snippet.

> [!IMPORTANT]
> Before switching from `observe` to `enforce` in the Web Console, exempt any non-browser endpoints (payment webhooks, native mobile app APIs, health checks) in **Live Inspector → Exempt path**. For Linux host-loopback origins (`--network host`), direct `:443` HTTPS, and Nginx TLS forwarding, see the **[5-Minute Deployment Guide](https://silkgate.io/docs/)**.

---

## Benchmarks

**4 workers · 64 keep-alive connections · same origin (`65%` of bare Nginx `proxy_pass` throughput while running full cookie + TLS profile checks, adding `< 0.8 ms` at `p50`).**

```text
HTTP path (4 workers, 64 conns)          Throughput (req/s)                       p50       p99

Direct HTTP Origin (no proxy)            ############################  140,900   0.41 ms   0.94 ms
SilkGate ForwardAuth (/__silkgate/auth)  ##################             89,600   0.69 ms   1.48 ms
Bare Nginx 1.27 (proxy_pass, 0 checks)   ###########                    56,000   0.93 ms   4.18 ms
SilkGate Reverse Proxy (pass + headers)  #######                        36,500   1.72 ms   2.83 ms
```

| Metric | Measured | Notes |
| :--- | ---: | :--- |
| **Static Linux binary (`silkgate`)** | **`9.1 MiB`** | `musl` static executable (`< 10 MiB` CI limit, zero dynamic libraries) |
| **Resident memory (`VmRSS`)** | **`13.1 MiB` idle** | **`30.8 MiB`** under 64-conn load (`< 50 MiB` with offline Country + ASN `.mmdb`) |
| **Client payloads** | **`15.6 KiB` WASM** | `3.9 KiB` challenge HTML · `1.98 KiB` API SDK · `70.9 KiB` Web Console (gzipped) |
| **Pass cookie check (1 core)** | **`137.6 ns`** (`7.27 M/s`) | Cached session + TLS/HTTP profile check (`3.09 µs` on cold `AES-256-GCM` decrypt) |
| **API signature & replay check (1 core)** | **`1.11 µs`** (`900 K/s`) | `X-Silkgate-Sig` MAC + `2,048`-request sliding replay window |
| **IP range lookup (1 core)** | **`22.5 ns`** (`44.5 M/s`) | Binary search across `8,192` merged IPv4 `/24` ranges |

Reproduce on your machine ([source](./crates/silkgate/examples/bench.rs), measured above on Linux `x86_64`, AMD EPYC 7642, Rust `1.99.1`, `nginx:1.27-alpine` with `worker_processes 4; keepalive 64; access_log off`):

```bash
cargo run --release -p silkgate --example bench -- --with-nginx-docker
```

---

## How It Compares

| Approach | What it checks | Visitor experience | What you run |
| :--- | :--- | :--- | :--- |
| **Nginx per-IP limits** | Request rate per IP | Everyone behind one office/campus NAT shares one quota | Your existing Nginx |
| **SHA-256 proof of work** | CPU time spent hashing | Spinner delay before reading; unbound cookies still replay APIs | A challenge proxy |
| **Cloud bot filtering** | Provider signals & IP reputation | Provider-managed challenge pages | DNS / CNAME pointed at the provider |
| **Multi-container WAF** | Request rules & payload signatures | Depends on enabled ruleset | Multiple services, often an external DB |
| **SilkGate** | `< 15 ms` WASM probe, TLS-bound cookies, DNS/IP crawler checks, optional API signatures | Hidden for `200 ms` so most browsers pass unseen; checkbox fallback; per-session quotas | **One `9.1 MiB` binary (`13.1 MiB` idle RAM) at your origin** |

---

## Documentation & Community

- **[Documentation](https://silkgate.io/docs/)** · **[Interactive Playground](https://silkgate.io/playground)** · **[Architecture & Wire Format](./docs/architecture.md)** · **[Changelog](./CHANGELOG.md)**
- **Build & test from source:** `cargo xtask verify` (full test & size gate) · `cargo xtask release` (stripped binary) — see **[CONTRIBUTING.md](./CONTRIBUTING.md)**
- **Security:** Report vulnerabilities privately via GitHub Private Vulnerability Reporting — see **[SECURITY.md](./SECURITY.md)**
- **License:** [Apache License, Version 2.0](./LICENSE)
