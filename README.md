<div align="center">

<a href="https://silkgate.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>Self-hosted bot protection for websites and APIs</h3>

<p>
  <strong>Verify real browsers first, then rate-limit and protect APIs by session instead of by IP.</strong><br>
  <strong>9.1 MiB</strong> static Rust binary · <strong>13.1 MiB</strong> idle RSS · Built-in Web Console · Standalone or alongside Nginx
</p>

</div>

- **Local `< 15 ms` browser check.** Runs a WebAssembly environment check in the browser without proof-of-work hashing; uncertain requests fall back to a checkbox.
- **Per-session rate limits.** Quotas apply per verified browser session rather than per public IP, so one busy client behind an office or campus NAT never blocks everyone else.
- **TLS-bound cookies & API signing.** Pass cookies bind to the client’s TLS profile (surviving Wi-Fi ↔ cellular switches while failing in `curl`); optional client-side signing stops API replays with zero backend changes.
- **Verified crawler rules.** Checks DNS and official IP ranges to let real search and AI search crawlers through while blocking spoofed `User-Agent`s and bulk scrapers.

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

Per-IP rate limits struggle on shared networks and high-cost endpoints: set the threshold too low and legitimate users behind an office or campus NAT block each other; set it high enough for a shared IP and automated clients can hammer `/api/search` or `/api/chat`. SilkGate verifies the client environment first, then enforces limits per session and per request:

| Scenario | Per-IP limits / plain page gates | SilkGate |
| :--- | :--- | :--- |
| Multiple browsers share an office or campus NAT IP | Everyone shares one quota; one noisy client blocks the whole IP | Each verified browser session gets its own quota; only that session receives `HTTP 429` |
| A mobile user switches between Wi-Fi and cellular | Treated as a new IP or re-challenged | Pass cookie binds to the client’s TLS profile rather than locking to one IP |
| Browser cookie exported to `curl` or Python scripts | Calls backend APIs directly until the cookie expires | Rejected on TLS profile mismatch; optional request signing blocks packet replays |

SilkGate is written in pure Rust (`Tokio + Rustls + Hyper 1.x`) and packages TLS 1.3 termination, the WASM browser probe, the client signing SDK, and the Web Console into a single static binary. Deploy it directly at your origin while keeping your existing DNS and CDN, with no Redis or PostgreSQL. Upstream HTML, JSON, `SSE` token streams, and `WebSocket` upgrades pass through unmodified.

---

## Quick Start

SilkGate starts in **`observe` (dry-run) mode** by default, logging decisions without blocking traffic until you review live requests in the Web Console.

### Static Linux binary (`x86_64` / `arm64`)

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
# Point `target` in /etc/silkgate/silkgate.toml to your app port (default http://127.0.0.1:3000), then start:
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 25 --no-pager   # prints Web Console URL & initial password
```

### Docker (`UID 1000`)

```bash
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # prints Web Console URL & initial password
```

- **Docker Compose + Nginx:** Replace `image: nginx:*` with `ghcr.io/basicblockai/silkgate-nginx:latest` ([Compose example](./deploy/compose.nginx.yaml)). Your existing `nginx.conf`, certificates, and ports stay unchanged.
- **Host Nginx, Caddy, or Traefik:** Run `silkgate init --nginx` (or `--caddy` / `--traefik`) to generate a ForwardAuth integration snippet.

> [!IMPORTANT]
> Payment webhooks, native mobile app endpoints, and health checks cannot run browser checks. Before switching from `observe` to `enforce`, exempt those paths in the Web Console under **Live Inspector → Exempt path**. For Linux host-loopback origins (`--network host`), direct `:443` HTTPS, and Nginx TLS header forwarding, see the **[5-Minute Deployment Guide](https://silkgate.io/docs/)**.

---

## Benchmarks

4 workers · 64 HTTP keep-alive connections · same origin. Full reverse-proxy mode includes pass-cookie validation, TLS profile checks, and request-header sanitization (`65%` of bare Nginx 1.27 `proxy_pass` throughput, `+0.79 ms` at `p50`):

```text
HTTP path (4 workers, 64 conns)          Throughput (req/s)                       p50       p99

Direct HTTP Origin (no proxy)            ############################  140,900   0.41 ms   0.94 ms
SilkGate ForwardAuth (/__silkgate/auth)  ##################             89,600   0.69 ms   1.48 ms
Nginx 1.27 proxy_pass (no bot checks)    ###########                    56,000   0.93 ms   4.18 ms
SilkGate Reverse Proxy (pass + headers)  #######                        36,500   1.72 ms   2.83 ms
```

| Metric | Measured | Notes |
| :--- | ---: | :--- |
| **Static Linux binary (`silkgate`)** | **`9.1 MiB`** | `musl` static executable (`< 10 MiB` CI limit, zero dynamic libraries) |
| **Resident memory (`VmRSS`)** | **`13.1 MiB` idle** | **`30.8 MiB`** under 64-conn load (`< 50 MiB` with offline Country + ASN `.mmdb`) |
| **Embedded web assets** | **`15.6 KiB` WASM** | `3.9 KiB` challenge HTML · `1.98 KiB` API SDK · `70.9 KiB` Web Console (gzipped) |
| **Pass cookie check (1 core)** | **`137.6 ns`** (`7.27 M/s`) | Cached session + TLS/HTTP profile check (`3.09 µs` on cold `AES-256-GCM` decrypt) |
| **API signature & replay check (1 core)** | **`1.11 µs`** (`900 K/s`) | `X-Silkgate-Sig` MAC + `2,048`-request sliding replay window |
| **IP range lookup (1 core)** | **`22.5 ns`** (`44.5 M/s`) | Binary search across `8,192` merged IPv4 `/24` ranges |

Measured on Linux `x86_64`, AMD EPYC 7642, Rust `1.99.1`, and `nginx:1.27-alpine` (`worker_processes 4; keepalive 64; access_log off`). Reproduce locally ([benchmark source](./crates/silkgate/examples/bench.rs)):

```bash
cargo run --release -p silkgate --example bench -- --with-nginx-docker
```

---

## How It Compares

| Approach | What it checks | Shared IPs & API traffic | Deployment |
| :--- | :--- | :--- | :--- |
| **Nginx per-IP limits** | Request rate per source IP | Users behind one office or campus NAT share one quota | Existing Nginx |
| **SHA-256 proof of work** | Client CPU time spent hashing | First visit waits on hashing; unbound cookies remain reusable across HTTP tools | Challenge proxy |
| **Cloud bot filtering** | Provider signals & IP reputation | Challenge behavior and quotas managed by the provider | DNS / CNAME routed through provider |
| **Rule-based WAF** | Request rules & payload signatures | Focuses on exploit payloads; rate rules typically key on IP | Gateway service, often with external cache or DB |
| **SilkGate** | `< 15 ms` WASM probe, TLS-bound cookies, API request signatures, DNS/IP crawler checks | Card delayed `200 ms` with checkbox fallback; per-session quotas and replay checks | **One `9.1 MiB` binary (`13.1 MiB` idle RAM) at your origin** |

---

## Documentation & Community

- **[Documentation](https://silkgate.io/docs/)** · **[Interactive Playground](https://silkgate.io/playground)** · **[5-Minute Quickstart](./docs/guide/en/overview.md)** · **[Architecture & Wire Format](./docs/architecture.md)** · **[Changelog](./CHANGELOG.md)**
- **Build & test from source:** `cargo xtask verify` (full test & size gate) · `cargo xtask release` (stripped binary). See **[CONTRIBUTING.md](./CONTRIBUTING.md)**.
- **Security:** Report vulnerabilities privately via GitHub Private Vulnerability Reporting. See **[SECURITY.md](./SECURITY.md)**.
- **License:** [Apache License, Version 2.0](./LICENSE)
