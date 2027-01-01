<div align="center">

<a href="https://silkgate.io">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>Self-hosted bot protection for websites and APIs</h3>

<p>
  <strong>Stop vulnerability scanners and scrapers before their requests reach your origin. Rate-limit real browsers by session.</strong><br>
  <strong>10.5 MiB</strong> static Rust binary · <strong>13.1 MiB</strong> idle RSS · Built-in Web Console · Run standalone or alongside Nginx
</p>

</div>

- **Block scanners and scrapers on the first request.** In `enforce` mode, SilkGate checks the browser environment before forwarding the first request, whether a scanner is probing `/.env` or `/wp-admin` or a scraper is calling `/api/search` directly at a low per-IP rate. Requests that fail verification never reach your origin.
- **Most visitors never see a prompt, and your HTML stays intact by default.** The browser runs a local WebAssembly check in `< 15 ms`. The verification card appears after a `200 ms` delay, and visitors only need to check a box if the automatic check is inconclusive. By default SilkGate injects no scripts into your HTML, so SSR, strict `CSP`, `SSE` streams, and `WebSocket` upgrades continue to work as usual.
- **Rate-limit by session and prevent cookie reuse by scripts.** Each verified browser session has its own quota, so one person hitting the limit won't affect coworkers sharing the same public IP. Pass cookies bind to the client's TLS handshake characteristics (keeping sessions valid across network switches while rejecting copied cookies in `curl` or Python), with optional client-side request signing against API replays and no backend changes.
- **Start in observe mode and let verified search crawlers through.** SilkGate requires no additional services. By default, `observe` mode logs decisions without blocking requests so you can review live traffic and exempt paths in the Web Console before switching to `enforce`. Crawlers from Google, Bing, and AI search engines are verified via DNS and official IP ranges.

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

Access logs for public-facing services often contain requests like these:

```text
GET /.env                 404
GET /api/search?q=rust    200
```

The first request is typical of scanners looking for exposed files and directories. The second uses a valid path and valid parameters: by the time it appears in the log, your backend has already run a database query (or consumed an LLM inference call on `/api/chat`). A script that switches proxy IPs after every request or two rarely triggers per-IP rate limits, and static path blocklists cannot block `/api/search` when real users need it too.

**SilkGate verifies the browser before forwarding the first request.** In `enforce` mode, aside from routes you explicitly exempt and search crawlers verified via DNS and official IP ranges, a client must pass the in-browser WASM check (or a checkbox prompt) to obtain a pass cookie bound to its TLS handshake characteristics before any request reaches your origin.

- **No need to update rules every time scanners or scrapers change tactics.** Command-line scanners such as `nuclei`, `ffuf`, and `sqlmap`, along with plain Python and Go HTTP scripts, don't run the code on the verification page, so SilkGate blocks their first request to a protected route. You don't need to add rules when scanners expand their wordlists or scrapers switch proxy IPs.
- **Protect expensive APIs after verification:**
  - **Users sharing a public IP:** Each verified browser session has its own quota. Only the session that exceeds its limit receives `HTTP 429`; other users on the same office or campus network are unaffected.
  - **Switching from Wi-Fi to cellular:** Pass cookies bind to the client's TLS handshake characteristics, so the session stays valid even when the client's IP address changes.
  - **Copied cookies and replayed requests:** If someone copies a browser cookie into `curl` or a Python script, SilkGate rejects the request when the TLS profile doesn't match. Sensitive APIs can also require single-use signatures from the `2.8 KiB` gzipped SDK. Load it with one `<script>` tag or enable automatic `<head>` injection; calls across subdomains such as `www` and `api` work without backend code changes.
- **Manage multiple sites and regional rules:** Route domains to separate backends with `[[sites]]` and scope rules per domain with `[[routes]]`. After downloading the offline GeoIP database in the console, you can require a checkbox or return `403` by country or region.
- **Keep your CDN, or serve HTTPS directly on `:443`:** SilkGate works behind Cloudflare, Alibaba Cloud CDN, or Tencent EdgeOne. Configure your CDN's origin-facing addresses in the console so visitor IPs resolve accurately; when a CDN handles HTTPS, SilkGate verifies pass cookies using the browser traits available to it. On servers without Nginx, SilkGate can serve TLS 1.3 directly on `:443` and request or renew Let's Encrypt certificates without Certbot.
- **Traffic trends, optional request logs, and webhook/email alerts, with no external database:** The Web Console retains `24h` and `7d` traffic charts for each site across restarts, and clicking a bar searches saved logs for that window. File logging is off by default; enable rotating `.jsonl` / `.gz` logs in the console when you need searchable history or CSV/JSONL exports, and configure optional webhook alerts (Slack, Discord, Telegram, Feishu/Lark, DingTalk, WeCom, or custom JSON) or direct SMTP email alerts—with built-in signals and custom per-domain/path rules—for origin `5xx` errors, `403` blocks, API abuse, login attempts, or expiring TLS certificates. Built in Rust with Tokio, Rustls, and Hyper 1.x, SilkGate includes an English/Chinese Web Console and needs no Redis or PostgreSQL.

---

## Quick Start

SilkGate runs in **`observe` (dry-run) mode** by default, logging decisions without blocking requests. Review live traffic and adjust your rules in the Web Console, then switch to `enforce` when you're ready to start blocking.

### Static Linux binary (`x86_64` / `arm64`)

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
# Set `target` in /etc/silkgate/silkgate.toml to your backend URL (default http://127.0.0.1:3000), then start SilkGate:
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 25 --no-pager   # show the Web Console URL and initial password
```

### Docker (`UID 1000`)

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # show the Web Console URL and initial password
```

- **Docker Compose + Nginx:** Replace the `nginx:*` image in your Compose file with `ghcr.io/basicblockai/silkgate-nginx:latest` ([Compose example](./deploy/compose.nginx.yaml)). Keep your existing `nginx.conf`, certificates, and port mappings.
- **Nginx, Caddy, or Traefik running on the host:** Run `silkgate init --nginx` (or `--caddy` / `--traefik`) to generate a ForwardAuth configuration snippet.
- **Multiple domains on one server:** Use `[[sites]]` to map domains to backends. If SilkGate serves HTTPS directly on port `443`, enable `acme_enabled = true` under `[tls]` for automatic Let's Encrypt certificates (or supply per-site PEM files). To apply a protection rule to one domain, add `host = "chat.example.com"` to that `[[routes]]` entry. Follow the [multi-domain guide](https://silkgate.io/docs/modes#multi-site).
- **Upgrades preserve your settings and active sessions:** Re-run `curl -fsSL https://silkgate.io/install.sh | sudo sh` on Linux to check your configuration with the new binary before restarting. In Docker, pull the new image and recreate the container with the same volumes. Existing `silkgate.toml` rules, your console password, `master.key` (unexpired visitor passes), traffic charts, GeoIP databases, and certificates stay intact.

> [!IMPORTANT]
> Payment webhook senders, native mobile apps, and health check clients can't complete browser verification. Before switching from `observe` to `enforce`, exempt the corresponding paths in the Web Console under **Live Inspector → Exempt path**. For containerized Compose origins, serving HTTPS directly on port `443`, or forwarding TLS headers from Nginx, see the **[5-Minute Deployment Guide](https://silkgate.io/docs/)**.

---

## Benchmarks

The benchmark used 4 workers and 64 HTTP keep-alive connections to the same origin. In full reverse-proxy mode, SilkGate validates pass cookies, checks client TLS profiles, and sanitizes request headers; with the same configuration, Nginx 1.27 handled forwarding through `proxy_pass` alone, and SilkGate achieved `65%` of Nginx's throughput with `0.79 ms` of additional latency at `p50`:

```text
HTTP path (4 workers, 64 conns)          Throughput (req/s)                       p50       p99

Direct HTTP Origin (no proxy)            ############################  140,900   0.41 ms   0.94 ms
SilkGate ForwardAuth (/__silkgate/auth)  ##################             89,600   0.69 ms   1.48 ms
Nginx 1.27 proxy_pass (no bot checks)    ###########                    56,000   0.93 ms   4.18 ms
SilkGate Reverse Proxy (pass + headers)  #######                        36,500   1.72 ms   2.83 ms
```

| Metric | Measured | Notes |
| :--- | ---: | :--- |
| **Static Linux binary (`silkgate`)** | **`10.5 MiB`** | Statically linked with `musl`, no dynamic library dependencies |
| **Resident memory (`VmRSS`)** | **`13.1 MiB` idle** | **`30.8 MiB`** with 64 concurrent connections (`< 50 MiB` with offline Country and ASN `.mmdb` databases loaded) |
| **Embedded web assets** | **`15.6 KiB` WASM** | `4.0 KiB` verification page · `2.8 KiB` signing SDK · `112.1 KiB` Web Console (page, SDK, and console sizes are gzipped; WASM is uncompressed) |
| **Pass cookie check (1 core)** | **`137.6 ns`** (`7.27 M/s`) | Includes TLS/HTTP profile checks on session cache hit (`3.09 µs` for full `AES-256-GCM` decrypt on cache miss) |
| **API signature & replay check (1 core)** | **`1.11 µs`** (`900 K/s`) | Verifies `X-Silkgate-Sig` MAC and checks replays across a `2,048`-request sliding window |
| **IP range lookup (1 core)** | **`22.5 ns`** (`44.5 M/s`) | Binary search across `8,192` merged IPv4 `/24` ranges |

The benchmark ran on Linux `x86_64` with an AMD EPYC 7642, Rust `1.99.1`, and `nginx:1.27-alpine` (`worker_processes 4; keepalive 64; access_log off`). Run the following command from the repository root to reproduce ([benchmark source](./crates/silkgate/examples/bench.rs)):

```bash
cargo run --release -p silkgate --example bench -- --with-nginx-docker
```

---

## How It Compares

| Approach | What it checks | Shared IPs and API access | Deployment |
| :--- | :--- | :--- | :--- |
| **Nginx per-IP rate limits** | Request rate per source IP | Users sharing a public IP on an office or campus network share one quota | Existing Nginx installation |
| **SHA-256 proof of work** | Hash submitted by the client | Visitors wait for the browser to compute a hash on first visit; cookies not bound to a TLS profile can still be reused in other HTTP clients | Challenge proxy |
| **Cloud bot protection** | Provider risk models and IP reputation | The provider controls when challenges appear and how rate limits are applied | Update DNS records (such as CNAME) to route traffic through the provider |
| **Rule-based WAF** | Request patterns and known attack signatures | Primarily detects known exploit payloads; rate limits are typically applied per IP | Gateway service, sometimes with an external cache or database |
| **SilkGate** | In-browser WASM check (`< 15 ms`), TLS-bound cookies, API request signatures, and crawler verification via DNS and IP ranges | Verification card delayed `200 ms`, prompting with a checkbox only when inconclusive; per-session rate limits and replay blocking | **One `10.5 MiB` binary at your origin (`13.1 MiB` idle RSS)** |

---

## Documentation & Community

- **[Documentation](https://silkgate.io/docs/)** · **[Interactive Playground](https://silkgate.io/playground)** · **[5-Minute Quickstart](./docs/guide/en/overview.md)** · **[Architecture & Wire Format](./docs/architecture.md)** · **[Changelog](./CHANGELOG.md)**
- **Build and test from source:** `cargo xtask verify` runs the full test suite and binary size checks · `cargo xtask release` builds a stripped release binary. See **[CONTRIBUTING.md](./CONTRIBUTING.md)**.
- **Security:** Report vulnerabilities privately via GitHub Private Vulnerability Reporting. See **[SECURITY.md](./SECURITY.md)**.
- **License:** [Apache License, Version 2.0](./LICENSE)
