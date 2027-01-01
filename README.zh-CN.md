<div align="center">

<a href="https://silkgate.io/zh/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>自托管防爬网关，适用于网站和 API</h3>

<p>
  <strong>把漏洞扫描器和采集脚本拦在源站外，对真实浏览器按会话限流。</strong><br>
  一个 <strong>10.5 MiB</strong> 的 Rust 静态可执行文件 · 空载内存占用 <strong>13.1 MiB</strong> · 内置 Web 控制台 · 可独立用作反向代理，也可配合现有的 Nginx 使用
</p>

</div>

- **在网关拦住扫描器和采集脚本**：转发第一个请求前先检查浏览器环境。不管是探测 `/.env`、`/wp-admin` 的扫描器，还是直接请求 `/api/search` 的脚本，只要没通过验证，请求就到不了源站。
- **大多数访客看不到验证提示，网关默认不改写源站 HTML**：浏览器在本地运行 WebAssembly 完成验证（`< 15 ms`），验证卡片等 `200 ms` 才会显示，只有自动验证结果不明确时才需要勾选确认；放行后默认不往 HTML 里注入脚本，SSR、严格的 `CSP`、`SSE` 事件流和 `WebSocket` 均不受影响。
- **按会话限流，防止脚本冒用 Cookie 刷接口**：每个浏览器会话单独计数，办公室共用一个公网 IP 时，一人触发限流不会影响同事；通行 Cookie 绑定客户端 TLS 特征（手机切网后原会话仍然有效，复制到 `curl` 或 Python 脚本里则会被拒绝），关键接口还可在前端给请求签名防重放，后端不用改代码。
- **默认观察模式，放行已验证的搜索爬虫**：启动后默认处于 `observe` 模式，只记录判定结果、不拦截请求，可在内置 Web 控制台查看实时流量、设好免验路径后再切换到 `enforce`；通过 DNS 和官方公布的 IP 段核实 Google、Bing 和 AI 搜索引擎的爬虫身份后再放行。

<div align="center">

<p>
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p>
  <a href="https://github.com/BasicBlockAI/silkgate/releases"><img src="https://img.shields.io/github/v/release/BasicBlockAI/silkgate?style=flat-square&color=10b981" alt="Release"></a>
  <a href="https://github.com/BasicBlockAI/silkgate/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/BasicBlockAI/silkgate/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-3b82f6?style=flat-square" alt="License: Apache-2.0"></a>
  <a href="https://github.com/orgs/BasicBlockAI/packages"><img src="https://img.shields.io/badge/ghcr.io-basicblockai%2Fsilkgate-0f172a?style=flat-square&logo=docker" alt="GHCR"></a>
  <a href="https://silkgate.io/zh/playground"><img src="https://img.shields.io/badge/live_lab-silkgate.io-059669?style=flat-square" alt="在线实测"></a>
</p>

<p>
  <a href="https://silkgate.io/zh/playground"><strong>在线试用</strong></a>
  &nbsp;·&nbsp;
  <a href="#快速上手">快速上手</a>
  &nbsp;·&nbsp;
  <a href="#性能与资源占用">性能实测</a>
  &nbsp;·&nbsp;
  <a href="#方案对比">方案对比</a>
  &nbsp;·&nbsp;
  <a href="https://silkgate.io/zh/docs/">配置与接入文档</a>
</p>

</div>

---

<p align="center">
  <a href="https://silkgate.io/zh/">
    <img src="docs/assets/console-zh.png" alt="SilkGate 中文 Web 控制台" width="920">
  </a>
</p>

## 为什么用 SilkGate？

在公网服务的访问日志里，经常能看到这样的记录：

```text
GET /.env                 404
GET /api/search?q=rust    200
```

扫描器批量查找漏洞、逐个尝试常见的文件和目录时，就会发出第一类请求；第二个请求的路径和参数都没问题，后端已经执行了一次搜索（换成 `/api/chat`，后端就已经调用了一次模型）。脚本每发一两次请求就换一个代理 IP，很难触发按 IP 设置的限流规则；光靠路径黑名单也很难拦全，因为扫描器会不断尝试新路径，而 `/api/search` 这样的接口正常用户也要用。

**SilkGate 先验证浏览器，再把第一个请求转发给源站：** 在 `enforce` 模式下，除你指定免验的路径和经 DNS / 官方 IP 段核实的搜索爬虫外，客户端必须先通过浏览器里的 WASM 验证（或按提示勾选确认），拿到与自身 TLS 握手特征绑定的通行 Cookie，请求才能到达源站。

- **不用跟着扫描器和采集脚本反复改规则**：`nuclei`、`ffuf`、`sqlmap` 这些命令行工具，以及直接用 Python 或 Go 发 HTTP 请求的采集脚本，都不会运行验证页面里的代码，访问受保护路径时第一个请求就会被网关拦下。以后扫描器往字典里加了新路径，或者采集脚本换了一批代理 IP，也不用为此再加拦截规则。
- **通过验证后，继续保护开销大的接口**：
  - **办公室或学校共用一个公网 IP**：每个通过验证的浏览器会话单独计数，只有触发限流的会话会收到 `HTTP 429`，共用这个公网 IP 的其他人不受影响。
  - **手机从 Wi-Fi 切到 5G**：通行 Cookie 绑定的是客户端的 TLS 特征，切换网络后即使 IP 地址变了，原来的会话仍然有效。
  - **复制 Cookie 或重放请求**：把浏览器里的 Cookie 复制到 `curl` 或 Python 脚本里，只要 TLS 特征对不上，网关就会拒绝请求。关键接口还能开启一次性请求签名，防止别人把抓到的请求反复重发。签名 SDK 压缩后约 `2.8 KiB`，可手动加一行 `<script>` 或由网关自动写入网页 `<head>`，前端在 `www`、接口在 `api` 这类跨子域名结构也不用改后端代码。
- **一个程序管多个网站，按地区设置验证**：用 `[[sites]]` 按域名转发到不同后端，用 `[[routes]]` 给指定域名单独设规则。在后台下载离线 IP 归属库后，可以按国家或地区要求勾选验证，或直接返回 `403`。
- **保留现有 CDN，或直接监听 `443` 提供 HTTPS**：网站前面套了 Cloudflare、阿里云 CDN 或腾讯云 EdgeOne 也能继续用。在后台配好 CDN 的可信回源地址后就能识别真实访客 IP；由 CDN 负责 HTTPS 时，SilkGate 会利用可获得的浏览器请求特征核对 Cookie。没有安装 Nginx 的服务器，可以让 SilkGate 直接监听 `443` 端口，自动向 Let's Encrypt 申请和续期证书，无需安装 Certbot。
- **自带流量趋势图、可选的本地日志与 Webhook / 邮件告警，无需外部数据库**：Web 控制台保留全站和各域名的 `24 小时`、`7 天` 流量趋势，重启后也不会清空；点击柱状图即可查看对应时段已保存的请求日志。默认不写请求日志文件，需要留存历史记录时可在后台开启本地自动轮转日志（`.jsonl` / `.gz`），按条件检索或导出 CSV、JSONL；也可开启群机器人 Webhook（飞书、钉钉、企业微信、Telegram、Slack、Discord、自建接口）或 SMTP 邮件告警，在源站报 `5xx`、`403` 拦截增多、重点接口被刷、后台密码被试探或 HTTPS 证书临近到期时发通知，并支持按域名和接口路径自定义规则。程序用 Rust 编写，内置中英文控制台，不需要 Redis 或 PostgreSQL。

---

## 快速上手

SilkGate 启动后默认处于**观察模式（`observe`）**，只记录每个请求的判定结果，不拦截请求。你可以在内置的 Web 控制台查看实时请求和判定结果，调整好规则后再开启拦截。

### Linux 静态二进制（`x86_64` / `arm64`）

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
# 把 /etc/silkgate/silkgate.toml 里的 target 改成后端服务地址（默认 http://127.0.0.1:3000），然后启动 SilkGate：
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 25 --no-pager   # 查看 Web 控制台的访问路径和初始密码
```

### Docker 部署（`UID 1000`）

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # 查看 Web 控制台的访问路径和初始密码
```

- **Docker Compose + Nginx**：把 Compose 文件里 Nginx 服务使用的镜像从 `nginx:*` 换成 `ghcr.io/basicblockai/silkgate-nginx:latest`（[Compose 示例](./deploy/compose.nginx.yaml)），原来的 `nginx.conf`、证书和端口都不用改。
- **Nginx、Caddy 或 Traefik 直接运行在宿主机上**：运行 `silkgate init --nginx`（或 `--caddy` / `--traefik`）生成旁路鉴权所需的配置片段。
- **一台服务器托管多个域名**：在 `[[sites]]` 里为每个域名指定后端。由 SilkGate 直接在 `443` 端口提供 HTTPS 时，开启 `[tls]` 的 `acme_enabled = true` 即可自动为各站点签发和续期证书（也支持按站点指定已有证书）。要让某条规则只对一个域名生效，在对应的 `[[routes]]` 里加上 `host = "chat.example.com"`。具体步骤见[多域名接入说明](https://silkgate.io/zh/docs/modes#multi-site)。
- **升级不丢配置和访客会话**：Linux 上重新执行安装命令 `curl -fsSL https://silkgate.io/install.sh | sudo sh`，脚本会先用新版程序检查现有配置，通过后再重启已运行的服务；Docker 部署拉取新镜像后继续挂载原来的数据卷即可。原有的 `silkgate.toml`、后台密码、`master.key`（未过期的访客 Cookie 继续有效）、流量趋势、离线 IP 库和证书都会保留。

> [!IMPORTANT]
> 发送支付回调（Webhook）的服务、原生 App 和健康检查程序都无法完成浏览器验证。切换到拦截模式（`enforce`）前，请在 Web 控制台打开「**实时日志 → 放行路径**」，把对应的路径设为免验。如果后端同样运行在 Docker Compose 网络内、需要让 SilkGate 直接监听 `443` 端口并配置 HTTPS 证书，或需要让 Nginx 转发 TLS 请求头，请参考 **[5 分钟安装与接入指南](https://silkgate.io/zh/docs/)**。

---

## 性能与资源占用

压测使用 4 个工作线程，通过 64 条 HTTP 长连接访问同一个源站。SilkGate 用作完整反向代理时，会校验通行 Cookie、比对客户端的 TLS 特征并清洗请求头；同配置下 Nginx 1.27 仅通过 `proxy_pass` 转发请求，SilkGate 的吞吐量约为 Nginx 的 `65%`，`p50` 延迟比 Nginx 高 `0.79 ms`：

```text
HTTP 请求路径 (4 线程, 64 条长连接)       吞吐量 (req/s)                           p50       p99

直连 HTTP 源站 (无代理基准)               ############################  140,900   0.41 ms   0.94 ms
SilkGate 旁路鉴权 (/__silkgate/auth)      ##################             89,600   0.69 ms   1.48 ms
Nginx 1.27 反代 (proxy_pass, 无防爬检查)  ###########                    56,000   0.93 ms   4.18 ms
SilkGate 完整反代 (校验 Cookie + 请求头)  #######                        36,500   1.72 ms   2.83 ms
```

| 指标 | 实测值 | 说明 |
| :--- | ---: | :--- |
| **Linux 静态可执行文件（`silkgate`）** | **`10.5 MiB`** | 使用 `musl` 静态链接，不依赖动态库 |
| **常驻内存（`VmRSS`）** | **空载 `13.1 MiB`** | 64 条长连接压测时占用 **`30.8 MiB`**（加载查询 IP 所属国家和 ASN 的离线库后 `< 50 MiB`） |
| **内置前端资源** | **`15.6 KiB` WASM** | 验证页 `4.0 KiB` · 签名 SDK `2.8 KiB` · Web 控制台 `112.1 KiB`（验证页、签名 SDK 和 Web 控制台为 gzip 压缩后大小；WASM 为未压缩大小） |
| **通行 Cookie 校验（单核）** | **`137.6 ns`**（`727 万次/秒`） | 命中会话缓存时含 TLS/HTTP 特征比对（未命中缓存完整解密耗时 `3.09 µs`） |
| **接口验签和防重放（单核）** | **`1.11 µs`**（`90 万次/秒`） | 验证 `X-Silkgate-Sig` 签名，用大小为 `2,048` 个请求的滑动窗口检测重放 |
| **IP 网段匹配（单核）** | **`22.5 ns`**（`4,450 万次/秒`） | 在合并后的 `8,192` 个 IPv4 `/24` 网段中用二分法查找 |

测试环境为 Linux `x86_64`、AMD EPYC 7642、Rust `1.99.1`、`nginx:1.27-alpine`（`worker_processes 4; keepalive 64; access_log off`）。在仓库根目录运行下面的命令就能复现这组测试（[压测源码](./crates/silkgate/examples/bench.rs)）：

```bash
cargo run --release -p silkgate --example bench -- --with-nginx-docker
```

---

## 方案对比

| 方案 | 检查什么 | 共用 IP 或调用接口时的表现 | 部署要求 |
| :--- | :--- | :--- | :--- |
| **Nginx 按 IP 限流** | 每个来源 IP 的请求速率 | 办公室或学校里，共用一个公网 IP 的用户也共用限额 | 使用现有的 Nginx |
| **SHA-256 工作量证明** | 客户端提交的哈希值 | 首次访问时要等浏览器算出哈希值；如果 Cookie 未绑定 TLS 特征，复制到其他 HTTP 工具里也能继续调用接口 | 需要部署负责验证的代理 |
| **云端托管防爬** | 服务商的风控模型和 IP 信誉库 | 由服务商决定何时显示验证页、按什么方式限流 | 修改 DNS 记录（如 CNAME），让流量经过服务商网络 |
| **传统规则型 WAF** | 请求是否命中规则、是否包含已知攻击特征 | 主要针对利用已知漏洞的请求，通常按 IP 统计请求次数 | 需要部署网关，部分方案还需额外的缓存或数据库 |
| **SilkGate** | WASM 浏览器验证（`< 15 ms`）、绑定 TLS 特征的 Cookie、请求签名，以及通过 DNS 和 IP 段核实爬虫身份 | 验证卡片等 `200 ms` 才显示，自动验证结果不明确时再提示访客勾选确认；每个会话单独限流，网关拦截重放请求 | **在源站部署一个 `10.5 MiB` 的可执行文件（空载占用 `13.1 MiB` 内存）** |

---

## 文档与社区

- **[安装与配置文档](https://silkgate.io/zh/docs/)** · **[在线试用](https://silkgate.io/zh/playground)** · **[5 分钟部署指南](./docs/guide/zh-CN/overview.md)** · **[技术架构与协议](./docs/architecture.md)** · **[更新日志](./CHANGELOG.md)**
- **从源码构建和测试**：`cargo xtask verify` 运行全部测试并检查可执行文件大小 · `cargo xtask release` 构建静态发布包，详见 **[CONTRIBUTING.md](./CONTRIBUTING.md)**
- **报告安全漏洞**：请使用 GitHub 的私密漏洞报告功能（Private Vulnerability Reporting）提交，详见 **[SECURITY.md](./SECURITY.md)**
- **开源协议**：[Apache License 2.0](./LICENSE)
