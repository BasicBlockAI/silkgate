<div align="center">

<a href="https://silkgate.io/zh/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg">
    <img src="./docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>一个用 Rust 写的防爬反向代理。</h3>

<p>
  SilkGate 可以独立部署，也可以接入现有的 Nginx 或 Caddy。<br>
  整个程序连同 Web 控制台，只有一个可执行文件。
</p>

</div>

- **浏览器验证**　自动检测无头浏览器等抓取工具，必要时请访客勾选确认。验证通过后，可将 Cookie 绑定到浏览器的 TLS 握手特征。
- **爬虫识别**　通过 DNS 或官方 IP 网段核实身份，放行真正的搜索引擎和 AI 搜索爬虫，拦截冒名抓取。
- **API 保护**　支持按会话限流，也可以要求指定接口的每次请求都带上签名，防止重放。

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
  <a href="https://silkgate.io/zh/playground"><strong>在线实测</strong></a>
  &nbsp;·&nbsp;
  <a href="#快速上手">快速上手</a>
  &nbsp;·&nbsp;
  <a href="#方案横向对比">方案对比</a>
  &nbsp;·&nbsp;
  <a href="https://silkgate.io/zh/docs/">配置与接入文档</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/BasicBlockAI/silkgate/issues/new/choose">问题反馈</a>
</p>

</div>

---

## 项目概览

<p align="center">
  <a href="https://silkgate.io/zh/">
    <img src="./docs/assets/console-zh.png" alt="SilkGate 中文 Web 控制台" width="920">
  </a>
</p>

爬虫可以通过代理池轮换使用多个住宅 IP，办公室里几十个人却可能共用一个出口 IP。用 SilkGate 给 `/api/search` 限流时，可以按浏览器会话分别计数。即使有人用完了自己的搜索额度，同事也能照常搜索。

你可以先用实际流量试跑规则。示例配置默认启用 `observe`（观察模式）。打开 Web 控制台，就能看到哪些请求会触发浏览器验证，哪些会被限流或拦截。

SilkGate 使用 Tokio、Rustls 和 Hyper 1.x，可以直接在 443 端口处理 TLS 1.3 连接，也可以为 Nginx、Caddy 或 Traefik 提供旁路鉴权。

Linux 静态可执行文件小于 10 MiB，内置浏览器检测脚本、接口签名 SDK 和 Web 控制台。默认配置下，空闲时占用的内存不到 20 MiB，无需部署 Redis 或 PostgreSQL。

访客通过验证后，SilkGate 原样转发源站返回的 HTML、JavaScript 和 JSON。如果聊天接口通过 SSE 流式输出，SilkGate 收到每段内容后就立即转发。它也支持 WebSocket 连接升级（`101 Switching Protocols`）。

> [!NOTE]
> SilkGate 在应用层（L7）过滤 HTTP 请求。静态文件缓存和大流量 DDoS 清洗（L3/L4）仍由 CDN 或专门的防护服务负责。这些服务可以继续部署在 SilkGate 前面。

---

## 方案横向对比

下表列出几种常见配置。具体功能和耗时取决于部署方式、设备和规则设置。

| 对比项 | SHA-256 工作量证明代理 | CDN 防爬服务 | 多容器 WAF | SilkGate |
| :--- | :--- | :--- | :--- | :--- |
| **首次访问** | 浏览器计算哈希，可能耗时 `1–3 秒` | 可能加载跨域验证页面 | 可能注入脚本或弹出提示 | WASM 探针执行时间 `< 15 ms`，需要时在 `200 ms` 后显示验证卡片 |
| **复制 Cookie** | 未绑定客户端的 Cookie 可在其他客户端复用 | 绑定 IP 时，切换网络可能需要重新验证 | 取决于会话规则 | 根据 TLS 或 HTTP 特征验证 Cookie，耗时约 `100 ns` |
| **接口重放** | 工作量证明本身不校验请求签名 | 需在 CDN 上配置接口规则 | 取决于具体规则 | 可开启 `X-Silkgate-Sig` 签名，滑动窗口覆盖 2,048 个请求 |
| **共用出口 IP** | 按网段限流可能波及多人 | 同一出口的用户可能受 IP 信誉影响 | 按 IP 限流时共用额度 | 每个 `session_id` 单独计数 |
| **域名解析** | 可沿用现有 DNS | 通常通过 DNS 或 CNAME 将请求转到服务商 | 可沿用现有 DNS | 可直接部署在源站，沿用现有 DNS |
| **部署方式** | 本地进程，常用 YAML 或命令行配置 | 托管服务 | 多个服务，部分需要外部数据库 | 一个小于 10 MiB 的可执行文件，内置 Web 控制台 |

---

## 主要功能

### 浏览器验证

首次访问时，浏览器会运行一个小于 16 KiB 的 WebAssembly 探针（`#![no_std]`）。它会比对主线程和 Worker 的运行环境，检查渲染和排版结果，判断浏览器是否受自动化工具控制。SilkGate 还会对照 User-Agent 和 TLS 握手特征。`< 15 ms` 指探针执行时间，不含网络往返。自动验证阶段无需计算工作量证明。

如果暂时无法判断，SilkGate 会请访客勾选确认。复选框在封闭的 Shadow DOM 中运行，支持键盘操作和屏幕阅读器，提示文字有 10 种语言可选。

### 会话 Cookie

验证通过后，SilkGate 用 HKDF-SHA384 和 AES-256-GCM 签发无状态 Cookie。Cookie 长度为 60 个字符，绑定的客户端特征取决于部署方式。

- **直接处理 HTTPS 时**，使用 Rustls 收到的 TLS `ClientHello` 信息。
- **部署在受信任的反向代理后面时**，可以使用代理转发的 TLS 握手信息，例如 Nginx 的 `$ssl_ciphers` 和 `$ssl_curves`。
- **无法获取 TLS 握手信息时**，使用 HTTP 请求头里的客户端特征。

把浏览器的 Cookie 复制到 `curl` 或 Python 后，如果客户端特征不符，验证就会失败。默认配置下，手机在 Wi-Fi 和 5G 之间切换，或浏览器切换 IPv4 和 IPv6 连接（Happy Eyeballs）时，原来的 Cookie 仍然有效。

### API 请求签名

要防止某个接口的请求被重放，在对应的路由上设置 `require_dynamic_sig = true`，然后把 `<script src="/__silkgate/sdk.js"></script>` 放在 `<head>` 中，排在应用脚本之前。这个可选的 SDK 经 gzip 压缩后小于 2 KiB，只为同源的 `fetch` 和 `XMLHttpRequest` 请求签名，后端代码无需改动。

`X-Silkgate-Sig` 签名覆盖 HTTP 方法、请求路径、查询参数和递增序号。SilkGate 用可记录 2,048 个序号的滑动位图（RFC 6479）识别重放，允许并发请求乱序到达。单次验签约需 150 纳秒。请求转发给后端前，SilkGate 会移除这个请求头。

### 按会话限流

在路由上设置 `session_rpm`，就能限制每个 `session_id` 每分钟的请求次数。搜索、对话和下单接口可以分别设限。某个会话超限时，SilkGate 返回 `HTTP 429` 和 `Retry-After` 响应头。同一办公网或校园网内的其他会话仍有各自的额度。

### 搜索引擎和 AI 爬虫

SilkGate 通过 DNS 正反向解析（FCrDNS）或官方公布的 IP 网段（CIDR）核实爬虫身份。DNS 查询异步执行，结果会缓存。官方 IP 网段也可以自动同步。

你可以放行通过验证的 Googlebot、Bingbot、Baiduspider 等搜索引擎爬虫，以及 OAI-SearchBot、PerplexityBot 等 AI 搜索爬虫。冒充搜索引擎的爬虫和用于模型训练的爬虫（如 GPTBot、ClaudeBot、Bytespider）可以分别设置拦截规则。

运行 `silkgate geoip update` 即可下载国家和 ASN 离线数据库（`.mmdb`），无需注册账号。加载 ASN 数据后，SilkGate 可以识别来自云机房的请求，将自动验证改为勾选确认。

### Web 控制台

控制台支持英语和简体中文，与反向代理共用端口。首次启动时，SilkGate 会打印随机生成的 18 位控制台路径（`/<slug>/`）和 `sgadmin` 的初始密码。密码经 PBKDF2-HMAC-SHA384 加盐哈希后保存在权限为 `0600` 的文件中。

你可以在控制台里用图形界面配置规则，也可以直接编辑 `silkgate.toml`。编辑器会保留原有注释。SilkGate 通过 `ArcSwap` 加载新规则，无需重启。实时日志保留最近 200 条记录，可以从中放行路径、封禁 IP 或 ASN。查看运行指标时，可以用 Prometheus 采集控制台的 `/metrics` 数据，也可以在终端运行 `silkgate top`。

---

## 快速上手

以下三种方式任选其一。示例配置默认使用 **`observe`（观察模式）**。先在控制台里查看请求，为非浏览器客户端配置好放行规则，再切换到 `enforce`。

### 1. 安装 Linux 静态可执行文件（`x86_64` 或 `arm64`）

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh

# 将 /etc/silkgate/silkgate.toml 中的 target 指向你的业务源站端口（默认 http://127.0.0.1:3000），预检并启动：
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate

# 查看首次启动打印的 /<随机管理路径>/ 控制台地址与 sgadmin 一次性初始密码：
sudo journalctl -u silkgate -n 30 --no-pager
```

### 2. 运行非特权 Docker 容器（UID 1000）

```bash
# 方式 A：源站可通过宿主机 3000 端口访问（监听 0.0.0.0:3000 或已映射到宿主机的容器端口）：
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

# 方式 B：Linux 宿主机源站仅绑定回环地址 127.0.0.1:3000（需显式指定 SILKGATE_BIND 限制监听地址）：
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # 查看首次启动输出的 sgadmin 初始密码与 /<随机管理路径>/
```

### 3. 接入 Nginx、Caddy 或 Traefik

- **使用 Nginx 容器时**，参照 [`deploy/compose.nginx.yaml`](./deploy/compose.nginx.yaml)，把 Compose 文件里的 `image: nginx:*` 换成 `ghcr.io/basicblockai/silkgate-nginx:latest`。原有的 Nginx 配置、证书和端口都可以保留。
- **串联现有 Nginx 时**，将 `proxy_pass` 指向 `http://127.0.0.1:8080`，并转发 `$ssl_ciphers` 和 `$ssl_curves` 中的 TLS 握手信息。
- **使用旁路鉴权（ForwardAuth）时**，仍由原来的代理转发请求。运行下面的命令生成对应的配置片段。
  ```bash
  silkgate init --nginx     # 同时支持 --caddy 与 --traefik
  ```

如果由 **SilkGate 独立处理 HTTPS**，在 `silkgate.toml` 的 `[server]` 下设置 `bind = "0.0.0.0:443"`，并在 `[tls]` 下填写 `cert_file` 和 `key_file`。SilkGate 使用 Rustls 处理 TLS 1.3 连接，支持 `X25519MLKEM768`。

> [!IMPORTANT]
> **从 `observe` 切换到 `enforce` 之前，请先为非浏览器客户端配置放行规则。**
>
> 原生 iOS 和 Android 应用、小程序、合作方服务器、支付回调（Webhook）和健康检查探针无法完成浏览器验证。如果请求落到需要验证的路由上，接口会返回 `HTTP 403` 和 `{"error":"silkgate_verification_required"}`。请按调用方的情况选择放行方式。
>
> 1. **专用路径**。路由从上往下匹配，第一条命中的规则生效。将 `/api/app/*`、`/api/open/*`、`/api/webhook/*`、`/healthz` 等路径设为 `level = "exempt"`，**排在 `/api/*` 和 `/*` 之前**。也可以在控制台的「实时日志」中点击「放行路径」。同一路径上的所有调用方都会免验。
> 2. **固定 IP**。将受信任的服务器 IP 或 CIDR 网段添加到 `[security]` 下的 `allow_ips` 中。
> 3. **使用动态 IP 的探针或内部 SSR 请求**。在 `[security]` 下配置 `bypass_token`，并在请求中携带 `X-Silkgate-Bypass: <密钥>`。SilkGate 以恒定时间校验密钥，在转发前移除这个请求头。

Nginx 转发 TLS 握手信息、控制台路径映射和证书权限的配置示例见[安装与配置指南](https://silkgate.io/zh/docs/)。

---

## 请求流程与资源占用

```mermaid
flowchart LR
    Req["客户端请求"] --> Exempt{"1. 免验路由 / IP 白名单<br/>/ 静态资源豁免？"}
    Exempt -- "是 (0 ms)" --> Origin["后端业务源站<br/>(HTTP / SSE / WebSocket)"]
    Exempt -- "否" --> Pass{"2. 持有有效 60 字符<br/>TLS 绑定通行凭证？"}
    Pass -- "有效 (~100 ns)" --> Sig["3. 可选 X-Silkgate-Sig 验签<br/>与单会话限频 (~150 ns)"] --> Origin
    Pass -- "缺失 / 协议不匹配" --> Bot{"4. FCrDNS / 官方网段<br/>爬虫身份验真"}
    Bot -- "真搜索引擎 / AI 搜索" --> Origin
    Bot -- "伪造爬虫 / AI 训练抓取" --> Block["HTTP 403 拦截"]
    Bot -- "普通未验证访客" --> Gate["5. < 15 ms 无感 WASM<br/>或一键确认框"] --> Mint["签发通行凭证"]
```

CI 通过 `cargo xtask verify` 检查内嵌资源的大小，通过 `cargo xtask release` 检查可执行文件的大小。下表中的内存占用和验证耗时为实测参考值。

| 模块 / 处理阶段 | 体积预算 / 参考指标 | 校验方式与说明 |
| :--- | :--- | :--- |
| **Linux 静态单二进制（`silkgate`）** | **`< 10 MiB`**（Release 去符号 `~9.3 MiB` / `musl` `~7.5 MiB`） | CI Release 构建强约束；`musl` 静态链接零外部运行时依赖 |
| **空载常驻内存（`VmRSS`）** | **`< 20 MiB`**（加载全球国家 + ASN 库后 `< 50 MiB`） | Linux 空载实测 `VmRSS`；所有缓存、防重放环与日志队列均严格容量封顶 |
| **浏览器 WASM 核验微虚拟机** | **`<= 16 KiB`**（`#![no_std]` 实测 `~15.6 KiB`） | `cargo xtask verify` CI 强约束；动态流掩码字符串，零明文探针名 |
| **挑战页 / 接口签名 SDK / Web 控制台** | **`< 4 KiB` / `< 2 KiB` / `< 100 KiB`**（Gzip 后） | `cargo xtask verify` CI 强约束；`rust-embed` 单文件内嵌 |
| **热路径验票与防重放耗时** | **`~100 ns`** 凭证核验 · **`~150 ns`** `X-Silkgate-Sig` | 单核内存热路径参考耗时；`ArcSwap` 无锁读取策略，请求热路径零磁盘 I/O |

---

## 文档

- [在线文档](https://silkgate.io/zh/docs/) · [在线实测](https://silkgate.io/zh/playground)
- [5 分钟首次部署指南](./docs/guide/zh-CN/overview.md) · [English](./docs/guide/en/overview.md)
- [配置与非浏览器客户端放行指南](./docs/guide/zh-CN/configuration.md) · [English](./docs/guide/en/configuration.md)
- [系统架构与通信协议（英文）](./docs/architecture.md)
- [更新日志](./CHANGELOG.md)

## 本地开发与校验

请安装 Rust `1.99+`（含 `wasm32-unknown-unknown` 目标）和 Node.js `22+`，并通过 Corepack 启用 `pnpm`。

```bash
# 首次拉取后安装前端与官网依赖（构建内嵌管理台与执行官网 SSR 测试套件所需）
pnpm --dir web/admin install --frozen-lockfile
npm --prefix website ci && npm --prefix website run build

# 编译 WASM，运行前端和官网测试、rustfmt、Clippy (-D warnings)、架构依赖检查和工作区测试
cargo xtask verify

# 编译去符号、抹除编译路径指纹的 Release 二进制（构建全静态 musl 可传入 --target x86_64-unknown-linux-musl 与 +crt-static）
cargo xtask release
```

## 参与贡献与报告安全问题

- 提交 Pull Request 前，请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。
- 如果发现安全漏洞或验证绕过问题，请按 [SECURITY.md](./SECURITY.md) 的说明，通过 GitHub Private Vulnerability Reporting 私下报告。请勿提交公开 Issue。

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 协议开源。
