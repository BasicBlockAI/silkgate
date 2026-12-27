<div align="center">

<a href="https://silkgate.io/zh/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/banner-dark.svg">
    <img src="./docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>拦住采集脚本，放行真正的 Googlebot。</h3>

<p>
  用 Rust 写的自托管反向代理，帮网站和 API 拦爬虫。可以独立监听 <code>:443</code>，也可以配合 Nginx、Caddy 或 Traefik 使用。<br>
  Linux 静态可执行文件 <strong>9.1 MiB</strong> · 空载内存 <strong>13.1 MiB</strong> · <a href="#性能与资源占用">4 线程实测 <strong>112,100 req/s</strong> 旁路鉴权 / <strong>43,900 req/s</strong> 完整反代</a>
</p>

</div>

- **不用盯着转圈的页面等浏览器算哈希。** `15.6 KiB` 的 WASM 探针在本地跑完还不到 `15 ms`。验证卡片要到 `200 ms` 才显示，绝大多数访客根本看不到。判断不准时，访客勾一下就能通过。
- **一个人刷接口，别让整个办公室一起吃 `429`。** 搜索、对话、下单接口可按 `session_id` 独立限流，办公室或校园里几十个人共用一个出口 IP，额度也各算各的。
- **偷走 Cookie 或抓包也无法在脚本里重放。** 通行 Cookie 绑定客户端的 TLS/HTTP 特征，手机在 Wi-Fi 和 5G 之间切换也照样有效。前端加一行代码引入 SDK（`gzip` 后 `1.98 KiB`），每个同源请求就都有了独立签名，后端一行代码都不用改。
- **自称 Googlebot？先验明正身。** 用 `FCrDNS` 正反查，或对照官方公布的 IP 段核实身份，放行真正的搜索引擎爬虫和 AI 搜索爬虫（`OAI-SearchBot`、`PerplexityBot`），拦住伪造 UA 的脚本和抓取模型训练数据的爬虫（`GPTBot`、`Bytespider` 等）。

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
  <a href="#性能与资源占用">性能实测</a>
  &nbsp;·&nbsp;
  <a href="#快速上手">快速上手</a>
  &nbsp;·&nbsp;
  <a href="#方案对比">方案对比</a>
  &nbsp;·&nbsp;
  <a href="https://silkgate.io/zh/docs/">配置与接入文档</a>
  &nbsp;·&nbsp;
  <a href="https://github.com/BasicBlockAI/silkgate/issues/new/choose">问题反馈</a>
</p>

</div>

---

<p align="center">
  <a href="https://silkgate.io/zh/">
    <img src="./docs/assets/console-zh.png" alt="SilkGate 中文 Web 控制台" width="920">
  </a>
</p>

## 为什么用 SilkGate？

假设你在 Nginx 里给 `/api/search` 设了限流规则，每个 IP 每秒只能请求 1 次：

- 50 个同事共用一个公司出口 IP，**50 个人加起来每秒只能搜 1 次**；
- 一个爬虫轮着用 50 个住宅代理 IP，**每秒就能搜 50 次**。

SilkGate 按通过验证的浏览器会话限流。给 `/api/search` 配上 `session_rpm = 60`，每个会话每分钟就能搜 60 次。谁超限，谁收到 `HTTP 429`。同一办公网或校园网里的其他人照常用。

换成其他防爬方案，代价在哪里？
- **SHA-256 工作量证明（PoW）网关**：网页还没打开，手机或笔记本的 CPU 就得先算哈希。要是 Cookie 没绑定客户端特征，爬虫把它复制到 Python 或 `curl` 里，照样能刷 JSON 接口。
- **多容器重型 WAF**：动辄占用数百 MiB 内存，还得部署和维护数据库或好几个微服务。
- **云端防爬墙**：通常需要修改域名 DNS，让所有请求先经过第三方服务器。

SilkGate 直接运行在你的源站。**一个 `9.1 MiB` 的静态可执行文件**（`Tokio + Rustls + Hyper 1.x`）就包含了 TLS 1.3（支持 `X25519MLKEM768`）、WASM 浏览器探针、接口签名 SDK 和中英双语 Web 控制台。不用改 DNS，无需部署 Redis 或 PostgreSQL。

访客通过验证后，SilkGate 原样转发源站返回的 HTML、JavaScript 和 JSON。AI 对话走 `SSE` 时，收到一段就转发一段。WebSocket 升级响应（`101 Switching Protocols`）也原样透传。

默认配置以 **`observe`（观察模式）** 启动。在控制台看看哪些线上请求会触发验证、限流或拦截。放行非浏览器客户端后，点一下就能切到 `enforce`，开始按规则拦截。

> [!NOTE]
> SilkGate 在应用层（L7）检查 HTTP 请求、拦截爬虫。现有的 CDN 继续放在 SilkGate 前面，负责在全球缓存静态资源。大流量 DDoS 攻击（L3/L4）交给云厂商清洗。

---

## 性能与资源占用

**4 个工作线程：每秒 `112,100` 次旁路鉴权 · 完整反代每秒 `43,900` 次请求 · 空载内存 `13.1 MiB`。**

基准测试代码就在 [`crates/silkgate/examples/bench.rs`](./crates/silkgate/examples/bench.rs)。克隆仓库后，在本机跑一条命令就能复现，不用另装压测工具：

```bash
cargo run --release -p silkgate --example bench
```

*实测环境：Linux (`x86_64`)、AMD EPYC 7642、Rust `1.99.1`（`--release` 开启 fat LTO）。*

### 端到端 HTTP 吞吐量（4 个网关工作线程 · 64 条 Keep-Alive 长连接）

```text
HTTP 链路                       吞吐量 (req/s)                           p50       p99

ForwardAuth (/__silkgate/auth)  ############################  112,100   0.55 ms   1.19 ms
完整流式反向代理 (Reverse proxy)   ###########                    43,900   1.42 ms   2.23 ms
```

- **旁路鉴权（ForwardAuth）**：测的是每秒能处理多少个带有效通行 Cookie 的 `GET /__silkgate/auth` 请求。Nginx、Caddy、Traefik 通过 `auth_request` / `forward_auth` 接入时，走的就是这条鉴权路径。
- **完整流式反向代理（Reverse proxy）**：测的是 `客户端 -> SilkGate -> 源站 -> 客户端` 一次完整的 HTTP 往返，包括校验通行 Cookie、按 RFC 9110 清理请求头和响应头，以及流式转发响应。

### 单核性能（加解密、验签与规则匹配）

| 热路径操作 | 单次耗时 | 单核每秒操作数 | 每次调用做什么 |
| :--- | ---: | ---: | :--- |
| **CIDR 网段匹配**（`8,192` 个 IPv4 `/24` 网段） | **`23.2 ns`** | **`4,310 万次/秒`** | 在 `SortedIpSet` 合并后的区间上做 `O(log N)` 二分查找（不分配堆内存） |
| **通行 Cookie 核验**（命中会话缓存） | **`133.4 ns`** | **`750 万次/秒`** | Base64url 解码 + 并发查询分片缓存 + 比对绑定的 TLS/HTTP 客户端特征 |
| **`X-Silkgate-Sig` 验签与防重放** | **`1.09 µs`** | **`91.5 万次/秒`** | `HKDF-SHA384` 会话派生 + `SipHash-2-4-128` 验签 + `2,048` 位 `RFC 6479` 滑动防重放窗口 |
| **通行 Cookie 核验**（未命中缓存，完整解密） | **`3.15 µs`** | **`31.7 万次/秒`** | 用 `HKDF-SHA384` 为每个 Cookie 派生密钥 + `AES-256-GCM` 认证解密 |

### 二进制体积与内存占用

TLS 协议栈、WASM 浏览器探针、接口签名 SDK 和中英文 Web 控制台都编进了同一个 Linux 静态可执行文件，总共只有 **`9,556,968 字节`（`9.1 MiB`）**。

| 模块 / 指标 | 实测值 | CI 上限与说明 |
| :--- | ---: | :--- |
| **Linux 静态可执行文件（`silkgate`）** | **`9.1 MiB`** | CI 要求 **`< 10 MiB`**（`musl` 静态 PIE，去除符号，零动态库依赖） |
| **空载常驻内存（`VmRSS`）** | **`13.1 MiB`** | 在 4 vCPU 上独立运行，从 `/proc/<pid>/status` 读取（目标 `< 20 MiB`，无需 Redis 或数据库） |
| **满载常驻内存（`VmRSS`）** | **`29.4 MiB`** | 64 条长连接跑到 `11.2 万 req/s` 时测得（加载离线国家 + ASN `.mmdb` 库后 `< 50 MiB`） |
| **浏览器验证用的 WASM 微虚拟机** | **`15.6 KiB`** | CI 要求 **`<= 16 KiB`**（`#![no_std]`，用动态掩码流处理字符串，探针名不以明文保存） |
| **挑战页 / 接口签名 SDK / Web 控制台** | **`3.9 KiB` / `1.98 KiB` / `70.9 KiB`** | **`<= 4 KiB` / `<= 2 KiB` / `<= 100 KiB`**（按 gzip 压缩后的大小检查，用 `rust-embed` 嵌入可执行文件） |

---

## 方案对比

| 方案 | 判定依据 | 真实访客体验 | 部署与运维成本 |
| :--- | :--- | :--- | :--- |
| **Nginx 按 IP 限流** | 单个 IP 的请求速率 | 同一个办公网/校园网出口下的所有人共用一份额度 | 沿用现有 Nginx |
| **SHA-256 工作量证明代理** | 客户端是否花了足够的 CPU 时间算哈希 | 浏览器算哈希时，访客得等着页面转圈。Cookie 没绑定客户端特征，爬虫拿到就能刷接口 | 维护独立验证代理进程 |
| **云端托管防爬服务** | 服务商信誉库与云端风控规则 | 由服务商决定显示哪种验证页 | 需修改 DNS / CNAME，业务流量绕行第三方 |
| **多容器重型 WAF** | 请求特征库、规则集与流量阈值 | 取决于启用了哪些规则 | 维护多个容器服务，通常还需外部数据库 |
| **SilkGate** | WASM 探针结果、绑定 TLS 的 Cookie、通过 `FCrDNS` 或 CIDR 核实的爬虫身份、可选的逐请求签名 | 后台检测 `< 15 ms`，验证卡片 `200 ms` 后才显示。结果不明确时勾一下即可。每个会话单独限流 | **源站只跑一个 `9.1 MiB` 的可执行文件（空载内存 `13.1 MiB`）** |

### 怎么选最合适？

- **只想给单个 IP 的请求速率设个简单上限？** 现有的 Nginx `limit_req` 就够用了。
- **要在全球缓存静态资源，或是抵御大流量 DDoS 攻击（L3/L4）？** 继续把 CDN 放在最前面。
- **想在自己的服务器上拦爬虫？** 用 SilkGate。它在后台验证浏览器，辨别搜索引擎和 AI 爬虫的真伪，拦住抓包重放的 API 请求。限流按会话算，共用一个出口 IP 的人互不影响。

---

## 快速上手

三种部署方式都默认以 **`observe`（观察模式）** 启动。先在 Web 控制台查看线上请求，放行非浏览器客户端，再切到 `enforce`。

### 1. 安装 Linux 静态可执行文件（`x86_64` 或 `arm64`）

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh

# 将 /etc/silkgate/silkgate.toml 中的 target 指向源站地址（默认 http://127.0.0.1:3000），再检查配置并启动服务：
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate

# 查看首次启动时打印的控制台路径 /<随机管理路径>/ 和 sgadmin 一次性密码：
sudo journalctl -u silkgate -n 30 --no-pager
```

### 2. 运行非特权 Docker 容器（`UID 1000`）

```bash
# 方式 A：源站可通过宿主机 3000 端口访问（监听 0.0.0.0:3000 或已映射到宿主机的容器端口）：
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

# 方式 B：Linux 上的源站只监听 127.0.0.1:3000，需用 SILKGATE_BIND 指定监听地址：
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # 查看首次启动输出的 sgadmin 初始密码与 /<随机管理路径>/
```

### 3. 配合现有的 Nginx、Caddy 或 Traefik 使用

- **用 Docker Compose 跑 Nginx**：参照 [`deploy/compose.nginx.yaml`](./deploy/compose.nginx.yaml)，只把 `image: nginx:*` 换成 `ghcr.io/basicblockai/silkgate-nginx:latest`，`nginx.conf`、证书和端口都不用动。
- **把 SilkGate 放在宿主机的 Nginx 后面**：将 `proxy_pass` 指向 `http://127.0.0.1:8080`，并转发 `$ssl_ciphers` 与 `$ssl_curves` TLS 握手变量。
- **旁路鉴权（ForwardAuth，`11.2 万 req/s`）**：原来的代理照常转发请求。跑一条命令就能生成可直接粘贴的鉴权配置：
  ```bash
  silkgate init --nginx     # 同时支持 --caddy 与 --traefik
  ```

如需 **SilkGate 独立监听 `:443` 处理 HTTPS**，在 `silkgate.toml` 的 `[server]` 下设置 `bind = "0.0.0.0:443"`，并在 `[tls]` 下配置 `cert_file` 与 `key_file` 即可。

### 用 25 行 TOML 配置规则（`silkgate.toml`）

在 Web 控制台里改规则，或直接编辑 `silkgate.toml`。SilkGate 用 `ArcSwap` 热加载配置，现有连接不会断：

```toml
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"

[security]
protection_mode = "observe"   # 先在控制台看线上请求命中了哪些规则，确认后再切到 "enforce"

[bots]
seo_engines = "allow"         # 放行通过 FCrDNS 验证的 Googlebot、Bingbot、Baiduspider、Applebot
ai_search = "allow"           # 放行通过官方 IP 段或 DNS 验证的 OAI-SearchBot、PerplexityBot
ai_training = "deny"          # 拦截 GPTBot、ClaudeBot、Bytespider、CCBot 等训练语料爬虫
spoofed_bots = "deny"         # 拦截伪造官方爬虫 User-Agent 的请求

[[routes]]
pattern = "/api/webhook/*"
level = "exempt"              # 把支付回调和原生 App 的免验路由放在 /* 前面

[[routes]]
pattern = "/api/search"
level = "silent"
session_rpm = 60              # 按浏览器 session_id 限流，每分钟 60 次，共用 IP 也各算各的
require_dynamic_sig = true    # 每次请求都要带上 /__silkgate/sdk.js 生成的一次性签名 X-Silkgate-Sig

[[routes]]
pattern = "/*"
level = "silent"
```

> [!IMPORTANT]
> **从 `observe` 切到 `enforce` 之前，请先放行非浏览器调用方。**
>
> 原生 iOS/Android App、小程序、合作方的后端服务、支付回调（Webhook）和监控探针没有浏览器环境，无法运行 WASM 浏览器验证。访问受保护的路由时，这些客户端会收到 `HTTP 403`（`{"error":"silkgate_verification_required"}`）。可以按路径、IP 或密钥放行：
>
> 1. **专用路径免验（`level = "exempt"`）**：SilkGate 从上往下匹配路由，命中第一条就停。把 `/api/app/*`、`/api/webhook/*`、`/healthz` 等路径排在 **`/api/*` 和 `/*` 之前**，或直接在控制台「实时日志」里点击「放行路径」。
> 2. **固定服务器 IP 白名单（`allow_ips`）**：把合作方服务器或固定探针的 IP / CIDR 填入 `[security]` 下的 `allow_ips`。
> 3. **用请求头传递高熵密钥（`bypass_token`）**：如果监控探针的 IP 会变，或请求来自内部 SSR 服务，可在 `[security]` 下配置 `bypass_token` 并携带 `X-Silkgate-Bypass: <密钥>`。SilkGate 用恒定时间比对密钥，转发给源站前会删掉这个请求头。

如何转发 Nginx 的 TLS 变量、为控制台配置反向代理和设置证书权限，详见[在线安装与配置文档](https://silkgate.io/zh/docs/)。

---

## 主要功能

### WASM 浏览器验证（`< 15 ms`，不用等浏览器算哈希）

首次访问时，浏览器会运行一个 `15.6 KiB` 的 `#![no_std]` WebAssembly 微虚拟机。它比对主线程和 Worker 的执行环境，检查排版和渲染引擎的完整性，并通过侧信道识别自动化操作。服务端同时检查 `User-Agent` 和 TLS 握手特征是否相符。`< 15 ms` 只算 WASM 在本地的执行时间，不含网络往返。验证卡片默认等 `200 ms` 才显示，大多数访客还没看到卡片就通过了验证。

公司网关解密 TLS 流量，或者访客开着 DevTools，都可能让探针难以判断。这时 SilkGate 会在封闭的 Shadow DOM 里显示**一键勾选框**，不会直接返回 `403`。勾选框支持键盘操作和屏幕阅读器，提供 10 种语言，按访客的语言设置自动选择。

### 无状态通行 Cookie 的三种绑定方式

验证通过后，SilkGate 使用 `HKDF-SHA384 + AES-256-GCM` 签发一个长度为 60 个字符的无状态通行 Cookie。具体绑定哪些客户端特征，取决于网关能看到哪些信息：
1. **直连 HTTPS（`:443`）**：Rustls 从 TLS `ClientHello` 读取密码套件和扩展，SilkGate 规范化 GREASE 值后再绑定这些特征。
2. **部署在可信反向代理后面**：绑定上游代理转发的握手变量（如 Nginx 的 `$ssl_ciphers` 与 `$ssl_curves`）。
3. **纯 HTTP** 下，改用规范化后的 HTTP 请求头特征。

把浏览器的 Cookie 复制到 `curl` 或 Python 脚本里，只要客户端协议特征对不上，验证就过不了。默认配置下（`strict_ip_binding = false`），手机在 Wi-Fi 和 5G 之间切网，或浏览器在 IPv4 和 IPv6 之间切换（Happy Eyeballs），Cookie 依然有效。

### 给 API 请求签名防重放，后端不用改代码（`/__silkgate/sdk.js`）

给核心接口设置 `require_dynamic_sig = true`，在页面的 `<head>` 里引入 `<script src="/__silkgate/sdk.js"></script>`，放在应用脚本前面。SDK 用 gzip 压缩后只有 `1.98 KiB`。它为同源 `fetch` 和 `XMLHttpRequest` 请求签名，用 HTTP 方法、路径、查询参数、时间戳、标签页 ID 和递增序号生成 `X-Silkgate-Sig`。跨域请求直接跳过，不影响第三方 CORS 预检。

服务端验签时，用 `2,048` 位的 `RFC 6479` 滑动位图检查序号是否重复。`Promise.all` 并发发出的请求乱序到达也能通过。验证通过后，服务端删掉签名头，再把请求转发给后端。

### 验证搜索引擎和 AI 爬虫，离线查询 GeoIP（无需注册）

SilkGate 用 DNS 正反查（`FCrDNS`）和 CIDR 网段核实爬虫身份。DNS 查询异步执行，结果会缓存。合并网段后，查找的时间复杂度为 `O(log N)`。开启后台同步后，SilkGate 通过 `ETag` 和 `304` 响应更新 Google、Bing、Apple、DuckDuckGo、OpenAI 和 Perplexity 的官方 IP 列表。

运行 `silkgate geoip update` 就能下载国家和 ASN 的离线 `.mmdb` 数据库，不用注册。加载 ASN 数据后，默认设置（`escalate_datacenter_asn = true`）会把来自云机房 ASN 的请求从 `silent` 切到 `checkbox`，要求访客勾选确认。家庭宽带和移动网络访客不受影响。

### 内置双语 Web 控制台与 `silkgate top`

中英双语 Web 控制台用 gzip 压缩后只有 `70.9 KiB`，和业务共用一个端口。首次启动时，SilkGate 会在终端打印一次 18 个字符的随机加密路径和 `sgadmin` 初始密码。磁盘上只保存密码的 `PBKDF2-HMAC-SHA384` 加盐哈希，文件权限为 `0600`。在控制台里可以直接改规则，实时测试某个路径会命中哪条规则，也可以编辑 `silkgate.toml`，原有注释都会保留。「实时日志」显示最近 200 条拦截记录，点一下就能放行路径、封禁 IP 或 ASN。用 Prometheus 抓取 `/metrics`，或在终端运行 `silkgate top` 查看实时数据。

---

## 请求处理流程

```mermaid
flowchart LR
    Req["客户端请求"] --> Exempt{"1. 免验路由 / IP 白名单<br/>/ 静态资源豁免？"}
    Exempt -- "是" --> Origin["源站<br/>(HTTP / SSE / WebSocket)"]
    Exempt -- "否" --> Pass{"2. 持有有效 60 字符<br/>TLS 绑定通行凭证？"}
    Pass -- "有效" --> Sig["3. 可选 X-Silkgate-Sig 验签<br/>与单会话限频"] --> Origin
    Pass -- "缺失 / 协议不匹配" --> Bot{"4. FCrDNS / 官方网段<br/>验证爬虫身份"}
    Bot -- "已验证的搜索引擎 / AI 搜索爬虫" --> Origin
    Bot -- "冒牌爬虫 / AI 训练爬虫" --> Block["HTTP 403 拦截"]
    Bot -- "普通未验证访客" --> Gate["5. < 15 ms 无感 WASM<br/>或一键确认框"] --> Mint["签发通行凭证"]
```

---

## 文档导航

- [在线完整文档](https://silkgate.io/zh/docs/) · [在线试用](https://silkgate.io/zh/playground)
- [5 分钟首次部署指南](./docs/guide/zh-CN/overview.md) · [English](./docs/guide/en/overview.md)
- [配置与非浏览器客户端放行指南](./docs/guide/zh-CN/configuration.md) · [English](./docs/guide/en/configuration.md)
- [系统架构与协议格式（英文）](./docs/architecture.md)
- [版本更新日志](./CHANGELOG.md)

## 本地开发与校验

需安装 Rust `1.99+`（含 `wasm32-unknown-unknown` 目标）、Node.js `22+`，并通过 Corepack 启用 `pnpm`。

```bash
# 首次拉取后安装前端与官网依赖
pnpm --dir web/admin install --frozen-lockfile
npm --prefix website ci && npm --prefix website run build

# 构建 WASM，运行全部测试（包括前端和官网），检查 rustfmt、Clippy (-D warnings)、架构和文档同步情况
cargo xtask verify

# 测试单核热路径性能和 4 线程 HTTP 吞吐量
cargo run --release -p silkgate --example bench

# 构建 Release 二进制文件，去掉符号并重映射编译路径（构建全静态 musl 可传入 --target x86_64-unknown-linux-musl 与 +crt-static）
cargo xtask release
```

## 参与贡献与安全漏洞报告

- 提交 Pull Request 前请阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。
- 发现安全漏洞或验证绕过方法时，请按 [SECURITY.md](./SECURITY.md) 说明，通过 GitHub Private Vulnerability Reporting 私下报告。请勿直接发公开 Issue。

## 开源协议

本项目基于 [Apache License 2.0](./LICENSE) 协议开源。
