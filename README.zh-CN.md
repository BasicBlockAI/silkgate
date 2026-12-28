<div align="center">

<a href="https://silkgate.io/zh/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>面向网站与 API 的自托管防爬网关</h3>

<p>
  <strong>先核验真实浏览器，再按「会话」而非「IP」限流与保护接口。</strong><br>
  单个 <strong>9.1 MiB</strong> Rust 静态文件 · 空载内存 <strong>13.1 MiB</strong> · 内置 Web 控制台 · 可独立反代或旁路接入 Nginx
</p>

</div>

- **本地 `< 15 ms` 无感验真**：浏览器本地完成 WebAssembly 环境校验，正常访客直接通行，存疑请求才降级为勾选框确认。
- **按会话独立限流**：共用办公网或校园网出口 IP 时，每个通过验证的浏览器会话独立计数，仅超限会话返回 `HTTP 429`。
- **防导出凭证刷接口**：通行 Cookie 绑定客户端 TLS 特征（手机切网不断连，复制到 `curl` / 脚本即失效）；核心接口支持前端请求签名防重放，后端零改动。
- **核验真实搜索爬虫**：结合 DNS 反查与官方 IP 段放行 Google、Bing 及 AI 搜索引用爬虫，拦截伪造 `User-Agent` 的采集脚本与训练抓取。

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

传统按 IP 限流在共享出口网络与高频接口采集面前很难兼顾：阈值调严会误伤同一办公网或校园网内的正常用户，调松则无法阻止脚本持续调用 `/api/search`、`/api/chat` 等高成本接口。SilkGate 先在网关层核验客户端环境，再按会话与单次请求执行限流和校验：

| 访问场景 | 传统按 IP 限流 / 普通前端验证 | SilkGate |
| :--- | :--- | :--- |
| 多人共用办公网 / 校园网出口 IP | 所有人共用同一份额度，一人超限全网受限 | 按通过验证的浏览器会话独立计数，仅超限会话收到 `HTTP 429` |
| 手机从 Wi-Fi 切到 5G（出口 IP 变化） | 按新 IP 重新计数或频繁重验 | 通行凭证绑定 TLS 特征而非绑死 IP，切换网络保持原会话 |
| 导出浏览器 Cookie 到 `curl` / Python 调接口 | 有效期内可直接绕过页面验证调用后端 API | TLS 握手特征不匹配直接拒绝；开启请求签名后抓包亦无法重放 |

SilkGate 使用纯 Rust（`Tokio + Rustls + Hyper 1.x`）编写，将 TLS 1.3 反代、WASM 浏览器探针、前端签名 SDK 与双语 Web 控制台打包在单个静态可执行文件中。直接部署在源站，无需修改 DNS，保留现有 CDN，不依赖 Redis 或 PostgreSQL。验证通过后，源站返回的 HTML、JSON、AI `SSE` 流式响应与 `WebSocket` 连接均原样透传。

---

## 快速上手

SilkGate 默认以 **`observe`（观察模式）** 启动，只记录判定日志，不拦截请求。启动后可在内置 Web 控制台查看实时流量、调整规则并开启拦截。

### Linux 静态二进制（`x86_64` / `arm64`）

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
# 将 /etc/silkgate/silkgate.toml 中的 target 改为后端服务地址（默认 http://127.0.0.1:3000），随后启动：
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 25 --no-pager   # 输出 Web 控制台访问路径与初始密码
```

### Docker 部署（`UID 1000`）

```bash
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # 输出 Web 控制台访问路径与初始密码
```

- **Docker Compose + Nginx**：将现有 `image: nginx:*` 替换为 `ghcr.io/basicblockai/silkgate-nginx:latest`（[Compose 示例](./deploy/compose.nginx.yaml)），原有的 `nginx.conf`、证书和端口无需改动。
- **宿主机 Nginx、Caddy 或 Traefik**：运行 `silkgate init --nginx`（或 `--caddy` / `--traefik`）生成旁路鉴权接入配置片段。

> [!IMPORTANT]
> 支付回调 Webhook、原生 App 接口和健康检查无法执行浏览器验证。切换到 `enforce` 拦截模式前，请在 Web 控制台的「**实时日志 → 放行路径**」中将这些路径设为免验。宿主机 `127.0.0.1` 回环源站（`--network host`）、直连 `443` 证书及 Nginx 转发头配置见 **[5 分钟安装与接入指南](https://silkgate.io/zh/docs/)**。

---

## 性能与资源占用

4 个工作线程、64 条 HTTP 长连接访问同一源站。完整反代模式包含通行 Cookie 校验、客户端 TLS 特征比对与请求头清洗，吞吐量约为同配置 Nginx 1.27（仅 `proxy_pass` 转发）的 `65%`，`p50` 延迟增加 `0.79 ms`：

```text
HTTP 链路 (4 线程, 64 条长连接)           吞吐量 (req/s)                           p50       p99

直连 HTTP 源站 (无代理基线)               ############################  140,900   0.41 ms   0.94 ms
SilkGate 旁路鉴权 (/__silkgate/auth)      ##################             89,600   0.69 ms   1.48 ms
Nginx 1.27 反代 (proxy_pass, 无防爬检查)  ###########                    56,000   0.93 ms   4.18 ms
SilkGate 完整反代 (验票 + 请求头清洗)      #######                        36,500   1.72 ms   2.83 ms
```

| 指标 | 实测值 | 说明 |
| :--- | ---: | :--- |
| **Linux 静态可执行文件（`silkgate`）** | **`9.1 MiB`** | `musl` 静态链接（CI 上限 `< 10 MiB`，无动态库依赖） |
| **常驻内存（`VmRSS`）** | **空载 `13.1 MiB`** | 64 连接压测下 **`30.8 MiB`**（加载离线国家 + ASN 库后 `< 50 MiB`） |
| **内嵌前端资源** | **`15.6 KiB` WASM** | 验证页 `3.9 KiB` · 签名 SDK `1.98 KiB` · Web 控制台 `70.9 KiB`（均为 gzip 后） |
| **通行 Cookie 校验（单核）** | **`137.6 ns`**（`727 万次/秒`） | 命中会话缓存 + TLS/HTTP 特征比对（未命中缓存完整解密 `3.09 µs`） |
| **接口验签 + 防重放（单核）** | **`1.11 µs`**（`90 万次/秒`） | `X-Silkgate-Sig` 验签 + `2,048` 容量滑动防重放窗口 |
| **IP 网段匹配（单核）** | **`22.5 ns`**（`4,450 万次/秒`） | 在 `8,192` 个合并后的 IPv4 `/24` 网段上做二分查找 |

测试环境为 Linux `x86_64`、AMD EPYC 7642、Rust `1.99.1`、`nginx:1.27-alpine`（`worker_processes 4; keepalive 64; access_log off`）。在仓库根目录运行以下命令即可复现（[压测源码](./crates/silkgate/examples/bench.rs)）：

```bash
cargo run --release -p silkgate --example bench -- --with-nginx-docker
```

---

## 方案对比

| 方案 | 判定依据 | 共享 IP 与接口行为 | 部署依赖 |
| :--- | :--- | :--- | :--- |
| **Nginx 按 IP 限流** | 来源 IP 的请求速率 | 同一办公网/校园网出口共用一份额度 | 现有 Nginx |
| **SHA-256 工作量证明** | 客户端提交的哈希计算结果 | 首次访问需等待哈希计算；未绑定 TLS 的 Cookie 仍可跨工具调用接口 | 验证代理组件 |
| **云端托管防爬** | 服务商风控模型与 IP 信誉库 | 由服务商策略接管验证页与限流粒度 | 修改 DNS / CNAME 接入第三方网络 |
| **传统规则型 WAF** | 请求特征规则与载荷签名 | 侧重漏洞载荷匹配，通常按 IP 统计频次 | 网关进程，部分方案需外部缓存或数据库 |
| **SilkGate** | `< 15 ms` WASM 校验、TLS 绑定 Cookie、请求签名、DNS/IP 爬虫核验 | 验证卡片延迟 `200 ms` 显示，存疑降级勾选框；按会话独立限流并拦截重放 | **源站单个 `9.1 MiB` 可执行文件（空载 `13.1 MiB` 内存）** |

---

## 文档与社区

- **[安装与配置文档](https://silkgate.io/zh/docs/)** · **[在线试用](https://silkgate.io/zh/playground)** · **[5 分钟首次部署指南](./docs/guide/zh-CN/overview.md)** · **[技术架构与协议](./docs/architecture.md)** · **[更新日志](./CHANGELOG.md)**
- **从源码构建与测试**：`cargo xtask verify`（全量测试与体积检查）· `cargo xtask release`（编译静态发布包），详见 **[CONTRIBUTING.md](./CONTRIBUTING.md)**
- **安全漏洞报告**：请通过 GitHub Private Vulnerability Reporting 私下提交，详见 **[SECURITY.md](./SECURITY.md)**
- **开源协议**：[Apache License 2.0](./LICENSE)
