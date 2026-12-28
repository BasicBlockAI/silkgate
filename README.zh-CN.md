<div align="center">

<a href="https://silkgate.io/zh/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>面向网站与 API 的自托管防爬网关</h3>

<p>
  <strong>把广谱扫描与脚本采集挡在源站门外，对真实浏览器按「会话」限流与保护接口。</strong><br>
  单个 <strong>9.1 MiB</strong> Rust 静态文件 · 空载内存 <strong>13.1 MiB</strong> · 内置 Web 控制台 · 可独立反代或接入现有 Nginx
</p>

</div>

- **未过校验的探测与采集不回源**：转发第一条请求前先核验客户端环境。无论是扫 `/.env`、`/wp-admin` 的漏扫工具，还是低频直调 `/api/search` 的采集脚本，未通过校验均止步于网关。
- **正常访客几乎无感，不篡改源站响应**：浏览器本地 `< 15 ms` 完成 WebAssembly 校验，验证卡片延迟 `200 ms` 显示，仅存疑请求需勾选确认；放行后不向 HTML 注入脚本，SSR、严格 `CSP`、`SSE` 流式输出与 `WebSocket` 原样透传。
- **共享出口 IP 互不误伤，接口防复制凭证与重放**：按浏览器会话独立计数，办公网一人超限不影响同事；通行 Cookie 绑定 TLS 特征（手机切网不断连，复制到 `curl` / Python 即拒绝），核心接口支持前端签名防重放，后端零改动。
- **先观察再拦截，接入零外部依赖**：默认 `observe` 模式只记录不拦截，在内置 Web 控制台核对真实流量、设好免验路径后再切 `enforce`；结合 DNS 与官方 IP 段核验放行 Google、Bing 及 AI 搜索爬虫。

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

公网服务的访问日志里，经常同时出现下面两类请求：

```text
GET /.env                 404
GET /api/search?q=rust    200
```

第一条是广谱漏扫或目录枚举；第二条路径与参数完全合法，业务后端已经实打实执行了一次检索（若是 `/api/chat`，则已经消耗了一次推理算力）。只要脚本轮换代理 IP、每个 IP 只请求一两次，传统的按 IP 限流和路径黑名单对这两类请求都很难奏效。

**SilkGate 把准入校验放在转发第一条请求之前：** 在 `enforce` 模式下，除显式免验的路径和经 DNS / 官方网段核验的搜索爬虫外，客户端必须先通过浏览器 WASM 环境校验（或勾选确认），取得绑定自身 TLS 握手特征的通行 Cookie，请求才会到达源站。

- **日常免追规则**：`nuclei`、`ffuf`、`sqlmap` 等命令行扫描器及 Python / Go 采集脚本不会执行页面内的浏览器校验，第一条请求就会在网关层被拦下。扫描器更新了漏洞路径字典，或脚本换了一批代理 IP，只要目标路径在保护范围内，你都无需新增拦截规则。
- **站内精准管住高成本接口**：
  - **办公网 / 校园网共享 IP**：按通过验证的浏览器会话独立计数，仅超限会话收到 `HTTP 429`，同出口其他用户不受影响。
  - **手机从 Wi-Fi 切到 5G**：通行 Cookie 绑定客户端 TLS 特征而非绑死单 IP，网络切换保持原会话。
  - **导出 Cookie 或抓包重放**：将浏览器 Cookie 复制到 `curl` / Python 会因 TLS 特征不匹配被拒绝；关键接口前端引入一行 `1.98 KiB` 脚本即可开启逐请求签名防重放，后端无需改代码。
- **单文件原位部署**：纯 Rust（`Tokio + Rustls + Hyper 1.x`）编写，内置 TLS 1.3 反代与双语 Web 控制台，沿用现有 DNS 和 CDN，无需 Redis 或 PostgreSQL。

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
