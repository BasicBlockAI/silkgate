<div align="center">

<a href="https://silkgate.io/zh/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
    <img src="docs/assets/banner-light.svg" alt="SilkGate" width="340" height="68">
  </picture>
</a>

<h3>拦住采集脚本，放行真正的 Googlebot。</h3>

<p>
  用 Rust 写的自托管防爬反向代理，自带可视化 Web 控制台。<br>
  Linux 静态可执行文件 <strong>9.1 MiB</strong> · 空载内存 <strong>13.1 MiB</strong> · <a href="#性能与资源占用">4 线程实测 <strong>89,600 req/s</strong> 旁路鉴权 / <strong>36,500 req/s</strong> 完整反代</a>
</p>

</div>

- **不用盯着转圈的页面等浏览器算哈希。** `15.6 KiB` 的 WASM 检测本地不到 `15 ms` 跑完，验证卡片等 `200 ms` 才显示，绝大多数访客根本看不到；拿不准时勾一下即可通过。
- **一个人刷接口，别让整个办公室一起吃 `429`。** 按浏览器会话独立限流，几十人共用一个办公网或校园网出口 IP，额度也各算各的。
- **偷走 Cookie 或抓包也刷不动接口。** 通行 Cookie 绑定浏览器 TLS 特征（手机切 Wi-Fi / 5G 照样有效）；前端加一行 `1.98 KiB` 脚本即可为请求签名防重放，后端不用改代码。
- **自称 Googlebot？先验明正身。** 对照 DNS 与官方 IP 段放行真正的搜索引擎和 AI 搜索爬虫（`OAI-SearchBot`、`PerplexityBot`），拦住伪造 UA 的脚本和抓取模型训练数据的爬虫。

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

假设你在 Nginx 里限制每个 IP 每秒只能请求 1 次 `/api/search`：**50 个同事共用一个公司出口 IP**，加起来每秒只能搜 1 次；**一个爬虫轮着用 50 个住宅代理 IP**，每秒就能搜 50 次。SilkGate 改为按通过验证的浏览器会话计数：谁超限谁收到 `HTTP 429`，同一网络里的其他人照常用。

SilkGate 直接跑在你的源站，**一个 `9.1 MiB` 的静态可执行文件**（`Tokio + Rustls + Hyper 1.x`）就包含了 TLS 1.3、WASM 浏览器探针、接口签名 SDK 和 Web 控制台。不用改 DNS，保留现有 CDN，也不需要部署 Redis 或 PostgreSQL。访客通过验证后，源站的 HTML、JSON、AI 对话 `SSE` 流式输出和 `WebSocket` 连接都会原样转发。

---

## 快速上手

默认以 **`observe`（观察模式）** 启动，装上后不会拦截任何现有流量。跑起来后打开自带的 Web 控制台，在网页里点选配置即可。

### 方式 1：Linux 静态可执行文件（`x86_64` / `arm64`）

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
# 将 /etc/silkgate/silkgate.toml 中的 target 改成你的后端地址（默认 http://127.0.0.1:3000），然后启动：
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 25 --no-pager   # 查看控制台访问路径与初始密码
```

### 方式 2：Docker 容器（`UID 1000`）

```bash
docker run -d --name silkgate --restart unless-stopped \
  --add-host=host.docker.internal:host-gateway \
  -p 127.0.0.1:8080:8080 \
  -e SILKGATE_TARGET=http://host.docker.internal:3000 \
  -v silkgate-config:/etc/silkgate -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest

docker logs silkgate   # 查看控制台访问路径与初始密码
```

- **已经在用 Docker Compose 跑 Nginx？** 只把 `image: nginx:*` 换成 `ghcr.io/basicblockai/silkgate-nginx:latest`（[示例](./deploy/compose.nginx.yaml)），原有的 `nginx.conf`、证书和端口都不用动。
- **配合宿主机 Nginx、Caddy 或 Traefik？** 运行 `silkgate init --nginx`（或 `--caddy` / `--traefik`）即可生成现成的接入配置片段。

> [!IMPORTANT]
> 在控制台从 `observe` 切到 `enforce` 前，记得把非浏览器接口（支付回调 Webhook、原生 App 接口、健康检查）在控制台「**实时日志 → 放行路径**」里点一下免验。Linux 宿主机 `127.0.0.1` 回环源站（`--network host`）、直连 `443` 证书和 Nginx 转发配置详见 **[5 分钟安装与接入指南](https://silkgate.io/zh/docs/)**。

---

## 性能与资源占用

**同为 4 个工作线程、64 条长连接访问同一源站：SilkGate 在执行完整 Cookie + TLS 特征核验的同时达到裸 Nginx（零防爬检查）`65%` 的反代吞吐，`p50` 仅多 `< 0.8 ms`，`p99` 尾延迟反而更稳。**

```text
HTTP 链路 (4 线程, 64 条长连接)           吞吐量 (req/s)                           p50       p99

直连 HTTP 源站 (无代理基线)               ############################  140,900   0.41 ms   0.94 ms
SilkGate 旁路鉴权 (/__silkgate/auth)      ##################             89,600   0.69 ms   1.48 ms
裸 Nginx 1.27 (proxy_pass, 零防爬检查)    ###########                    56,000   0.93 ms   4.18 ms
SilkGate 完整反代 (验票 + 请求头清洗)      #######                        36,500   1.72 ms   2.83 ms
```

| 指标 | 实测值 | 说明 |
| :--- | ---: | :--- |
| **Linux 静态可执行文件（`silkgate`）** | **`9.1 MiB`** | `musl` 静态链接（CI 上限 `< 10 MiB`，零动态库依赖） |
| **常驻内存（`VmRSS`）** | **空载 `13.1 MiB`** | 64 连接满载压测下 **`30.8 MiB`**（加载离线国家 + ASN 库后 `< 50 MiB`） |
| **内嵌前端资源** | **`15.6 KiB` WASM** | 验证页 `3.9 KiB` · 签名 SDK `1.98 KiB` · Web 控制台 `70.9 KiB`（均为 gzip 后） |
| **通行 Cookie 校验（单核）** | **`137.6 ns`**（`727 万次/秒`） | 命中会话缓存 + TLS/HTTP 特征比对（未命中缓存完整解密 `3.09 µs`） |
| **接口验签 + 防重放（单核）** | **`1.11 µs`**（`90 万次/秒`） | `X-Silkgate-Sig` 验签 + `2,048` 容量滑动防重放窗口 |
| **IP 网段匹配（单核）** | **`22.5 ns`**（`4,450 万次/秒`） | 在 `8,192` 个合并后的 IPv4 `/24` 网段上做二分查找 |

克隆仓库后一条命令即可在本机复现含官方 Nginx 1.27 的完整对测（[源码](./crates/silkgate/examples/bench.rs)，上表测于 Linux `x86_64`、AMD EPYC 7642、Rust `1.99.1`、`nginx:1.27-alpine` `worker_processes 4; keepalive 64; access_log off`）：

```bash
cargo run --release -p silkgate --example bench -- --with-nginx-docker
```

---

## 方案对比

| 方案 | 判断依据 | 访客体验 | 你需要维护什么 |
| :--- | :--- | :--- | :--- |
| **Nginx 按 IP 限流** | 单个 IP 的请求速率 | 同一个办公网/校园网出口下的所有人共用一份额度 | 现有的 Nginx |
| **SHA-256 工作量证明** | 客户端花在算哈希上的 CPU 时间 | 看网页前先等页面转圈；未绑定客户端特征的 Cookie 仍能拿去刷接口 | 独立验证代理进程 |
| **云端防爬服务** | 服务商风控信号与 IP 信誉库 | 由服务商决定弹出哪种验证页 | 修改 DNS / CNAME，流量先经过第三方 |
| **多容器重型 WAF** | 规则集与攻击特征库 | 取决于启用了哪些规则 | 多个容器服务，通常还需外部数据库 |
| **SilkGate** | `< 15 ms` WASM 检测、绑定 TLS 的 Cookie、DNS/IP 爬虫核验、可选接口签名 | 卡片延迟 `200 ms` 显示，大多数访客无感知；存疑时勾选一下；按会话独立限流 | **源站只跑一个 `9.1 MiB` 的可执行文件（空载 `13.1 MiB` 内存）** |

---

## 文档与社区

- **[安装与配置文档](https://silkgate.io/zh/docs/)** · **[在线试用](https://silkgate.io/zh/playground)** · **[5 分钟首次部署指南](./docs/guide/zh-CN/overview.md)** · **[更新日志](./CHANGELOG.md)**
- **从源码构建与测试**：`cargo xtask verify`（全量测试与体积检查）· `cargo xtask release`（编译静态发布包），详见 **[CONTRIBUTING.md](./CONTRIBUTING.md)**
- **安全问题反馈**：请通过 GitHub Private Vulnerability Reporting 私下报告，详见 **[SECURITY.md](./SECURITY.md)**
- **开源协议**：[Apache License 2.0](./LICENSE)
