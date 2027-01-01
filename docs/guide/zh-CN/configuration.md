# SilkGate 配置与部署指南

[English](../en/configuration.md) | 简体中文

第一次使用请先看[安装与 5 分钟上手步骤](overview.md)。本页汇总[开启正式防护前的放行核对](#exemptions)、[systemd](#systemd)、[同机 Nginx](#nginx)、[直接监听 443](#https)、[Docker](#docker) 部署命令，以及[国家与地区策略](#countries)和[流量趋势与请求日志](#logs)。

完整字段说明和五套示例见[配置参考](../../../website/zh/docs/configuration.md)。示例包括博客、AI 聊天、登录与支付回调、网页与 App，以及多个域名。[初始配置文件](../../../deploy/silkgate.example.toml)也附有各项设置的说明。

<a id="exemptions"></a>

## 开正式防护前，先检查这几类请求

先保持**观察模式**（`protection_mode = "observe"`）。实际操作一次网站，发一条测试回调，等定时任务跑完。打开控制台**实时日志 → 仅观察**，展开确认过的非浏览器回调记录，点**放行路径**即可把该路径置顶到 `[[routes]]` 最前面。未放行的非浏览器调用在开启正式防护后会收到 `403 JSON`（`{"error":"silkgate_verification_required"}`）。

| 调用方 | 检查什么 | 后端仍要确认什么 |
| --- | --- | --- |
| 支付宝、微信支付、Stripe 或 GitHub | 实际通知地址，例如 `/api/webhook/stripe` | 平台签名有效 |
| 手机 App 或微信小程序 | 专用前缀（如 `/api/mobile/*`），排在 `/api/*` 和 `/*` 之前 | 用户登录凭证有效 |
| 合作方脚本 | `/api/partner/*`，或用 `allow_ips` 放行专用固定 IP | 接口密钥和权限正确 |
| 监控或服务器定时任务 | `/healthz`，或只给服务端用的 `X-Silkgate-Bypass` 密钥 | 私有数据仍受权限控制 |
| 订阅工具 | 实际的 `/rss.xml` 或 `/feed.xml` 地址 | 只返回公开文章 |

`[[routes]]` **从上往下匹配，命中第一条就停**：白名单放最上面，具体受保护页面和接口放中间，`/*` 兜底放最后。若首页会调用受保护的网页接口，请保留首页验证。

开启一次性接口验签（`require_dynamic_sig = true`）前，先加载 `/__silkgate/sdk.js`：可在反向代理模式或 `silkgate-nginx` 一体化镜像中开启 `[security]` 的 `auto_inject_sdk = true`，或在前端模板业务脚本前引入 `<script src="/__silkgate/sdk.js"></script>`。前后端分在不同子域名（如 `www.example.com` 调 `api.example.com`）时，再配置 `cookie_domain` 或 `api_sig_domains`（详见 [`website/zh/docs/api-shield.md`](../../../website/zh/docs/api-shield.md)）。

## 部署命令

<a id="systemd"></a>

### Linux 系统服务

首次安装时，[`install.sh`](../../../website/public/install.sh) 会注册 [`silkgate.service`](../../../deploy/silkgate.service)，并按 [`silkgate.example.toml`](../../../deploy/silkgate.example.toml) 生成 `/etc/silkgate/silkgate.toml`。把 `target` 改成你自己的后端端口；若直接监听 443，启动前先按下文复制好证书。

```bash
curl -fsSL https://silkgate.io/install.sh | sudo sh
sudo nano /etc/silkgate/silkgate.toml
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml
sudo systemctl enable --now silkgate
sudo journalctl -u silkgate -n 30 --no-pager
```

在控制台保存的修改会立即生效。如果直接在服务器上修改了配置文件（包括 `[[sites]]`）或换上了续期后的证书，请执行以下命令。检查通过后，SilkGate 会重载配置，现有连接不会中断：

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate
```

修改 `bind`，或把 HTTP 改为 HTTPS 后，执行 `sudo systemctl restart silkgate`。

<a id="nginx"></a>

### 同机 Nginx

先用 `curl -i http://127.0.0.1:8080/` 测试。若后端本身已占用 `8080`，把 SilkGate 的 `bind` 改成 `"127.0.0.1:18080"`，下面 Nginx 也转给 `18080`，后端无需改动。

备份当前站点配置文件后，修改 HTTPS `server { }` 内的 `location /`（普通网页、JSON 接口与 AI 流式 SSE 无需修改全局 `/etc/nginx/nginx.conf`）：

```bash
site=/etc/nginx/sites-enabled/example.com
sudo cp -p "$site" "$HOME/site-before-silkgate.conf"
sudo nano "$site"
```

```nginx
location / {
    proxy_pass http://127.0.0.1:8080;
    proxy_http_version 1.1;
    proxy_set_header Connection "";
    proxy_buffering off;

    proxy_set_header Host              $http_host;
    proxy_set_header X-Forwarded-Host  $http_host;
    proxy_set_header Forwarded         "";
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;

    proxy_set_header X-Silkgate-TLS-Ciphers $ssl_ciphers;
    proxy_set_header X-Silkgate-TLS-Curves  $ssl_curves;
    proxy_set_header X-Silkgate-HTTP-Proto  $server_protocol;
    proxy_set_header X-Silkgate-TLS-Peer    $remote_addr;
}
```

若网站还用到了 WebSocket 实时连接，可在同一站点文件顶部（`server { }` 外，由 `http { }` 直接引入时）加一次 `map $http_upgrade $connection_upgrade { default upgrade; '' ''; }`，并将上面的 `Connection "";` 换为 `Upgrade $http_upgrade;` 与 `Connection $connection_upgrade;`。

```bash
sudo nginx -t && sudo systemctl reload nginx
```

有多个域名时，在各站点的 Nginx `server` 块中将请求转发到 `http://127.0.0.1:8080`，再用 `[[sites]]` 为各域名指定后端。

想保留 Nginx 原来的转发规则，就运行 `silkgate init --nginx`，生成 ForwardAuth 示例。使用 Caddy 或 Traefik 时，分别运行 `silkgate init --caddy` 或 `silkgate init --traefik`。后台的随机路径也要单独转给 SilkGate。

两种接法都可以给 `[[routes]]` 加 `host = "chat.example.com"`，让规则只用于这个域名。具体步骤见[多域名接入说明](../../../website/zh/docs/modes.md#multi-site)。

<a id="https"></a>

### 不用 Nginx，直接监听 443

确认 `443` 端口空闲且公网请求能直接到达 SilkGate，在服务器防火墙和云安全组放行 TCP `443`（想开启 `HTTP-01` 与 `http://` 自动跳转 `https://` 时一并放行 `80`；只开 `443` 也可通过 `TLS-ALPN-01` 签发证书）。可直接开启内置 Let's Encrypt 自动签发与续期（免装 Certbot）：

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
acme_enabled = true
acme_domains = ["example.com"]
```

如果使用现有 PEM 证书（或泛域名证书），先将证书和私钥复制为 `silkgate` 服务账号可读（`0644` / `0600`），再在 `[tls]` 下填 `cert_file` 与 `key_file`：

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /etc/letsencrypt/live/example.com/privkey.pem /etc/silkgate/privkey.pem
```

手动管理的证书每次续期后，重新执行复制命令并运行 `sudo systemctl reload silkgate`；内置 Let's Encrypt 会自动完成续期和加载。接着[检查配置并启动服务](#systemd)。

要接入其他 HTTPS 域名，在 `[[sites]]` 里指定域名（`host`）和后端地址（`target`）。已开启 `acme_enabled = true` 时会自动为具体公网域名申请和续期证书并通过 SNI 选择证书；泛域名或自有证书可在该站点下单独设置 `cert_file` 和 `key_file`。

<a id="docker"></a>

### Docker 和 Compose

**Compose 已经在跑 Nginx**。只把 `image: nginx:…` 换成下面的镜像并挂载 `/var/lib/silkgate`（参考 [`deploy/compose.nginx.yaml`](../../../deploy/compose.nginx.yaml)）：

```yaml
image: ghcr.io/basicblockai/silkgate-nginx:latest
```

```bash
docker compose up -d web
docker compose logs web
docker compose exec web silkgate nginx healthcheck
```

**后端在 Linux 宿主机，单独运行 SilkGate 容器**。宿主机网络可直接连上只监听 `127.0.0.1` 的后端；两个数据卷分别持久化控制台保存的配置和账号密钥：

```bash
docker run -d --name silkgate --restart unless-stopped \
  --network host \
  -e SILKGATE_BIND=127.0.0.1:8080 \
  -e SILKGATE_TARGET=http://127.0.0.1:3000 \
  -v silkgate-config:/etc/silkgate \
  -v silkgate-data:/var/lib/silkgate/data \
  ghcr.io/basicblockai/silkgate:latest
docker logs silkgate
```

若后端也在同一 Compose 网络的容器中，参考 [`deploy/compose.yaml`](../../../deploy/compose.yaml) 与 [`deploy/silkgate.container.toml`](../../../deploy/silkgate.container.toml)。按首次启动日志中的随机路径[登录控制台并确认流量](overview.md)，遇到报错可对照 [`website/zh/docs/faq.md`](../../../website/zh/docs/faq.md) 排查。

<a id="countries"></a>

## 国家与地区策略

如果网站主要面向特定地区，打开控制台「**防护策略 → 国家与地区策略**」（未安装离线 IP 归属库时可直接点面板内的**一键下载并启用**），选「**目标地区按默认 · 其他地区点击验证**」：

- **主要访客地区（`target_countries`）**：直接点「中国大陆 + 港澳台」等预设，或搜中文国名、英文名、二字国家码添加。目标地区访客按原有路由规则处理；其他国家以及查不到归属的公网 IP 在无感路由上改为勾选确认，不会直接返回 `403`。
- **为单个国家设规则（`escalate_countries` / `deny_countries`）**：单个国家的勾选验证或封禁优先于统一的地区规则生效，也可在「**流量总览 → 来源国家**」或「**实时日志**」里调整。改为勾选验证时，已核实的爬虫仍按 `[bots]` 处理；但国家封禁（`deny_countries` 或 `non_target_action = "deny"`）在爬虫识别之前执行，搜索引擎来自被封禁国家时也会收到 `403`。排在前面的 `exempt` 免验路径、`allow_ips`、`X-Silkgate-Bypass` 和 ACME 证书验证路径仍保持免验。详见 [`website/zh/docs/bots-and-geoip.md`](../../../website/zh/docs/bots-and-geoip.md)。

<a id="logs"></a>

## 流量趋势与请求日志

**流量总览**页的 `1 小时`、`6 小时`、`24 小时` 和 `7 天` 分时趋势图（支持看全站或按域名筛选）会自动保存在数据目录的 `telemetry.json`（权限 `0600`）中，重启或升级 SilkGate 不会清空历史曲线。点击柱状图中的任意一根柱子，即可查询该时段已保存的请求日志（保存在硬盘上的日志在控制台中叫「**落盘请求审计**」）。

默认不写本地请求日志文件（`event_log = "off"`）。如果想保留超过最近 200 条的历史记录，打开控制台「**防护策略 → 高级设置 → 请求审计与安全事件日志（JSONL）**」，把**输出方式**改为「**本地定量轮转文件（.jsonl / .gz，推荐）**」：

- **记录范围（`scope`）**：日常使用选 `security`（记录触发验证、拦截和源站 `5xx`）；选 `all` 时也会记录正常放行和 `ForwardAuth` 请求（健康检查等 `exclude_*` 排除规则仍然生效）。
- **轮转与保留数量**：默认单文件满 `10 MiB` 自动切割，后台压缩并最多保留 `5` 份 `.gz` 历史文件（压缩前约 `60 MiB` 上限；压缩后的实际占用取决于日志内容）。习惯用系统的 `logrotate` 管理时，把单文件上限设为 `0`，并在切割后执行 `sudo systemctl reload silkgate` 即可重开文件。
- **检索与导出**：在「**实时日志 → 落盘请求审计**」中可按时间段、域名、IP、路径或状态码筛选，直接导出 CSV 或 JSONL；URL 参数里的 `token`、`key`、`code` 等敏感值会在写入前自动遮掉。全部字段见[配置参考中的 `[logging]` 说明](../../../website/zh/docs/configuration.md)。

如果想在源站 `5xx` 增多、`403` 硬拦截或接口限流激增、后台被试探密码，或直连 HTTPS 证书临近到期时收到提醒，打开「**防护策略 → 高级设置 → 异常告警通知（Webhook 与邮件）**」，可配置飞书、钉钉、企业微信、Slack、Discord、Telegram 或自建 JSON Webhook，也可一键选择常用邮箱开启 SMTP 邮件推送，按需给重点域名或接口路径添加自定义告警规则，点「**发送测试通知**」或「**发送测试邮件**」即可验证。详见[配置参考中的 `[alerts]` 说明](../../../website/zh/docs/configuration.md#alerts)。
