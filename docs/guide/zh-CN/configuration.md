# SilkGate 配置与部署指南

[English](../en/configuration.md) | 简体中文

第一次使用请先看[安装与 5 分钟上手步骤](overview.md)。本页汇总[开启正式防护前的放行核对](#exemptions)以及 [systemd](#systemd)、[同机 Nginx](#nginx)、[直接监听 443](#https) 和 [Docker](#docker) 部署命令。

**`silkgate.toml` 全字段参数字典与五套常用业务路由模板**（个人博客、AI 流式聊天、登录结账与支付回调、网页与 App/小程序共用域名、多域名同机托管）统一维护在仓库内的 [`website/zh/docs/configuration.md`](../../../website/zh/docs/configuration.md) 及带注释的示例配置 [`deploy/silkgate.example.toml`](../../../deploy/silkgate.example.toml) 中，避免多处重复维护。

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

`[[routes]]` **从上往下匹配，命中第一条就停**：白名单放最上面，具体受保护页面和接口放中间，`/*` 兜底放最后。若首页会调用受保护的网页接口，请保留首页验证。开启一次性接口验签（`require_dynamic_sig = true`）前，请先在页面 `<head>` 业务脚本前引入 `<script src="/__silkgate/sdk.js"></script>`（详见 [`website/zh/docs/api-shield.md`](../../../website/zh/docs/api-shield.md)）。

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

在 Web 控制台点保存后无需重启即可立即生效；在服务器上手动改完配置文件（包括增删 `[[sites]]` 多域名后端）或续期证书后，执行以下命令不断连热重载：

```bash
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate
```

修改 `bind` 监听地址或把纯 HTTP 监听首次切换为 HTTPS 后，则执行 `sudo systemctl restart silkgate`。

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

同一台服务器托管多个域名时，既可以让各站点的 Nginx `server` 都转给 `http://127.0.0.1:8080` 并用 `[[sites]]` 按域名分发到不同后端端口，也可以执行 `silkgate init --nginx`（或 `--caddy` / `--traefik`）保留原代理的转发并在 `[[routes]]` 中通过 `host = "chat.example.com"` 按域名设置防护规则（详见 [`website/zh/docs/modes.md`](../../../website/zh/docs/modes.md)）。

<a id="https"></a>

### 不用 Nginx，直接监听 443

确认 `443` 端口空闲，在服务器防火墙和云安全组放行 TCP `443`（用 HTTP 验证证书时一并放行 `80`）。将证书和私钥复制为 `silkgate` 服务账号可读：

```bash
sudo install -o silkgate -g silkgate -m 0644 \
  /etc/letsencrypt/live/example.com/fullchain.pem /etc/silkgate/fullchain.pem
sudo install -o silkgate -g silkgate -m 0600 \
  /etc/letsencrypt/live/example.com/privkey.pem /etc/silkgate/privkey.pem
```

打开 `/etc/silkgate/silkgate.toml` 修改原有的 `[server]` 与 `[tls]` 配置项：

```toml
[server]
bind = "0.0.0.0:443"
target = "http://127.0.0.1:3000"

[tls]
cert_file = "/etc/silkgate/fullchain.pem"
key_file = "/etc/silkgate/privkey.pem"
```

接着[预检并启动服务](#systemd)。若要在 `443` 端口直接托管多个域名和不同证书，在 `[[sites]]` 中为对应域名填写 `cert_file` 与 `key_file` 即可按 TLS SNI 自动切换证书。每次证书续期后重复上面的复制命令，再执行 `sudo systemctl reload silkgate`。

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
