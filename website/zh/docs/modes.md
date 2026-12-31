# 我的网站适合哪种接入方式？

先看访客打开网站时，请求先到哪里。要是 Nginx 已经把全站转给一个后端，直接按 [Nginx 安装步骤](/zh/docs/#nginx)做就好。域名、证书和后端代码都可以照旧。

## 一台服务器，一个后端

```text
浏览器 -> Nginx :443 -> SilkGate :8080 -> 你的应用 :3000
```

Nginx 接收 HTTPS 请求，交给 SilkGate，再由 SilkGate 转给 `target`。这个地址通常就是原来 `proxy_pass` 里的本机后端地址。别填会绕回 Nginx 的网站域名，否则请求会在两者之间打转。

如果 `/api/` 和 `/` 分别有自己的 `location`，只改 `/`，接口还会走原来的路。两处都要检查。如果它们指向不同后端，可以用下文的 ForwardAuth。

## 用 Docker 或 Compose，先看后端在哪里 {#containers}

| 现在怎么跑 | 应该怎么接 |
| --- | --- |
| Compose 已经在跑 Nginx | [只换镜像](/zh/docs/#docker)，改成 `ghcr.io/basicblockai/silkgate-nginx:latest`。它在运行时生成的副本里加验证，原有 Nginx 文件照常负责转发。 |
| 后端只监听 Linux 宿主机的 `127.0.0.1` | 用[独立容器的 host 网络命令](/zh/docs/#docker)，这样容器能连到同一个地址。 |
| 后端是 Compose 里的 `app` 服务 | 让两个服务加入同一个 Compose 网络。填写服务名和**容器内**端口，例如 `http://app:3000`。普通容器里的 `127.0.0.1` 只指容器自己。 |

例如，保留原来的 `app`，在 `services:` 下并排增加 `silkgate`，再把两个卷名加到最外层的 `volumes:`。后端要能从容器网络访问。下面只把网关端口映射到宿主机本地，方便先测试。

```yaml
services:
  silkgate:
    image: ghcr.io/basicblockai/silkgate:latest
    environment:
      SILKGATE_TARGET: http://app:3000
    ports:
      - "127.0.0.1:8080:8080"
    volumes:
      - sg-config:/etc/silkgate
      - sg-data:/var/lib/silkgate/data
volumes:
  sg-config:
  sg-data:
```

```bash
docker compose up -d silkgate
docker compose logs silkgate
curl -i http://127.0.0.1:8080/
```

Nginx 如果也是同一网络里的独立容器，写成 `proxy_pass http://silkgate:8080;`。即使 Nginx 在宿主机上，SilkGate 看到的也可能是网桥地址。先看控制台诊断里显示的连接地址，只信任你自己的代理。

## 没有 Nginx，443 端口空着

```text
浏览器 -> SilkGate :443 -> 你的应用 :3000
```

SilkGate 自己接收 HTTPS 请求。[开启内置 Let's Encrypt 自动签发（`acme_enabled = true`）或配好已有证书](/zh/docs/#https)后，后端端口留在内网即可。后端也可以用 HTTPS，或通过 `unix:///run/app.sock` 这样的本机文件接口连接。

## 一台服务器托管多个域名 {#multi-site}

一个 SilkGate 服务可以保护多个域名。先看现在由谁处理 HTTPS、把请求转给后端，再选下面的接法：

| 现在怎么运行 | 请求怎么到后端 | 需要配置什么 |
| --- | --- | --- |
| **Nginx 或 Caddy 负责 HTTPS** | 各站点都转给 `http://127.0.0.1:8080`，并保留访客请求中的 `Host`。 | 在 `[[sites]]` 里填 `host` 和 `target`。规则只用于指定域名时，再给 `[[routes]]` 加 `host`。 |
| **SilkGate 在 `443` 端口提供 HTTPS** | SilkGate 选择证书，再把请求转给对应的后端。 | 开启 `[tls]` 的 `acme_enabled = true`（自动为 `[[sites]]` 中的具体公网域名申请与续期证书），或手动填 `cert_file` 和 `key_file`。 |
| **ForwardAuth 或 `silkgate-nginx`** | Nginx、Caddy 或 Traefik 照常提供文件、选择后端。 | 不用配 `[[sites]]`。规则只用于某个域名时，加上 `host = "chat.example.com"`。 |

宝塔或 1Panel 管理的反代站点，也可以用第一种接法。使用 Nginx 时，按[安装示例](/zh/docs/#whole-site)保留 `proxy_set_header Host $http_host;`。

如果已为某个站点配置了证书和私钥，就可以省略 `[tls]`。SilkGate 会按顺序查找 `[[sites]]`，将第一对配置完整的证书和私钥用作默认值。

```toml
[[sites]]
host = "blog.example.com"
target = "http://127.0.0.1:3000"

[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"

[[routes]]
host = "chat.example.com"
pattern = "/api/chat"
level = "silent"
session_rpm = 30

[[routes]]
pattern = "/*"
level = "silent"
```

- **请求转给哪个后端**：先找 `"chat.example.com"` 这样的完整域名，再找通配符。多个通配符都匹配时，选后缀最长的一个。没有匹配的 `[[sites]]` 时，转给 `[server].target`。`[[routes]]` 仍按从上往下的顺序匹配，命中第一条就停。
- **HTTPS 用哪张证书**：`*.example.com` 的证书可以用于 `chat.example.com`，不能用于 `a.b.example.com` 或 `example.com`。如果目标域名配置的证书与当前 TLS 连接使用的证书不同，SilkGate 会返回 `HTTP 421`。浏览器可以为该域名另建连接后重试。
- **让子域名共用验证结果**：默认情况下，访客需要在 `www.example.com` 和 `chat.example.com` 分别验证。如果确认 `example.com` 下的所有子域名都可信，可以在现有的 `[security]` 配置段中加入 `cookie_domain = "example.com"`，让这些站点和 `api.example.com` 共用通行 Cookie 以及[跨子域 `sdk.js` 接口签名](/zh/docs/api-shield#cross-subdomain)。如果只想共享通行凭证与签名，请保留原来的 `protection_mode` 设置：

```toml
[security]
protection_mode = "observe"
cookie_domain = "example.com"
```

如果有子域名交给不可信的用户或服务使用，就不要填 `cookie_domain`。同一个 SilkGate 服务上的其他域名仍使用各自的 Cookie。例如，`other-site.org` 不会共用 `example.com` 的凭证。
- **修改站点后怎么生效**：可直接在控制台（「**防护策略 → 路由规则**」或「**silkgate.toml**」）增删站点与分域名规则，保存即生效，已有连接不会断开。如果直接在服务器上改 `/etc/silkgate/silkgate.toml`，执行 `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate` 重载即可。

## 已有多个后端，用 ForwardAuth 保留原来的转发规则 {#forwardauth}

比如 Nginx 直接提供 Vue 静态页面，把 `/api/` 交给 FastAPI，`/blog/` 交给博客程序。用 ForwardAuth 时，Nginx 先去 `/__silkgate/auth` 问 SilkGate 这个请求能不能放行。发给哪个后端、怎么把聊天内容传回来，仍由原代理负责。

按正在用的代理**选一条**执行。命令只打印配置示例，不会改你的文件。

```bash
silkgate init --nginx
silkgate init --caddy
silkgate init --traefik
```

1. 替换示例中的域名、端口和后端地址。保留生成的 `/__silkgate/` 等验证路径，别让验证请求再走一次验证。
2. 保留示例中传递域名的请求头。Nginx 通过 `proxy_set_header X-Original-Host $host;` 传递访客访问的域名。Caddy 和 Traefik 使用 `X-Forwarded-Host`，并移除 `Forwarded`。SilkGate 根据这些信息匹配设置了 `host` 的规则。缺少必要的域名信息或请求头互相冲突时，SilkGate 会返回 `403`。
3. 把[随机后台路径](/zh/docs/#partial)单独转给 SilkGate，或通过 SSH 隧道登录。
4. 确保浏览器能收到续期用的 `Set-Cookie`。Caddy 的 `forward_auth` 把响应头复制给后端。需要自动续期时，建议让 Caddy 直接反代到 SilkGate。
5. 检查并重载代理。访问一个页面、调用一次接口，再看[控制台](/zh/docs/onboarding)。

## 套了 Cloudflare、阿里云或腾讯云 CDN {#cdn}

网站前面已经套了 Cloudflare、阿里云 CDN 或腾讯云 EdgeOne 时，可以直接接入 SilkGate，**不会因为 CDN 接管了 TLS 握手而误拦访客**：

- **哪些会自动适配**：请求经过受信任的 CDN 或反向代理回源时，SilkGate 会自动把通行 Cookie 的绑定方式切换为浏览器 HTTP 特征，不会把 CDN 节点的握手特征误当成访客；浏览器无感 WASM 验证、点击框兜底、按会话限流（`session_rpm`）、跨子域 `sdk.js` 接口验签以及国家/地区策略全部照常生效。
- **缓存只需注意一点**：网关的 `/__silkgate/*` 与随机后台路径默认都带了 `Cache-Control: no-store` 不缓存响应头；只有当你在 CDN 后台开启了「忽略源站缓存头」的全站强制缓存时，才需要把 `/__silkgate/*`、后台路径与动态接口排除出共享缓存。

为了让 SilkGate 识别出真实访客 IP（而不是全部显示成 CDN 回源节点 IP），可以在控制台「**防护策略 → 高级设置 → CDN 与可信反向代理**」里直接点选预设，或在 `[server]` 中设置：

- **Cloudflare（推荐，后台一键开启或加两行）**：开启 `trust_cloudflare_ips = true` 并设置 `real_ip_header = "CF-Connecting-IP"`。SilkGate 内置了 Cloudflare 官方公布的 IPv4 与 IPv6 回源网段，离线即可生效，开启 `bots.auto_sync_official_feeds = true` 后还会自动同步更新：

```toml
[server]
trust_cloudflare_ips = true
real_ip_header = "CF-Connecting-IP"
```

- **阿里云 CDN、腾讯云 EdgeOne 或其他 CDN**：把服务商控制台公布的回源网段加进 `trusted_proxies`（保留本机回环地址供同机 Nginx 使用），再把 `real_ip_header` 设为厂商实际覆盖写入的字段（阿里云常用 `Ali-CDN-Real-IP`，腾讯云 EdgeOne 常用 `EO-Connecting-IP`；下面的 `192.0.2.0/24` 只是示例，请换成实际的 CDN 回源网段）：

```toml
[server]
trusted_proxies = ["127.0.0.1/32", "::1/128", "192.0.2.0/24"]
real_ip_header = "Ali-CDN-Real-IP"
```

SilkGate 从右往左核对转发链路，只有确认经过了受信任的非本机代理或 Cloudflare 网段，才会采信厂商专用请求头。如果 CDN 与 SilkGate 中间还有一层 Nginx，在 Nginx 上保留 `$proxy_add_x_forwarded_for` 并透传对应请求头（例如 `proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;`）即可。保存后分别用 Wi-Fi 和手机流量打开未缓存的页面，检查实时日志里的访客 IP 是否已区分开。
