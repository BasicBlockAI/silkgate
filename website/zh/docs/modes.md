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

SilkGate 自己接收 HTTPS 请求。[配好证书和私钥](/zh/docs/#https)后，后端端口留在内网即可。后端也可以用 HTTPS，或通过 `unix:///run/app.sock` 这样的本机文件接口连接。

## 一台服务器跑多个域名 {#multi-site}

不管选哪种接入方式，一个 SilkGate 进程都能同时管理多个域名：

- **前置 Nginx 或 Caddy 反代**：让每个站点的 `proxy_pass` 都指向 `http://127.0.0.1:8080`（保留 `proxy_set_header Host $http_host;`），在 `silkgate.toml` 里用 `[[sites]]` 把不同域名分流到各自后端端口。
- **直接监听 `443` 端口**：在每个 `[[sites]]` 里填上各自的 `cert_file` 和 `key_file`，SilkGate 会按 TLS SNI 自动匹配对应证书（并对跨证书的 HTTP/2 连接复用返回 `HTTP 421`）。
- **ForwardAuth 旁路或 `silkgate-nginx` 一体化镜像**：转发仍由原代理负责，只需在 `[[routes]]` 规则上加 `host = "chat.example.com"`（或 `"*.example.com"`）就能按域名隔离防护策略与会话限流。

```toml
[[sites]]
host = "blog.example.com"
target = "http://127.0.0.1:3000"

[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"
```

## 已有多个后端，用 ForwardAuth 保留原来的转发规则 {#forwardauth}

比如 Nginx 直接提供 Vue 静态页面，把 `/api/` 交给 FastAPI，`/blog/` 交给博客程序。用 ForwardAuth 时，Nginx 先去 `/__silkgate/auth` 问 SilkGate 这个请求能不能放行。发给哪个后端、怎么把聊天内容传回来，仍由原代理负责。

按正在用的代理**选一条**执行。命令只打印配置示例，不会改你的文件。

```bash
silkgate init --nginx
silkgate init --caddy
silkgate init --traefik
```

1. 替换示例中的域名、端口和后端地址。保留生成的 `/__silkgate/` 等验证路径，别让验证请求本身再走一次验证。
2. 把[随机后台路径](/zh/docs/#partial)单独转给 SilkGate，或通过 SSH 隧道登录。
3. 确保浏览器能收到续期用的 `Set-Cookie`。Caddy 的 `forward_auth` 把响应头复制给后端。需要自动续期时，建议让 Caddy 直接反代到 SilkGate。
4. 检查并重载代理。访问一个页面、调用一次接口，再看[控制台](/zh/docs/onboarding)。

## 套了 Cloudflare、阿里云或腾讯云 CDN {#cdn}

CDN 会就近返回缓存的内容。只有 CDN 回到你的服务器取内容时，SilkGate 才能看到请求。后台、`/__silkgate/`、受保护的页面、接口和用户专属内容都不要放进共享缓存。

如果所有访客看上去都是同一个 IP，看到的很可能是 CDN 节点。找到 `[server]`，核对两项。

1. `trusted_proxies` 决定**信谁报的 IP**。保留本机 Nginx 地址，再从云厂商控制台复制当前的回源网段。用到 IPv6 就一起填上。只填可信代理，不能把整个互联网都加进去。
2. `real_ip_header` 指定**去哪个请求头找访客 IP**，可选。以厂商实际覆盖写入的字段为准，常见例子有 Cloudflare 的 `CF-Connecting-IP`、阿里云的 `Ali-CDN-Real-IP` 和腾讯云 EdgeOne 的 `EO-Connecting-IP`。

这里的 `192.0.2.0/24` 只是示例，**一定换成自己的 CDN 回源网段**。原来的 `bind` 和 `target` 保持不变。

```toml
[server]
trusted_proxies = ["127.0.0.1/32", "::1/128", "192.0.2.0/24"]
real_ip_header = "CF-Connecting-IP"
```

SilkGate 从右往左看转发记录。只有确认经过了受信任的非本机代理，才会采用厂商专用请求头。中间还有 Nginx 时，保留 `$proxy_add_x_forwarded_for` 并传递厂商的请求头。保存后分别用 Wi-Fi 和手机流量打开未缓存的页面，检查实时日志里的访客 IP 是否已区分开。
