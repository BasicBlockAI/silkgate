# 部署和使用中的常见问题

刚开正式防护就有功能不能用，先到**防护策略**切回**观察模式**并保存。再去**实时日志**查出错路径，用**路径匹配测试**看它命中了哪条规则。

## 1. 管理后台打不开报 404，或登录、保存时报 403？ {#console}

**404** 常见原因是请求发到了你自己的后端。[找回当前 Secret Path](#password)，确认网址末尾带 `/`。如果[用 SSH 隧道](/zh/docs/#login)能打开，就检查 Nginx 和 CDN。只代理部分路径或用 ForwardAuth 时，记得按真实路径[单独转发后台](/zh/docs/#partial)。

**提交时报 403**，可能是浏览器和 SilkGate 看到的站点地址不同。打开和登录时用同一个 HTTPS 域名。在实际处理后台的 Nginx 配置段里保留这两行。

```nginx
proxy_set_header Host              $http_host;
proxy_set_header X-Forwarded-Proto $scheme;
```

```bash
sudo nginx -t && sudo systemctl reload nginx
```

后台路径不要走 CDN 缓存。用了 CDN 时，确认回到 Nginx 时也是 HTTPS，并保留原域名。

## 2. 启动失败，提示端口占用或证书没有读取权限？ {#startup}

```bash
sudo journalctl -u silkgate -n 30 --no-pager
sudo ss -ltnp
```

**Address already in use** 表示端口被占用。看 `:8080` 或 `:443` 旁的程序名。若 Spring Boot 用了 `8080`，保留 `target = "http://127.0.0.1:8080"`，把 `bind` 改成 `"127.0.0.1:18080"`，Nginx 也转给 `18080`。若 `443` 已归 Nginx 管，选[方式 A](/zh/docs/#nginx)。

**Permission denied** 表示权限不足。若报错里是证书或私钥路径，按[方式 B 复制证书](/zh/docs/#https)，私钥权限保持 `0600`。若报错指向端口 `443`，用安装脚本注册的 systemd 服务启动，它有监听低端口的权限。改完先检查，再重启。

```bash
sudo nano /etc/silkgate/silkgate.toml
sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl restart silkgate
sudo systemctl status silkgate --no-pager
```

如果服务已经运行，网站却报 `502`，在服务器上用 `curl -i http://127.0.0.1:3000/` 直接访问实际的 `target`。核对端口、后端是否启动，以及[容器能否连到它](/zh/docs/modes#containers)。

## 3. 微信小程序、手机 App、支付回调或外部脚本收到 403 JSON？

如果看到 `{"error":"silkgate_verification_required"}` 和 `X-Silkgate-Mitigated: challenge`，说明接口被要求做浏览器验证。这些调用方打不开验证页。

- 只有一条回调时，展开日志点**放行路径**。有一组路径时，给 `/api/webhook/*` 或 `/api/mobile/*` 配 `level = "exempt"`，排在 `/api/*` 和 `/*` 上面。
- 对方服务器有专用固定 IP 时，可考虑 `allow_ips`。自有服务器的脚本可在 `X-Silkgate-Bypass` 里发送配置好的 `bypass_token`。密钥只保存在服务端。
- [网页和 App 共用路径时先拆分](/zh/docs/configuration#shared-api)。后端仍要核对身份和签名。发一条测试通知，确认收到再恢复正式防护。

## 4. 网站前面已经套了 Cloudflare 或国内 CDN 还能用吗？为什么访客 IP 全是节点 IP？

可以继续保留 Cloudflare、阿里云 CDN 或腾讯云 EdgeOne。由 CDN 负责 HTTPS 时，SilkGate 会改用可获得的浏览器 HTTP 请求头核对通行 Cookie，浏览器 WASM 验证、勾选框确认、按会话限流、接口验签与国家策略照常工作。

如果访客 IP 全显示成 CDN 节点 IP，打开控制台「**防护策略 → 高级设置 → CDN 与可信反向代理**」：

- **Cloudflare**：点选 **Cloudflare** 预设（开启 `trust_cloudflare_ips = true`，Cloudflare 直接回源时会自动读取 `CF-Connecting-IP`；中间还有同机 Nginx 时同时保留 `real_ip_header = "CF-Connecting-IP"`）。
- **阿里云 CDN / 腾讯云 EdgeOne 等**：点选预设填好 `real_ip_header`（如 `Ali-CDN-Real-IP` 或 `EO-Connecting-IP`）后，还需把服务商公布的回源网段填入 `trusted_proxies`。中间有 Nginx 时，保留 `X-Forwarded-For` 并透传对应请求头。[对照配置并用两个网络测试](/zh/docs/modes#cdn)。

## 5. AI 回复憋很久才一起出来，或 WebSocket 连不上？

- **流式聊天**。先看后端是不是用 `text/event-stream`（SSE）并且每段都及时发出。后端能逐字输出，就在处理聊天的 Nginx 配置段里加 `proxy_buffering off;`，再检查 CDN 缓冲和空闲超时。
- **WebSocket**。对照[Nginx 完整示例](/zh/docs/#whole-site)检查 `map`、HTTP/1.1、`Upgrade` 和 `Connection`。成功时浏览器网络面板会显示 `101 Switching Protocols`。若是 `403`，确认发起连接前页面已经拿到凭证。

SilkGate 收到数据就会转发。用 ForwardAuth 时，由原来的代理负责传输。[Nginx 的 WebSocket 设置](https://nginx.org/en/docs/http/websocket.html) · [缓冲设置](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_buffering)

## 6. React 或 Vue 页面挂了几小时，为什么再点按钮报 403？

先保存草稿。另开标签页访问受保护的页面，重新取得通行凭证。回来后先确认上一次操作是否成功，**不要自动重复提交支付请求**。

默认凭证有效期是 4 小时。活跃页面发起的同源请求在有效期过半后可以自动续期。页面一直没动，过期后连接特征仍匹配的部分请求还有 300 秒宽限。之后接口可能返回 `403` 和 `silkgate_verification_required`，这不代表业务账号退出了登录。若有 `X-Silkgate-Sig-Error`，请[检查签名脚本](/zh/docs/api-shield)。

## 7. 一个人超限会连累全宿舍吗？从 Wi-Fi 切到 5G 会掉线吗？

`session_rpm` 按每条规则、每个已验证的会话单独计数。室友收到 `429` 不会花掉你的额度。若整个校园网或公司都受影响，检查有没有封禁共用 IP 或网段，并保留 `verify_rate_limit_per_min = 0`。

默认 `strict_ip_binding = false`，仅仅换 IP 不会让凭证失效。手机切网时，正在传输的连接仍可能中断，必要时重新连接即可。

## 8. 忘了后台地址或 sgadmin 密码怎么找回？ {#password}

脚本安装的服务已经初始化后，可以先**查地址**，不会改掉密码。

```bash
sudo -u silkgate silkgate admin info --config /etc/silkgate/silkgate.toml
```

把输出的 **Secret Path** 接在域名后面。密码也忘了才需要**重置密码**。保存好新密码，再让运行中的服务重新读取。

```bash
sudo -u silkgate silkgate admin reset-password --config /etc/silkgate/silkgate.toml
sudo systemctl reload silkgate
```

独立容器用 `docker exec silkgate silkgate admin info --config /etc/silkgate/silkgate.toml`。一体化镜像用 `docker compose exec web silkgate admin info --config /var/lib/silkgate/silkgate.toml`，把 `web` 换成实际服务名。要重置时把 `info` 换成 `reset-password`，然后分别用 `docker kill --signal=HUP silkgate` 或 `docker compose kill -s HUP web` 通知服务重新读取。

## 9. Cookie、静态文件和跨域请求怎么排查？

- 验证通过了还反复提示，先允许站点使用 Cookie，再检查代理有没有传回 `Set-Cookie`，浏览器下一次请求有没有带上 `Cookie`。
- 图片或脚本加载失败，检查完整路径和 `exempt_static_assets`，更具体的路由可以覆盖默认的静态资源放行。
- 标准的跨域 `OPTIONS` 预检会自动放行，跨域权限仍由后端返回。预检成功后，还要单独检查真正的接口请求。

## 10. 多个域名怎么配置和排查？ {#multi-site}

### 可以直接在控制台增删站点和后端吗？

可以。打开「**防护策略 → 路由规则 → 域名和后端**」，点「**新增站点**」即可填写域名、转发后端地址以及可选的站点证书和回源 `Host` 设置；也可以在「**防护策略 → silkgate.toml**」中直接编辑 `[[sites]]`，保存后立即生效，无需重启。

只有修改监听端口或启动密钥文件路径时，才需要在服务器上重启 SilkGate。

### www.example.com 验证过了，为什么 api.example.com 还要验证？

通行 Cookie 默认只对当前域名生效。如果确认 `example.com` 下的所有子域名都可信，可以在 `[security]` 里填 `cookie_domain = "example.com"`。同一个 SilkGate 服务上的其他域名仍使用各自的 Cookie。

配好 `cookie_domain = "example.com"`（或 `api_sig_domains = ["example.com"]`）后，页面上的 `sdk.js` 也会给 `www.example.com` 发往 `api.example.com` 的请求加签名。保留后端接口允许 `https://www.example.com` 的 CORS 配置（靠 Cookie 登录时还需返回 `Access-Control-Allow-Credentials: true`；靠 Bearer JWT 登录时允许 `Authorization` 头）。详见[接口防刷指南](/zh/docs/api-shield#cross-subdomain)。

### 为什么看到 HTTP 421 Misdirected Request？

条件允许时，浏览器可能用同一条 HTTP/2 连接访问另一个域名。由 SilkGate 直接提供 HTTPS 时，如果新域名配置的是另一张证书，就会返回 `421 Misdirected Request`。浏览器可以为这个域名单独建新连接，再次请求。

配置多个域名后，如果请求中缺少有效的域名，也可能收到 `421`。此时需要修正请求中的域名，仅重新连接无法解决问题。

用 `curl` 测试时，访问网址中的域名要与手动设置的 `Host` 一致。需要连接指定 IP 时，按 [HTTPS 测试示例](/zh/docs/#https-multi-site)使用 `--resolve`。

## 11. 流量趋势图与请求日志 {#logs}

### 重启或升级后，流量趋势图会清零吗？

不会。累计统计、`24 小时`（按分钟）和 `7 天`（按小时）的全站及分站点流量趋势柱，以及最近 200 条记录会自动写入数据目录下的 `telemetry.json`（权限 `0600`），有更新时通常每 30 秒保存一次，正常退出时也会保存。用 Docker 部署时，只要按文档挂载了 `/var/lib/silkgate/data`（一体化 Nginx 镜像为 `/var/lib/silkgate`），重建容器后曲线也会保留。

### 开启本地请求日志会把小服务器硬盘写满吗？

默认 `event_log = "off"` 不写请求日志文件。改成 `"file"` 后，日志轮转和保留数量由 `max_file_size_mb`（默认单文件 `10` MiB）和 `max_files`（默认保留 `5` 份 `.gz` 压缩历史文件，压缩前约 `60 MiB`）控制，超出份数的旧备份会自动清理。如果想交给系统的 `logrotate` 切割，把 `max_file_size_mb` 设为 `0`，切割后执行 `sudo systemctl reload silkgate` 即可重开文件，不会中断现有连接。

### 如果几天前的某个旧 `.gz` 日志压缩包损坏了，还能导出日志吗？

可以。SilkGate 不会因为一个旧备份损坏就拦住整个导出，而是跳过无法读取的部分，从当前日志和备份中导出最多 5,000 条可读的匹配记录，单次扫描最多读取 64 MiB 的解压后数据，同时在控制台顶部提示有部分旧归档未能读取（HTTP 响应头会附带 `X-Silkgate-Incomplete: true`）。

### 源站报 5xx、重点接口被刷或证书快到期时，能发通知到群机器人或邮箱吗？

可以。打开控制台「**防护策略 → 高级设置 → 异常告警通知（Webhook 与邮件）**」，既可以配置飞书、钉钉、企业微信、Telegram、Slack、Discord 或自建 JSON Webhook，也可以一键选择 QQ 邮箱、163 邮箱、腾讯企业邮、阿里企业邮、飞书邮箱或 Gmail 开启 SMTP 邮件通知（个人或公共邮箱请填客户端授权码）。内置信号把 `403` 硬拦截、接口 `429`/验签拒绝、后台登录失败与正常人机验证分开统计，正常流量突增不会误报；还可以按域名或接口路径（如 `/api/sms/*`）添加 1 分钟或 5 分钟的自定义规则，并点「**发送测试通知**」或「**发送测试邮件**」当场验证。详见[配置参考中的 `[alerts]` 说明](/zh/docs/configuration#alerts)。

## 12. 平滑升级新版本 {#upgrade}

### 重新运行 `install.sh` 或 `docker compose pull` 会覆盖我的 `silkgate.toml`、后台密码或访客会话吗？

不会。升级会保留 `silkgate.toml`、`admin.cred`、`master.key`（尚未过期的访客通行 Cookie 继续有效）、`telemetry.json`、离线 `.mmdb` 归属库和 `acme/` 证书。Linux 上 `install.sh` 会备份 `/usr/local/bin/silkgate.prev`，先用新版程序检查现有配置：检查未通过会恢复旧程序且不重启服务；检查通过后只重启已运行的服务（现有连接可能需要重连）。Docker 更新时，拉取新镜像后继续挂载原有的 `/etc/silkgate` 和 `/var/lib/silkgate` 数据卷即可。详见[平滑升级与版本回退](/zh/docs/#upgrade)。

## 13. 内置 Let's Encrypt 自动证书排查 {#acme}

### 开启 `acme_enabled = true` 后，证书为什么还在等待签发或重试？

依次检查这四项：

1. **域名解析**：`acme_domains`（以及 `[[sites]]` 中未单独填手动证书的具体公网域名）必须解析到当前服务器公网 IP；如果配了 `AAAA` 记录，也要确认服务器的 IPv6 能连通。
2. **公网 `443` 端口直达**：没开放 `80` 端口没关系（只开 `443` 也能靠 `TLS-ALPN-01` 签发），**前提是** Let's Encrypt 发来的 `443` 握手直接到达 SilkGate，中间没有另一层 CDN 或 HTTPS 代理先解开 TLS。如果前面套了开启代理的 CDN，请改用 CDN 提供的源站证书，填写手动 `cert_file` 和 `key_file`。
3. **泛域名**：`*.example.com` 这类泛域名需要 DNS-01 校验，请使用外部工具申请后填写手动 `cert_file` 和 `key_file`。
4. **查看报错与手动重试**：在服务器运行 `sudo journalctl -u silkgate -f`，或打开控制台「**防护策略 → 高级设置 → 直连 HTTPS 与自动证书**」查看最近报错，修好解析或防火墙后点「**立即重试**」。

## 14. 国家与地区策略 {#countries}

### 设置主要访客地区后，会把出国用户、支付回调或搜索爬虫拦掉吗？

使用推荐的 `non_target_action = "escalate"` 时，`target_countries` 以外的浏览器（以及查不到归属的公网 IP）在无感路由上只会改为勾选一次确认框，不会直接返回 `403`；已核实的搜索爬虫仍按 `[bots]` 规则处理。排在前面的 `exempt` 免验路径（如支付回调）、`allow_ips` 和 `X-Silkgate-Bypass` 始终先于国家规则执行。只有把国家列入 `deny_countries` 或设 `non_target_action = "deny"` 时，来自被封禁国家的浏览器和爬虫才会收到 `403`。
