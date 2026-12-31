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

可以直接用，不会因为套了 CDN 而误拦正常访客。请求经过受信任的 CDN 回源时，SilkGate 会自动把通行 Cookie 绑定切换为浏览器 HTTP 特征，无感 WASM 验证、点击框兜底、按会话限流、接口验签与国家策略全部照常生效。

如果看到访客 IP 全是 CDN 节点 IP，打开控制台「**防护策略 → 高级设置 → CDN 与可信反向代理**」：

- **Cloudflare**：直接点 **Cloudflare** 预设（自动开启 `trust_cloudflare_ips = true` 并设置 `real_ip_header = "CF-Connecting-IP"`），无需手动抄写网段。
- **阿里云 CDN / 腾讯云 EdgeOne 等**：把服务商公布的回源网段填入 `trusted_proxies`，并将 `real_ip_header` 设为 `Ali-CDN-Real-IP` 或 `EO-Connecting-IP`。中间还有 Nginx 时，保留 `X-Forwarded-For` 并透传对应请求头即可。[对照配置并用两个网络测试](/zh/docs/modes#cdn)。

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

填好 `cookie_domain = "example.com"`（或 `api_sig_domains = ["example.com"]`）且后端接口正常返回 `Access-Control-Allow-Origin: https://www.example.com` 后，页面上的 `sdk.js` 也会自动给 `www.example.com` 发往 `api.example.com` 的请求加签名（包括只传 `Authorization: Bearer` JWT、不带跨域 Cookie 的请求），无需把接口反代回同一域名下。详见[接口防刷指南](/zh/docs/api-shield#cross-subdomain)。

### 为什么看到 HTTP 421 Misdirected Request？

条件允许时，浏览器可能用同一条 HTTP/2 连接访问另一个域名。由 SilkGate 直接提供 HTTPS 时，如果新域名配置的是另一张证书，就会返回 `421 Misdirected Request`。浏览器可以为这个域名单独建新连接，再次请求。

配置多个域名后，如果请求中缺少有效的域名，也可能收到 `421`。此时需要修正请求中的域名，仅重新连接无法解决问题。

用 `curl` 测试时，访问网址中的域名要与手动设置的 `Host` 一致。需要连接指定 IP 时，按 [HTTPS 测试示例](/zh/docs/#https-multi-site)使用 `--resolve`。

## 11. 流量趋势图与请求日志 {#logs}

### 重启或升级后，流量趋势图会清零吗？

不会。累计统计、`24 小时`（按分钟）和 `7 天`（按小时）的全站及分站点流量趋势柱，以及最近 200 条记录都会自动写入数据目录下的 `telemetry.json`（权限 `0600`）。用 Docker 部署时，只要按文档挂载了 `/var/lib/silkgate/data`（一体化 Nginx 镜像为 `/var/lib/silkgate`），重建容器后曲线也会保留。

### 开启本地请求日志会把小服务器硬盘写满吗？

默认 `event_log = "off"` 不写请求日志文件。改成 `"file"` 后，日志轮转和保留数量由 `max_file_size_mb`（默认单文件 `10` MiB）和 `max_files`（默认保留 `5` 份 `.gz` 压缩历史文件，压缩前约 `60 MiB`）控制，超出份数的旧备份会自动清理。如果想交给系统的 `logrotate` 切割，把 `max_file_size_mb` 设为 `0`，切割后执行 `sudo systemctl reload silkgate` 即可重开文件，不会中断现有连接。

### 如果几天前的某个旧 `.gz` 日志压缩包损坏了，还能导出日志吗？

可以。SilkGate 不会因为一个旧备份损坏就拦住整个导出，而是跳过无法读取的部分，从当前日志和备份中导出最多 5,000 条可读的匹配记录，单次扫描最多读取 64 MiB 的解压后数据，同时在控制台顶部提示有部分旧归档未能读取（HTTP 响应头会附带 `X-Silkgate-Incomplete: true`）。

## 12. 平滑升级新版本 {#upgrade}

### 重新运行 `install.sh` 或 `docker compose pull` 会覆盖我的 `silkgate.toml`、后台密码或访客会话吗？

不会。Linux 上重新执行 `curl -fsSL https://silkgate.io/install.sh | sudo sh` 时，原有的 `/etc/silkgate/silkgate.toml`、`admin.cred`、`master.key`（老访客的通行 Cookie 在升级后继续有效，无需重新验证）、`telemetry.json`、离线 `.mmdb` 归属库和 `acme/` 证书全部保留。脚本会先把旧可执行文件备份为 `/usr/local/bin/silkgate.prev`，对现有配置跑一遍 `silkgate check` 通过后才自动重启服务（校验失败会自动退回旧二进制）。Docker 部署只要保留了数据卷，执行 `docker compose pull && docker compose up -d` 即可平滑更新。详见[平滑升级与一键回退](/zh/docs/#upgrade)。
