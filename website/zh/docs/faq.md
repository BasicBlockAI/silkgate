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

## 4. 用了 Cloudflare 或国内 CDN，为什么访客 IP 全是节点 IP？

核对 `[server]` 的 `trusted_proxies` 有没有包含 CDN 当前回源网段和中间的可信代理。Nginx 要保留 `X-Forwarded-For`。如果填了 `real_ip_header`，确认 CDN 确实会覆盖写入这个字段。只信任 `127.0.0.1` 还不能确认 CDN 身份。[对照配置，再用两个网络测试](/zh/docs/modes#cdn)。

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

## 10. 多域名常见问题：改不了 `[[sites]]`、子域名重复验证、或遇到 HTTP 421 {#multi-site}

- **为什么在控制台的 `silkgate.toml` 编辑器里改不了 `[[sites]]`？** 为防止后台会话泄露后被改成内网探测地址，上游地址（`[server].target` 与 `[[sites]]`）和证书路径禁止通过网页修改。请通过 SSH 编辑 `/etc/silkgate/silkgate.toml`，再执行 `sudo -u silkgate silkgate check --config /etc/silkgate/silkgate.toml && sudo systemctl reload silkgate` 不断连生效。分域名的 `[[routes]]` 规则（**限定域名（选填）**）仍可直接在控制台增删改。
- **访客在 `www.example.com` 通过验证后，调 `api.example.com` 又被拦下？** 通行 Cookie 默认只对当前域名生效。确认 `example.com` 下的子域名都是自有可信服务后，在 `[security]` 下设置 `cookie_domain = "example.com"` 即可共用一次验证（同一台 SilkGate 上托管的其他无关主域名仍保持各自独立）。跨子域请求请关闭 `require_dynamic_sig`，或把 `/api/*` 反代到主域名同源后再开启 `sdk.js` 签名。
- **为什么看到 `HTTP 421 Misdirected Request`？** 多个域名共用同一 IP 或泛域名证书时，浏览器可能会在已有 HTTP/2 连接上直接发另一个域名的请求。SilkGate 直连监听 `:443` 时，一旦发现请求的 `Host` 对应另一张证书（或 `Host` 缺失、格式非法），会按标准返回 `421 Misdirected Request`，让浏览器自动为该域名单独建立新 TLS 连接。用 `curl` 调试时，确认 `-H 'Host: ...'` 与访问网址中的域名一致即可。
