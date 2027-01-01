# 路由配置与五套常用模板

先保持[观察模式](/zh/docs/onboarding)。**防护策略**里的可视化配置和 `silkgate.toml` 编辑器改的是同一份文件。先把下面的路径配好，其他选项用到时再查。

## 一条请求会用哪条规则？

`[[routes]]` **从上往下匹配，命中第一条就停**。白名单放最上面，具体页面和接口放中间，`/*` 放最下面。如果 `/api/*` 排在 `/api/webhook/*` 前面，支付回调就会先命中大范围规则，后面的放行规则根本用不上。

| `level` | 开启正式防护后 | 适合用在哪儿 |
| --- | --- | --- |
| `exempt` 直接放行 | 访问该路径的**所有人**都跳过浏览器验证，后端仍要核对身份。 | 支付回调、手机 App、订阅源 |
| `silent` 无感验证 | 新访客打开页面时自动检查，必要时再请他点一下。 | 文章、首页、网页接口 |
| `checkbox` 点击验证 | 还没通过这一档验证的访客需要点一下。 | 登录页、结账页 |

只匹配登录页就写 `pattern = "/login"`。`/api/mobile/*` 包含 `/api/mobile` 本身，以及 `/api/mobile/orders` 等下级路径。

要让规则只对一个域名生效，加上 `host = "chat.example.com"`。要匹配子域名，可以使用 `host = "*.example.com"`。省略 `host` 时，规则对所有域名生效。没有命中规则的请求按 `silent` 处理。

## 五套常用路由模板

**选择一套模板**，按网站的实际路径修改现有路由。保留其他配置段和仍需使用的白名单，删除重复规则，最后只留一条 `/*`。

在**路径匹配测试**中分别输入一个应当命中的地址和一个不应命中的地址。如果规则设置了 `host`，测试地址也要包含域名，例如 `chat.example.com/api/chat`。

### 1. 个人博客或文档站

订阅工具不会点验证框，让它直接读取 `/rss.xml`。你的订阅地址如果是 `/feed.xml`，就把第一条改成这个地址。

```toml
[[routes]]
pattern = "/rss.xml"
level = "exempt"

[[routes]]
pattern = "/*"
level = "silent"
```

### 2. AI 流式聊天

这里每个会话每分钟最多发起 30 次请求。一条回答即使分 200 段发回来，也只算一次请求。聊天入口页要保留验证，这样浏览器才能先拿到通行凭证。

```toml
[[routes]]
pattern = "/api/chat"
level = "silent"
session_rpm = 30

[[routes]]
pattern = "/*"
level = "silent"
```

若网页用 `fetch` 发起对话，还想每次都检查签名，先[接入签名脚本](/zh/docs/api-shield)，再在 `session_rpm` 下一行加 `require_dynamic_sig = true`。

### 3. 登录、结账和支付回调

让用户在**打开页面时**完成点击，再提交表单。支付平台发通知走的是另一个地址。按商户后台填写的回调路径放行，并在后端检查支付签名。

```toml
[[routes]]
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
pattern = "/login"
level = "checkbox"

[[routes]]
pattern = "/checkout"
level = "checkbox"

[[routes]]
pattern = "/*"
level = "silent"
```

### 4. 网页、App 和微信小程序共用一个域名 {#shared-api}

假设三端都调 `/api/orders`，按路径放行会把三端一起放行。先保持观察模式，在应用里拆分路径或域名。只改 SilkGate 规则不会自动改掉后端的接口地址。

这里让 App 和小程序调 `/api/mobile/orders`，网页用 `/api/web/orders`。网页要先[加入签名脚本](/zh/docs/api-shield)。两端的登录凭证都由后端照常检查。

```toml
[[routes]]
pattern = "/api/mobile/*"
level = "exempt"

[[routes]]
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
pattern = "/api/web/*"
level = "silent"
require_dynamic_sig = true
session_rpm = 60

[[routes]]
pattern = "/*"
level = "silent"
```

### 5. 一台服务器托管多个域名 {#multi-site}

用 `[[sites]]` 为各域名指定后端。要让防护规则只对指定域名生效，在 `[[routes]]` 中加上 `host`。两处都支持完整域名和 `*.example.com` 这样的通配符。

下面只放行 `chat.example.com` 的回调。访问它的 `/api/chat` 时，每个会话每分钟最多请求 30 次。`blog.example.com` 会跳过这两条规则，使用最后的 `/*`。

可以直接在控制台（「**防护策略 → 路由规则**」或「**silkgate.toml**」）添加这些站点与规则，保存后立即生效。如果直接在服务器上编辑 `/etc/silkgate/silkgate.toml`，执行 `sudo systemctl reload silkgate` 发送 `SIGHUP` 即可重载配置，已有连接不会断开。

```toml
[[sites]]
host = "blog.example.com"
target = "http://127.0.0.1:3000"

[[sites]]
host = "chat.example.com"
target = "http://127.0.0.1:8000"

[[routes]]
host = "chat.example.com"
pattern = "/api/webhook/*"
level = "exempt"

[[routes]]
host = "chat.example.com"
pattern = "/api/chat"
level = "silent"
session_rpm = 30

[[routes]]
pattern = "/*"
level = "silent"
```

## 按段查 silkgate.toml

大部分设置保持原样就行。`[server]` 这样的单层方括号表示一个配置段，在原处修改即可。`[[routes]]` 这样的双层方括号每写一次就新增一项。行首带 `#` 的是注释，不生效。

下面以 Linux 初始配置为准。安装脚本会把示例里的 `./data/` 改成 `/var/lib/silkgate/data/`。独立容器内部监听 `0.0.0.0:8080`。Nginx 一体化镜像把配置和数据放在 `/var/lib/silkgate/` 下。

### `[server]` 和 `[tls]` · 请求从哪里来，发到哪里去

| 字段 | 初始值和用途 |
| --- | --- |
| `bind` | `127.0.0.1:8080`，SilkGate 接收请求的地址。 |
| `target` | `http://127.0.0.1:3000`，你的后端地址。也支持 `https://` 或 `unix:///run/app.sock`。 |
| `unix_socket` | 可选，让同机代理通过本地套接字连接 SilkGate。 |
| `preserve_host` | `true`，把访客访问的域名传给后端。 |
| `target_host` | 可选。后端只认指定域名时填写，优先于 `preserve_host`。 |
| `target_sni` | 可选。用 IP 连接 HTTPS 后端时，可以在这里指定证书对应的服务名。 |
| `target_ca_cert_file` | 可选。内网证书由自己签发时，填对应的 CA 证书文件。 |
| `target_insecure_skip_verify` | `false`，保留对后端证书的检查。 |
| `trusted_proxies` | `["127.0.0.1/32", "::1/128"]`，信任本机代理。只添加你确认可信的代理或 CDN 回源网段。 |
| `trust_cloudflare_ips` | `false`。开启后信任 Cloudflare 官方公布的 IPv4 与 IPv6 回源网段，用于读取访客 IP（`CF-Connecting-IP`）和协议信息（内置快照离线即生效；开启 `bots.auto_sync_official_feeds` 后会定期同步）。不会因此采信任意 `Forwarded`、`X-Forwarded-Host` 或 `X-Silkgate-TLS-*`。 |
| `real_ip_header` | 可选。[使用 CDN](/zh/docs/modes#cdn) 时指定传递访客真实 IP 的请求头，如 `"Ali-CDN-Real-IP"`、`"EO-Connecting-IP"`，或同机 Nginx 后面的 `"CF-Connecting-IP"`。 |
| `expose_identity_headers` | `false`。开启后通过 `X-Silkgate-*` 请求头把流量类型、会话和可用的网络信息发给后端。 |

前面由 Nginx 或 Caddy 负责 HTTPS 时，`[tls]` 不用改。由 SilkGate [直接监听 `443` 提供 HTTPS](/zh/docs/#https) 时，可开启内置 Let's Encrypt 自动签发，或指定已有证书：

| `[tls]` 字段 | 初始值和用途 |
| --- | --- |
| `acme_enabled` | `false`。直连 `443` 模式下设为 `true`，自动向 Let's Encrypt 申请和续期证书，更新证书无需重启。 |
| `acme_domains` | `[]`。单站点需要申请证书的公网域名列表（如 `["example.com", "www.example.com"]`）。`[[sites]]` 中未单独配置手动证书的具体公网域名也会自动申请。 |
| `acme_email` | 默认不填。可选的 ACME 账户联系邮箱；Let's Encrypt 已不再发送证书到期提醒邮件，请在控制台查看证书状态和剩余有效期。 |
| `http_redirect_bind` | 默认不填。当 `server.bind` 监听 `:443` 且开启 `acme_enabled` 时，若 `80` 端口空闲会自动启用，用于响应 `HTTP-01` 校验并将已配置域名的 `http://` 请求 `308` 跳转到 `https://`。也可显式填 `"0.0.0.0:80"`，或填 `"off"` 关闭（只要公网 `443` 直达 SilkGate，只开 `443` 也能靠 `TLS-ALPN-01` 申请证书）。 |
| `acme_directory_url` | 默认不填（使用 Let's Encrypt v2 正式环境）。测试时可改为 Staging 地址或其他兼容 RFC 8555 的 CA。 |
| `acme_storage_dir` | 默认不填（保存在 `<data_dir>/acme`，目录权限 `0700`，私钥与证书权限 `0600`）。 |
| `cert_file`、`key_file` | 默认不填。手动默认 PEM 证书链与私钥路径（两项同时填写时优先于自动签发，也用于泛域名 `*.example.com` 证书）。 |

### `[[sites]]` · 域名、后端和证书

只有一个后端时，不用配 `[[sites]]`。使用 [ForwardAuth](/zh/docs/modes#forwardauth)，仍由 Nginx、Caddy 或 Traefik 选择后端时，也不用配。

如果由 SilkGate 选择后端，请为每个需要单独配置的域名添加一段 `[[sites]]`：

| 字段 | 用途 |
| --- | --- |
| `host` | 填 `"chat.example.com"` 这样的域名，也可以填 `"*.example.com"`。不要带协议、端口号或路径。 |
| `target` | 这个域名对应的后端地址。支持 `http://`、`https://`，也支持 `unix:///run/app.sock` 这样的本地套接字。 |
| `preserve_host` | 可选。`true` 表示保留访客请求中的 `Host`。不填就使用 `[server].preserve_host`。 |
| `target_host` | 可选。指定发给这个后端的 `Host`，优先于 `preserve_host`。 |
| `target_sni` | 可选。连接 HTTPS 后端时使用的 TLS 服务名。通过 IP 或内网主机名连接，但需要使用另一个服务名时填写。 |
| `cert_file`、`key_file` | 可选。[由 SilkGate 提供 HTTPS](/zh/docs/#https-multi-site) 时，填写这个站点的 PEM 证书链和私钥路径。两项一起填，或都不填。 |

`[[sites]]` 先匹配完整域名，再匹配通配符。多个通配符都匹配时，选后缀最长的一个。没有匹配项时，转给 `[server].target`。`[[sites]]` 中的 HTTPS 后端共用 `[server]` 下的 `target_ca_cert_file` 和 `target_insecure_skip_verify` 证书信任设置。

由 SilkGate 直接提供 HTTPS 时，SilkGate 会通过 SNI 选择证书。在控制台添加或更新证书路径，或在续期替换证书文件（含上游 `target_ca_cert_file`）后发送 `SIGHUP`，都能在不中断现有连接的情况下立即生效。

你可以在控制台（「**防护策略 → 路由规则 → 域名和后端**」或「**防护策略 → silkgate.toml**」）直接新增、修改或删除 `[[sites]]` 站点及默认后端 `[server].target`，保存后立即生效。只有修改监听端口（`bind`、`unix_socket`）或启动密钥文件路径时，才需要重启 SilkGate。

### `[admin]` · Web 控制台

- `enabled = true`，后台和网站共用端口，入口是随机路径。`default_locale = "auto"` 跟随浏览器，也可选 `en` 或 `zh-CN`。
- `credentials_file` 默认是主密钥旁的 `admin.cred`，记录账号信息，密码只存哈希。`telemetry_file` 默认是同目录的 `telemetry.json`，自动保存累计统计、`24 小时`（按分钟）与 `7 天`（按小时）全站及分站点流量趋势和最近 200 条记录，重启或升级后曲线不会清空。统计在有更新时通常每 30 秒保存一次，正常退出时也会保存；突然断电或强制终止可能丢失最近几秒尚未保存的计数。
- `auth_token` 允许脚本管理整个后台。`metrics_token` 只允许读取统计和近期事件。两项默认都不填。需要时分别生成 24–256 个可打印的 ASCII 随机字符，不含空格。

### `[security]` · 观察模式、通行凭证和白名单

**接入时请明确写上 `protection_mode = "observe"`。** 初始配置里已经有这一行。自己从头写文件时如果省略它，程序会按 `enforce` 正式防护运行。

| 字段 | 初始值和用途 |
| --- | --- |
| `master_secret_file` | `./data/master.key`。妥善保管，重启时保留原文件，之前发出的凭证才能继续用。 |
| `cookie_name` | `__sg_pass`，浏览器用这个 Cookie 记住验证结果。 |
| `cookie_domain` | 默认只限当前主机。多个可信子域（如 `www.example.com` 和 `api.example.com`）需要共用通行凭证或跨子域 `sdk.js` 签名时，填父域名（如 `example.com`）。 |
| `api_sig_domains` | `[]`。可选的跨子域签名域名列表（如 `["example.com"]`），只允许子域之间共用 `sdk.js` 接口签名，不共享网页通行 Cookie。 |
| `auto_inject_sdk` | `false`。对配了 `require_dynamic_sig = true` 的站点生效：页面 `Content-Security-Policy` 含脚本 `nonce` 时会自动沿用，策略不允许加载 SDK 时跳过。原生反向代理在符合条件的未压缩 `200 OK` HTML 页面中把 `<script src="/__silkgate/sdk.js"></script>` 放在业务 `<script>` 和 `<base>` 前；`silkgate-nginx` 一体化镜像在 `</head>` 前插入完整 SDK 地址。外部 Caddy / Traefik 旁路 `ForwardAuth` 请在前端模板里手动引入。 |
| `cookie_ttl_secs` | `14400` 秒（4 小时），范围 60–604800 秒。 |
| `spa_grace_secs` | `300` 秒（5 分钟），给闲置页面上符合条件的请求留出宽限时间。范围 0–3600 秒。 |
| `strict_ip_binding` | `false`，方便手机切换网络。设为 `true` 会绑定 IPv4 的 `/24` 或 IPv6 的 `/48` 网段。 |
| `verify_rate_limit_per_min` | `0`，不限制同一网段每分钟的验证次数。限制单个会话调用接口请用 `session_rpm`。 |
| `allow_ips`、`deny_ips` | 都是 `[]`。按单个 IP 或网段放行、封禁，先于路由判断。多人共用的 IP 会影响所有人。 |
| `bypass_token` | 默认不填。自有服务器的定时任务可通过 `X-Silkgate-Bypass` 发送 24–256 位无空格的可打印 ASCII 随机密钥。转发前会移除该头。别写进网页或客户端。 |

**静态文件。** `exempt_static_assets = true` 时，普通 `/*` 下的脚本、字体和图片等资源随页面加载，一般无需另行验证。仅适用于加载资源的 `GET` 和 `HEAD` 请求。更具体的规则、`/*` 上的限频或签名要求优先生效。

反向代理能检查文件实际返回的是不是 HTML 或 JSON。ForwardAuth 只能看到请求，一体化镜像还可能直接提供静态文件。如果有付费图片，或带图片后缀的动态接口，建议关掉这项，只放行 `/assets/*` 等公开目录。

### `[challenge]` · 验证页上的帮助信息

三项默认都留空，卡片底部不显示额外的联系邮箱或隐私链接。`contact_email` 填联系邮箱，`legal_url` 填隐私声明链接。`legal_label` 可以自定义链接文字，不填就跟随访客语言。

### `[bots]` · 搜索和自动抓取

每类可以单独选 `allow` 放行、`challenge` 验证或 `deny` 拒绝。[了解如何核实爬虫身份](/zh/docs/bots-and-geoip)。

| 字段 | 初始值和用途 |
| --- | --- |
| `seo_engines`、`ai_search` | `allow`，允许身份核实过的搜索引擎和 AI 搜索访问。 |
| `social_previews`、`social_preview_rpm` | `allow`，每个网段每分钟 12 次链接预览。 |
| `ai_coding`、`ai_coding_rpm` | `challenge`。若选择放行，每个网段每分钟 10 次。 |
| `ai_training`、`spoofed_bots` | `deny`，拒绝已识别的训练爬虫和身份核实失败的爬虫。 |
| `emit_content_signals` | `false`。开启后可通过 `Content-Signal` 响应头告知爬虫你的选择。 |
| `verified_bot_cidrs` | `[]`。只添加已经核实的爬虫 IP 网段。 |
| `auto_sync_official_feeds` | `false`。开启后定期下载官方地址列表。 |
| `feed_refresh_secs` | `43200` 秒（12 小时），范围 300–604800 秒。 |
| `feeds_cache_file` | `./data/bot-feeds-cache.json`，保存下载好的网段列表。 |

默认没有自定义订阅源。每个 `[[bots.remote_feeds]]` 都要填 `name` 和 `url`。用 `target` 指定对应的爬虫，如 `googlebot`。默认的 `verified_bots` 适用于所有支持核实的爬虫身份，只有能为这些身份背书的来源才适合用这个值。

### `[geoip]` · 访客从哪里来

- `asn_db_file` 用 `./data/silkgate-asn.mmdb` 查网络运营方，`country_db_file` 用 `./data/silkgate-country.mmdb` 查国家或地区。缺少相应文件会跳过查询。
- `escalate_datacenter_asn = true`，安装网络归属库后，来自云机房的新访客可能需要点一下。
- `escalate_asns` 和 `deny_asns` 初始都是 `[]`。前者给指定网络增加点击验证，后者在正式防护时直接封禁整个网络。
- `target_countries = []` 与 `non_target_action = "none"` 用于按地区设置默认策略：当 `non_target_action` 设为 `"escalate"` 或 `"deny"` 时，`target_countries` 至少填写一个两位 ISO 代码（如 `["CN", "HK", "MO", "TW"]`）。目标地区沿用现有路由与网络规则；`"escalate"` 会让其他国家在无感路由上改为点击验证（已认证爬虫仍按 `[bots]` 规则处理），`"deny"` 则直接返回 `403`。
- `escalate_countries` 和 `deny_countries` 初始都是 `[]`（填写两位 `ISO 3166-1` 国家或地区代码，如 `["US", "DE"]`，英国填 `"GB"`）。三个国家列表不能重叠；`deny_countries` 与 `escalate_countries` 的优先级高于 `non_target_action`（例如 `non_target_action = "deny"` 时，列入 `escalate_countries` 的国家仍走勾选验证而非 `403`）。未加载国家数据库，或访客使用内网、回环、CGNAT 地址时，国家规则不改变原有验证方式；已加载国家库且启用 `target_countries` 地区限制时，查不到归属的公网 IP 会在 `silent` 路由上改为勾选验证，即使 `non_target_action = "deny"` 也不会仅因归属未知而被封禁。

### `[gearbox]` · 网站忙不过来时

实验功能，初始为 `enabled = false`，`sensitivity = "balanced"`。灵敏度也可以选 `relaxed` 或 `strict`。如果每次新访客激增，后端都会变慢或报错，再考虑开启。

### `[logging]` · 请求日志文件与导出 {#logging}

`event_log = "off"` 时不写请求日志文件，控制台里的 `1 小时 / 6 小时 / 24 小时 / 7 天` 分时趋势图和最近 200 条实时记录照常可用。需要留存历史访问记录时，设为 `"file"` 写入本地轮转文件（可在控制台「**实时日志 → 落盘请求审计**」筛选并导出 CSV / JSONL），容器环境也可设为 `"stdout"`。

控制台单次检索显示最多 150 条记录，单次导出最多 5,000 条，每次扫描最多读取 64 MiB 解压后数据。旧的 `.gz` 历史压缩包如果损坏，仍会返回可读取的记录，并提示结果不完整。

| 字段 | 初始值和用途 |
| --- | --- |
| `event_log` | `"off"`。选 `"file"` 写入本地文件，选 `"stdout"` 输出到标准输出。 |
| `scope` | `"security"` 记录触发验证、拦截与源站 `5xx` 的请求；`"blocked"` 只记拦截与 `5xx`；`"all"` 也记录正常放行和 `ForwardAuth` 请求，适合排查访问问题；`exclude_*` 排除规则仍然生效。 |
| `detail` | `"minimal"` 适合只看状态码与耗时；`"standard"`（默认）增加访客 IP、国家/ASN、域名、方法、路径、后端状态码、字节数与 UA；`"forensic"` 增加 `request_id`、查询参数、`Referer`、协议/TLS 层级和 `session_tag`（用于找出同一会话的记录，不记录原始 Cookie）。 |
| `file` | `"./data/events.jsonl"`（权限 `0600`）。 |
| `max_file_size_mb` | `10`（范围 `0`–`1024` MiB）。交给宿主机外部 `logrotate` 切割时可设为 `0`（切割后执行 `systemctl reload silkgate` 发送 `SIGHUP` 即可重开文件，不断连接）。 |
| `max_files` | `5`（除当前文件外，保留 `1`–`30` 份历史轮转文件）。 |
| `compress_rotated` | `true`，轮转后在后台自动压缩为 `.1.gz` … `.N.gz`。控制台检索和导出会自动合并读取 `.jsonl` 与 `.gz` 历史文件。 |
| `redact_sensitive_query` | `true`，落盘前自动把 URL 参数中的 `token`、`key`、`secret`、`password`、`code`、`jwt`、`sig`、`auth` 替换为 `[REDACTED]`。 |
| `propagate_request_id` | `false`。开启后自动复用可信代理传入的 `X-Request-Id`（无则生成新 ID），同时传给后端源站与客户端响应头，前后端日志可一一对应。 |
| `exclude_health_checks` | `true`，正常放行时跳过 `/__silkgate/healthz` 与携带合法 `X-Silkgate-Bypass` 的监控拨测。 |
| `exclude_static_assets` | `false`。在 `scope = "all"` 下开启后，可跳过正常返回 `200` 的静态资源（`.js`、`.css`、图片、字体）。 |
| `exclude_paths` | `[]`。按路径模式跳过不想写入正常放行日志的地址，例如 `["/healthz", "/metrics", "/internal/*"]`。 |

### `[alerts]` · 异常告警通知（Webhook 与邮件） {#alerts}

默认 `enabled = false` 不发送告警。开启后，SilkGate 每 10 秒在后台检查一次源站报错、拦截计数、后台登录尝试和证书有效期，不在处理访客请求时发网络请求。可在控制台「**防护策略 → 高级设置 → 异常告警通知（Webhook 与邮件）**」中配置群机器人、一键套用常用邮箱 SMTP 预设、添加按域名或接口路径的自定义规则，并点「**发送测试通知**」或「**发送测试邮件**」验证连通性。

Webhook 与 SMTP 邮件可以单独启用，也可以同时开启。`format = "auto"` 会根据网址自动识别飞书 / Lark、钉钉、企业微信、Slack、Discord 和 Telegram 群机器人并生成对应格式的消息；其他地址按通用 JSON 发送。官方机器人域名强制使用 `https://` 和公网解析地址，SMTP 禁止在公网明文发送密码，云主机元数据地址（`169.254.169.254`、`100.100.100.200`、`fd00:ec2::254`）始终拒绝连接。

| 字段 | 初始值和用途 |
| --- | --- |
| `enabled` | `false`。告警总开关（容器环境也可设 `SILKGATE_ALERTS_ENABLED=true`），需配合有效的 `webhook_url`（且 `webhook_enabled = true`）或 `[alerts.email] enabled = true`。 |
| `webhook_enabled` | `true`。可在保留已填 `webhook_url` 与 `secret` 的前提下单独暂停或恢复群机器人推送。 |
| `webhook_url` | 默认不填（或通过 `SILKGATE_ALERT_WEBHOOK_URL` 传入）。通知接收地址；Telegram 请在网址参数里带上 `chat_id`：`https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>`（话题群可加 `&message_thread_id=<ID>`）。 |
| `secret` | 默认不填（或通过 `SILKGATE_ALERT_SECRET` 传入）。`1`–`256` 位不含空格的可打印 ASCII 字符：用于计算飞书加签、钉钉 URL 参数 `&timestamp=&sign=`，或通用 Webhook 的 `X-Silkgate-Timestamp` 与 `X-Silkgate-Signature: sha256=<hex>`（对 `<timestamp>.<body>` 计算 `HMAC-SHA256`）。在控制台查看 `silkgate.toml` 时会自动遮掉。 |
| `format` | `"auto"`。通过自建中转域名转发机器人请求时，可手动指定 `"generic"`、`"feishu"`、`"dingtalk"`、`"wecom"`、`"slack"`、`"discord"` 或 `"telegram"`。 |
| `locale` | `"auto"`（跟随 `admin.default_locale`；未指定时飞书、钉钉、企业微信默认发中文，其余默认发英文）。也可固定为 `"en"` 或 `"zh-CN"`，同时作用于群机器人和邮件标题正文。 |
| `cooldown_secs` | `900` 秒（15 分钟，范围 `60`–`86400`）。同一站点或规则、同一类异常持续期间，两次重复提醒的最短间隔。 |
| `origin_5xx_per_min` | `10`（范围 `0`–`100000`）。后端源站每分钟 `5xx` 或回源连接失败达到该次数时告警，设为 `0` 关闭。 |
| `blocked_403_per_min` | `60`（范围 `0`–`1000000`）。每分钟实际返回 `HTTP 403` 的硬拦截（IP/地区/爬虫封禁、验证伪造、未验签直调接口）达到该次数时告警；不含正常访客的无感验证与勾选框，文章爆火流量激增时不会误报。设为 `0` 关闭。 |
| `api_abuse_per_min` | `30`（范围 `0`–`1000000`）。每分钟触发单会话 `HTTP 429` 限流与 `X-Silkgate-Sig` 动态签名拒绝达到该次数时告警，设为 `0` 关闭。 |
| `admin_login_failed_per_min` | `5`（范围 `0`–`10000`）。每分钟管理后台密码或 Bearer 令牌校验失败达到该次数时告警，设为 `0` 关闭。 |
| `block_spike_per_min` | `0`（范围 `0`–`1000000`）。合并统计拦截与人机验证总量的旧版阈值，默认 `0` 关闭。 |
| `cert_expiry_days` | `14`（范围 `0`–`60`）。直连 HTTPS 模式下，内置 Let's Encrypt 或手动配置的 PEM 证书剩余有效期少于等于该天数时提醒；设为 `0` 关闭到期天数提醒，但自动续期连续失败仍会通知。 |
| `notify_resolved` | `true`。异常连续 3 次检查（约 30 秒）恢复正常后，补发一条 `[已恢复]` 通知。 |

**`[alerts.email]` · 原生 SMTP 邮件通知。** 直接连接邮箱 SMTP 服务器发送纯文本 + HTML 卡片邮件（也支持环境变量 `SILKGATE_ALERT_SMTP_HOST`、`SILKGATE_ALERT_SMTP_USER`、`SILKGATE_ALERT_SMTP_PASSWORD`、`SILKGATE_ALERT_EMAIL_TO`）：

| 字段 | 初始值和用途 |
| --- | --- |
| `enabled` | `false`。开启 SMTP 邮件通知（通过环境变量同时提供 `SILKGATE_ALERT_EMAIL_TO` 与 `smtp_host` 时会自动开启）。 |
| `smtp_host`、`smtp_port` | `smtp_host` 默认不填，`smtp_port = 465`（范围 `1`–`65535`）。SMTP 服务器域名或 IP（控制台内置 QQ 邮箱 `smtp.qq.com`、163 邮箱 `smtp.163.com`、腾讯企业邮 `smtp.exmail.qq.com`、阿里企业邮 `smtp.qiye.aliyun.com`、飞书邮箱 `smtp.feishu.cn`、Gmail `smtp.gmail.com` 一键预设）。 |
| `tls` | `"implicit_tls"`（`465` 端口全程 SSL/TLS 加密）。也支持 `"starttls"`（`587` 端口升级加密）或 `"none"`（仅限本机回环或内网邮件中继）。 |
| `username`、`password` | 默认不填。SMTP 登录账号与密码或客户端授权码（`password` 在控制台查看 `silkgate.toml` 时自动遮掉，重载时从内存清零；QQ 邮箱、163 邮箱、飞书邮箱与 Gmail 需填写邮箱后台生成的客户端专用授权码）。 |
| `from`、`from_name` | 选填。`username` 为邮箱地址时 `from` 默认自动与其保持一致；`from_name` 默认显示为 `"SilkGate"`。 |
| `to` | `[]`。`1`–`16` 个收件人邮箱地址，例如 `["ops@example.com", "oncall@example.com"]`。 |

**`[[alerts.rules]]` · 按域名或接口路径自定义规则。** 最多可添加 `32` 条规则，为高价值接口（如 `/api/sms/*`、`/login*`）或特定子域名单独设阈值与通知渠道：
- `name`（规则名称，`1`–`80` 个字符）与 `enabled`（默认 `true`）。
- `signal`：监控信号，可选 `"api_abuse"`（429 + 动态签名拦截）、`"origin_5xx"`、`"blocked_403"`、`"rate_limit_429"`、`"dynamic_sig_403"` 或 `"challenge_spike"`。
- `host`（可选具体域名或 `"*.example.com"` 泛域名，不填匹配全部域名）与 `path`（可选路径或以 `*` 结尾的前缀，如 `"/api/sms/*"`，不填匹配全部路径）。
- `window_secs`（`60` 表示 1 分钟，`300` 表示 5 分钟）、`threshold`（触发次数，`1`–`1000000`）、可选 `cooldown_secs`（`60`–`86400` 秒）以及 `channels`（`"all"`、`"webhook"` 或 `"email"`）。

### `[[routes]]` · 路由的可选项

每条规则都要有 `pattern` 和 `level`。

只用于一个域名时，加上 `host = "chat.example.com"`。匹配子域名可以填 `"*.example.com"`。不写 `host` 就对所有域名生效。

`silent` 和 `checkbox` 可以用 `session_rpm` 限制每个会话每分钟命中这条规则的次数。范围是 1 到 10 万，不填就不限。`require_dynamic_sig` 默认是 `false`。`exempt` 规则不要加 `session_rpm` 和 `require_dynamic_sig`。
