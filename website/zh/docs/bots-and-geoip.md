# 搜索收录、IP 归属和网站过载

刚写完一篇博客，你希望搜索引擎能收录，也不希望训练爬虫一晚上把全站抓一遍。这两件事可以分开设置。套了 CDN 的站点，先确认[后台看到的是访客真实 IP](/zh/docs/modes#cdn)。

## 写着 Googlebot 就真是谷歌吗？

请求里的 `User-Agent` 是对方自己填的名字。SilkGate 会从 IP 反查域名，核对域名是否属于对应的搜索引擎，再查这个域名能否解析回原来的 IP。这个来回核对的过程叫 **FCrDNS**。也可以对照已核实的 IP 网段来确认身份。

下面是初始配置在正式防护下对受保护路径的处理方式。观察模式只记录预判结果。

| 谁在访问 | 默认怎么处理 |
| --- | --- |
| 已核实的谷歌 Googlebot、必应 Bingbot、百度 Baiduspider | `seo_engines = "allow"`，可以读取公开网页用于收录。 |
| 已核实的 AI 搜索，如 OAI-SearchBot | `ai_search = "allow"`，允许读取网页用于回答问题。 |
| 微信、Slack 等链接预览 | `social_previews = "allow"`，每个网段每分钟 12 次。 |
| AI 阅读器、编程助手 | `ai_coding = "challenge"`，要求验证。改成放行后每个网段每分钟 10 次。 |
| 识别出的训练爬虫，如 GPTBot 和 ClaudeBot | `ai_training = "deny"`，返回 `403`。 |
| 自称搜索爬虫，但身份核实失败 | `spoofed_bots = "deny"`，返回 `403`。如果怀疑是真爬虫，先检查 DNS 和代理设置。 |

### 什么时候需要同步官方网段

如果搜索服务经常更换 IP，或有些地址反查不到域名，可以在已有的 `[bots]` 里开启自动同步。下面每 12 小时更新一次。

```toml
[bots]
auto_sync_official_feeds = true
feed_refresh_secs = 43200
```

在**防护策略**里还可以扫描自己网站的 `/robots.txt`、站点地图和 `/llms.txt`。先看建议，只放行确实愿意公开的文件。若后端没有发送 `Content-Signal`，也可以开启 `emit_content_signals = true`，把你的抓取偏好写进这个响应头。

## 下载一次 IP 归属库，之后在本机查询

1. 打开**流量总览**，点顶部的**一键下载 IP 归属库**。服务器下载时需要能通过 HTTPS 访问外网，不用注册账号或填写 API Key。
2. SilkGate 校验并加载两个 `.mmdb` 文件。一个查国家或地区，另一个查这段 IP 属于哪个网络。网络的编号叫 **ASN**。
3. 访问一个页面，查看新日志。之后查询都在本机完成。没有下载时网站也能运行，只是缺少相应的归属信息。

### 按国家或地区设验证规则

主要面向特定地区的网站，可在控制台**防护策略 → 国家与地区策略**里选择预设（也可以在 `silkgate.toml` 的 `[geoip]` 里配置）：

```toml
[geoip]
target_countries = ["CN", "HK", "MO", "TW"]
non_target_action = "escalate"
deny_countries = []
```

- **`non_target_action = "escalate"`（推荐）**：`target_countries` 里的地区沿用现有路由与网络规则；其他国家在无感路由上改为勾选验证（出国或使用异地网络的访客点一下就能进），已核实的爬虫仍按 `[bots]` 规则处理。
- **为单个国家设规则**：`escalate_countries` 和 `deny_countries` 填两位 ISO 国家代码（如 `"US"`、`"DE"`，英国填 `"GB"`），优先级高于 `non_target_action`，也可在**流量总览 → 来源国家**列表里切换。
- **未知公网 IP 与内网地址**：未加载国家数据库，或访客使用内网、回环、CGNAT 地址时，国家规则不改变原有验证方式。已加载国家库且启用 `target_countries` 地区规则时，查不到归属的公网 IP 会在 `silent` 路由上改为勾选验证，不会仅因归属未知而返回 `403`。
- **不会受影响的请求**：排在前面的 `exempt` 回调路径（如支付 Webhook）、`allow_ips`、`X-Silkgate-Bypass`、Let's Encrypt 证书验证路径以及控制台本身都会在国家规则之前处理。国家封禁（`deny_countries` 和 `non_target_action = "deny"`）在爬虫识别之前执行，除列入 `escalate_countries` 的国家外，被封禁地区的浏览器和搜索引擎节点都会收到 `403`。

### 云机房 ASN

同学开着 VPN 来看博客，出口地址可能正好在云机房。装好 ASN 库且保留 `escalate_datacenter_asn = true` 时，单凭这一点，只会让新访客从无感验证改为**点一下确认**。若手动把编号加进 `deny_asns`，整个网络都可能收到 `403`，要先弄清楚谁在共用它。

## 什么时候值得开启过载保护

访问量不大时，实验功能 `[gearbox]` 保持关闭即可。要是每逢新访客集中涌入，后端就明显变慢或出现 `5xx` 错误，可以先试均衡档。

```toml
[gearbox]
enabled = true
sensitivity = "balanced"
```

SilkGate 会把最近的响应时间和错误率与平时比较，跳过流式聊天和 WebSocket 长连接。只有**后端吃紧，同时新访客激增**，才会临时请走 `silent` 路由的新访客点一下。原来的凭证继续有效，后端稳定后自动恢复无感验证。
