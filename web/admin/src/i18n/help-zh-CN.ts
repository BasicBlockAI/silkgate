import type { AdminLocaleMessages } from "./types";

export const help = {
  diagnostics: {
    untrusted_private_proxy: {
      title: "访客 IP 都显示为代理地址",
      detail: "内网反向代理 {ip} 发送了 X-Forwarded-For，但该地址未列入 server.trusted_proxies，SilkGate 无法识别代理后的真实访客 IP。",
      remedy: "若 Nginx 与网关同机部署，建议使用 network_mode: host。也可将 {ip} 或可信的 Docker 网桥网段（CIDR）加入 silkgate.toml 的 server.trusted_proxies。",
    },
    untrusted_cdn: {
      title: "CDN 回源网段可能未加入信任列表",
      detail: "多数公网连接（如来自 {ip} 的连接）都带有 CF-Connecting-IP 或 X-Forwarded-For，可能有 CDN 回源网段未列入 server.trusted_proxies。",
      remedy: "请先添加 CDN 服务商公布的回源网段（CIDR），再使用「封禁 IP」，以免误封整个 CDN 边缘节点。",
    },
    missing_forwarded_proto: {
      title: "可信代理未转发 X-Forwarded-Proto",
      detail: "可信 HTTP 反向代理未转发此请求头，SilkGate 无法判断访客是否使用 HTTPS，也无法据此为通行 Cookie 设置 Secure 属性。",
      remedy: "添加以下指令并重载 Nginx。收到下一次 HTTPS 请求后，告警会自动解除。",
    },
    geoip_unloaded: {
      title: "离线 IP 归属库或 ASN 数据库尚未安装",
      detail: "下载 .mmdb 文件后即可查看主要来源网络和访客所在国家或地区，无需重启网关。",
      remedy: "若已开启云机房自动验证，来自云机房 ASN 的访问会自动从无感验证升级为点击验证。",
    },
  },
  overview: {
    zeroClick: "在已完成的浏览器验证中，无需点击就通过的占比。后台核验通常耗时不到 15 毫秒。首次验证完成前显示「—」。",
    exemptAssets: "默认免验的 .js、.css、图片、字体等静态资源，以及 /robots.txt 等标准路径和设为「直接放行」的路由，验证耗时均为 0 毫秒。",
    sessionIntegrity: "统计浏览器或 TLS 握手特征不符的凭证、验证失败和重放拦截。重放或篡改 X-Silkgate-Sig 的请求计入「接口拦截」。",
    cloudEscalated: "来自云机房 ASN 或指定国家/地区的访问中，自动从无感验证升级为点击验证的次数。访客点击确认即可继续访问，避免直接返回 403。",
  },
  routes: {
    tier: "默认推荐无感验证，后台核验通常不到 15 毫秒。\n点击验证要求访客确认一次，适合 /login*、结账等重要入口。\n直接放行（0 毫秒）仅用于服务端 Webhook、健康检查或原生 App 专用接口。",
    sessionRpm: "每条路由按加密凭证中的 session_id 单独计数。即使 200 位同事共用办公室 Wi-Fi，各自的会话额度也互不影响。超限后返回 HTTP 429，Retry-After 会提示多久后可以重试。",
    dynamicSig:
      "浏览器发起的同源或同信任域跨子域 fetch / XHR 须携带 sdk.js 生成的一次性 X-Silkgate-Sig（同时绑定目标域名与路径，2,048 请求滑动窗口防重放）。服务端 Webhook 回调请勿开启。",
  },
  allowPath: "「放行路径」会在「路由规则」顶部添加一条精确匹配该路径的「直接放行」规则，立即生效。",
  bots: {
    seoEngines: "Google、Bing、百度、Apple 等搜索爬虫，须通过 DNS 正反向核验（FCrDNS）才放行。",
    socialPreviews: "微信、飞书、Slack、Telegram、X 等应用抓取分享卡片时，受单网段每分钟配额限制。",
    aiSearch: "ChatGPT Search、Perplexity 等会引用网页来源的 AI 搜索服务，通过 FCrDNS 或官方公布的 IP 网段验明身份。",
    aiCoding: "Cursor、Claude-User 等按用户要求即时读取单页。即使设为「放行」，仍受单网段限频约束。",
    aiTraining: "GPTBot、ClaudeBot、Bytespider、CCBot 等会批量抓取训练语料。建议保持「拦截」，节省带宽。",
    spoofedBots: "自称搜索引擎或 AI 搜索爬虫，却未通过 DNS 或官方网段核验。强烈建议「拦截」。",
    autoSync: "后台定期拉取 AI 搜索服务公布的 CIDR 网段，校验掩码以防投毒，再缓存到本地。",
    emitContentSignals: "在源站未自行返回 Content-Signal 时，按当前搜索、AI 引用与 AI 训练策略自动附加零开销 Content-Signal 响应头（search、ai-input、ai-train）。",
  },
  advanced: {
    bypassToken: "仅向可信服务提供 X-Silkgate-Bypass 请求头。持有密钥的请求可跳过验证，请妥善保管。",
    loggingMode: "通过后台分片缓冲异步写入单行 JSON，不阻塞正常业务请求线程。",
    loggingScope: "默认仅记录验证、拦截与源站 5xx；有等保合规留存或全链路排查需求时，可切换为「记录全部访问请求」。",
    loggingDetail: "「全量取证」会额外记录 Request-ID、脱敏查询参数、Referer、TLS 指纹层级，以及不可逆的 12 位会话关联标签（不暴露原始 Cookie）。",
    loggingSize: "可设为 1–1024 MB；若由宿主机外部 logrotate 接管切割，可设为 0（切割后发送 SIGHUP 或 reload 即可重开文件）。",
    loggingMaxFiles: "除当前活跃的 .jsonl 文件外，额外保留 1–30 份历史轮转归档（.1 至 .N）。",
    loggingCompress: "轮转时在后台异步压缩为 .1.gz 至 .N.gz，通常可节省 80%–90% 磁盘空间。",
    loggingExcludeHealth: "开启后，健康检查与合法 X-Silkgate-Bypass 免验拨测在正常放行时不写入磁盘，避免刷屏。",
    loggingExcludeStatic: "在全量请求模式下跳过正常放行的图片、JS、CSS 与字体请求，让日志聚焦在页面与接口调用。",
    loggingRedactQuery: "落盘前自动将 URL 参数中的 token、key、secret、password、code、jwt、sig 等敏感值替换为 [REDACTED]。",
    loggingPropagateReqId: "自动复用可信代理传入的 X-Request-Id（无则自动生成），同时发给后端源站与客户端响应头，方便前后端日志一一对应。",
    loggingExcludePaths: "每行填一条不想写入正常放行日志的路径（如 /healthz、/metrics 或 /internal/*）。",
    escalateDatacenter: "云机房既有脚本，也有企业 VPN。让访客点一次确认，避免直接返回 403 误拦正常访问。",
    escalateAsns: "从总览的「来源网络」复制运营商编号（如 24940），要求该网络的访客点击确认。多个编号用英文逗号分隔。",
    denyAsns: "整个网络的访问都会收到 403。请谨慎使用，仅建议封禁确认没有正常访客的扫描机房。",
    targetCountries: "可点击常用地区预设、搜索中文/英文名称，或直接粘贴逗号分隔的两位代码（如 CN, HK, TW, SG）。",
    escalateCountries: "这些国家或地区的访客在无感路由上需点击确认；已通过无感验证的访客需再点击确认一次，原会话和限频计数保持不变。",
    denyCountries: "对这些国家或地区的访问直接返回 HTTP 403（免验密钥、IP 白名单及置顶「直接放行」路由除外）。",
    cookieTtl: "验证通过后，凭证在 60–604800 秒内有效，默认 4 小时。过期后，单页应用还有一段短暂的宽限期。",
    cookieDomain:
      "填入 example.com 可让 www.example.com 与 api.example.com 共享凭证，并自动开启跨子域 X-Silkgate-Sig 验签与 CORS 预检适配（前端无论是否携带跨域 Cookie 均生效）。留空则仅限当前主机名。",
    apiSigDomains:
      "可选的跨子域签名域名列表（多个域名用英文逗号分隔，如 example.com, second-brand.com）：既可用于只允许子域之间共用 sdk.js 接口签名而不共享网页通行 Cookie，也可用于同一网关托管多套主域名时补充验签范围。",
    verifyRpm: "限制同一网段（IPv4 /24 或 IPv6 /48）每分钟提交验证的次数。默认值 0 适合企业或高校共用出口。",
    socialRpm: "默认每个网段每分钟最多抓取 12 次，防止大量伪造的预览请求拖慢源站。",
    aiCodingRpm: "仅在「AI 助手与阅读器」设为「放行」时生效，默认每个网段每分钟最多抓取 10 次。",
    strictIp: "默认只核对浏览器和 TLS 特征，手机切换网络无需重新验证。仅建议在高敏感内网或固定网络开启。",
    exemptStaticAssets: "默认开启，仅对纯 /* 规则下的非导航静态子资源生效（反向代理模式仍会拦截伪装后缀的动态 HTML/JSON，而 ForwardAuth 旁路模式在源站响应前即放行该后缀）。付费图库、动态生成图片或使用动态后缀路由的应用请关闭此项，再单独放行 /assets/*。",
    exposeIdentityHeaders: "回源前先清除客户端传入的同名请求头，再按可用信息写入 X-Silkgate-Traffic-Class 及同前缀的 Session、Country 和 ASN。",
    allowIps: "跳过人机验证、爬虫规则和接口限频。适合自有监控探针、固定办公出口或合作伙伴服务器。",
    denyIps: "网关匹配后直接返回 403，请求不会到达源站。适合已确认的恶意来源。",
    contactEmail: "显示在点击验证卡片底部，方便遇到验证问题的访客联系你。留空则隐藏。",
    legalUrl: "在验证页脚提供隐私政策或法律声明，支持以 / 开头的站内路径或完整的 HTTP、HTTPS 链接。",
    legalLabel: "留空时按访客的浏览器语言自动显示链接文字，支持 10 种语言。",
    trustCloudflareIps:
      "内置 Cloudflare 官方公布的 IPv4 与 IPv6 回源网段，离线即可立即生效；开启爬虫网段自动同步后还会定期检查更新（/__silkgate/* 默认已带不缓存响应头）。",
    realIpHeader:
      "仅在物理连接或可信代理链路命中可信网段 / Cloudflare 网段时采信（如 CF-Connecting-IP、Ali-CDN-Real-IP、EO-Connecting-IP）；留空则按 X-Forwarded-For 从右向左回溯。",
    trustedProxies:
      "默认信任本机回环（127.0.0.1/32、::1/128）。使用跨容器 Docker 网桥或阿里云 / 腾讯云 CDN 时，请将网桥网段或 CDN 官方回源网段填入此处，以准确还原真实访客 IP 与国家归属。",
    acmeEnabled:
      "自动向 Let's Encrypt 申请 90 天证书并在到期前 30 天续期加载，免装 Certbot 且无需重启（仅开 443 端口也能签发）。",
    acmeDomains:
      "「域名和后端」中未单独配置手动 PEM 证书的具体公网域名会自动纳入申请；单站点部署或需额外补充域名时在此填写，多个域名用逗号分隔。",
    acmeEmail:
      "选填，用于接收 Let's Encrypt 的证书通知；留空也可正常按 RFC 8555 无邮箱模式注册签发。",
    httpRedirectBind:
      "用于响应 HTTP-01 证书校验，并将已配置域名的 http:// 请求 308 永久跳转到 https://。监听 443 时留空将自动尝试绑定 80 端口；若 80 端口不可用可填 off（仅开 443 也能靠 TLS-ALPN-01 签发证书）。",
    tlsManualFiles:
      "不使用自动签发或需要托管泛域名证书（*.example.com）时，可在此填写默认 PEM 证书链与私钥路径。",
    gearboxEnabled: "监测源站延迟和 5xx 比例，排除 SSE 和 WebSocket 长连接。仅在源站承压且新访客突增时临时要求点击确认，恢复后自动退回无感验证。",
    gearboxSensitivity: "灵敏度越高，越早介入保护源站。常规线上业务建议选「均衡」。",
  },
  thresholds: {
    relaxed: "新访客达到平时的 4 倍，且延迟达到基线的 5 倍或 5xx 占比达到 10%。",
    balanced: "新访客达到平时的 3 倍，且延迟达到基线的 3 倍或 5xx 占比达到 5%。",
    strict: "新访客达到平时的 2 倍，且延迟达到基线的 2 倍或 5xx 占比达到 2%。",
  },
  duration: { day: "{n} 天", hour: "{n} 小时", minute: "{n} 分", second: "{n} 秒" },
  verifyRpm: {
    unlimitedRecommended: "当前：不限制（推荐）",
    lowThresholdWarning: "阈值偏低（< 30），企业或高校共用出口的访客在高峰期可能被限频。",
  },
  toml: {
    title: "核心配置字段速查",
    sections: {
      "[server]": {
        "bind, target": '网关监听地址（如 "0.0.0.0:443" 或 "127.0.0.1:8080"）与默认后端源站 URL。',
        trust_cloudflare_ips: "设为 true 自动信任 Cloudflare 官方 IPv4/IPv6 回源网段，默认 false。",
        trusted_proxies: '允许传递真实访客 IP 的反向代理与 CDN 网段，默认 ["127.0.0.1/32", "::1/128"]。',
        real_ip_header: '可选的外层 CDN 真实访客 IP 请求头，如 "CF-Connecting-IP"、"Ali-CDN-Real-IP" 或 "EO-Connecting-IP"。',
      },
      "[tls]": {
        acme_enabled: "直连 443 模式下设为 true 自动申请并续期 Let's Encrypt 证书，默认 false。",
        acme_domains: '单站点申请证书的公网域名列表，如 ["example.com", "www.example.com"]；[[sites]] 中的具体公网域名会自动纳入。',
        "acme_email, http_redirect_bind": '可选联系邮箱，以及 HTTP 80 端口跳转监听地址（"0.0.0.0:80" 或 "off"）。',
        "cert_file, key_file": "可选的手动默认 PEM 证书链与私钥文件路径。",
      },
      "[security]": {
        bypass_token: "X-Silkgate-Bypass 请求头使用的免验密钥，须为 24–256 个可见 ASCII 字符，留空即停用。",
        protection_mode: '"enforce" 正式防护，"observe" 仅记录处理结果。',
        cookie_ttl_secs: "凭证有效期为 60–604800 秒，默认 14400 秒。",
        spa_grace_secs: "单页应用的凭证过期宽限期，单位为秒。",
        cookie_domain: '省略则仅限当前主机。填 "example.com" 可跨子域共享凭证并自动支持跨子域 sdk.js 验签。',
        auto_inject_sdk: "设为 true 时在反向代理模式与 silkgate-nginx 中自动向网页 <head> 注入 sdk.js，默认 false。",
        api_sig_domains: '可选的额外跨主域验签列表，如 ["api-other.com"]。',
        strict_ip_binding: "设为 true 绑定客户端网段，默认 false。",
        exempt_static_assets: "设为 false 时对 /* 下的静态图片与脚本也执行验证，默认 true。",
        verify_rate_limit_per_min: "单网段每分钟验证上限，0 为不限，最大 10000。",
        "allow_ips, deny_ips": '放行和封禁的 IP 或 CIDR 列表，如 ["192.0.2.0/24"]。',
      },
      "[logging]": {
        event_log: '默认 "off" 关闭；设为 "file" 写入本地轮转文件，"stdout" 输出到标准输出。',
        "scope, detail": 'scope 可选 "security"（默认）、"blocked" 或 "all"（全量访问日志）；detail 可选 "minimal"、"standard"（默认）或 "forensic"。',
        file: "本地日志文件路径，默认 ./data/events.jsonl（权限 0600）。",
        "max_file_size_mb, max_files, compress_rotated": "单文件上限 0–1024 MB（默认 10；0 表示外部 logrotate），保留 1–30 份备份（默认 5），默认开启后台 .gz 压缩。",
        "redact_sensitive_query, propagate_request_id": "自动脱敏 URL 敏感参数（默认 true），以及向源站透传 X-Request-Id 追踪头（默认 false）。",
        "exclude_health_checks, exclude_static_assets, exclude_paths": "在全量日志中按需过滤健康拨测、静态资源或指定路径模式。",
      },
      "[[sites]]": {
        host: '填写域名，例如 "blog.example.com" 或 "*.example.com"。不要附带协议、端口号或路径。',
        target: "填写后端地址，可以是 http:// 或 https:// 网址，也可以是本地套接字地址（如 unix:///run/app.sock）。",
        "cert_file, key_file": "由 SilkGate 提供 HTTPS 时，通过 SNI 选择站点证书。请同时填写 PEM 证书链和私钥的路径，或将两项都留空。",
      },
      "[[routes]]": {
        host: '要限定规则适用的域名，可填写 "chat.example.com" 或 "*.example.com"。省略此项时，规则对所有域名生效。',
        pattern: '首条匹配生效。将 "/login*" 放在 "/*" 之前。',
        level: '"silent" 无感验证，"checkbox" 点击验证，"exempt" 直接放行。直接放行时省略以下两项。',
        session_rpm: "单会话每分钟 1–100000 次，省略则不限。",
        require_dynamic_sig: "设为 true 要求校验 sdk.js 签名，默认 false。",
      },
      "[bots]": {
        "seo_engines, social_previews, ai_search, ai_coding, ai_training, spoofed_bots": '各类爬虫可分别设为 "allow" 放行、"challenge" 验证或 "deny" 拦截。',
        "social_preview_rpm, ai_coding_rpm": "单网段每分钟上限，社交预览默认 12 次，AI 阅读器默认 10 次。",
        auto_sync_official_feeds: "设为 true 在后台同步官方网段。",
        emit_content_signals: "设为 true 时按当前爬虫策略自动输出 Content-Signal 响应头，默认 false。",
        feed_refresh_secs: "同步间隔，默认 43200 秒。",
      },
      "[geoip]": {
        "asn_db_file, country_db_file": "本地 ASN 和国家或地区数据库的 .mmdb 文件路径。",
        "target_countries, non_target_action": '目标地区列表（如 ["CN", "HK"]）沿用现有路由和网络规则，配合 non_target_action 将其他国家设为 "escalate"（点击验证）、"deny"（403）或 "none"。',
        "escalate_countries, deny_countries": '按两位 ISO 代码单独指定点击验证或 403 封禁的国家列表，如 ["US", "DE"]。',
        escalate_datacenter_asn: "设为 true 时，云机房访客访问无感路由须点击确认。",
        "escalate_asns, deny_asns": "分别指定须点击验证和直接封禁的 ASN，填写数字列表，如 [24940]。",
      },
      "[challenge]": {
        contact_email: "可选的申诉联系邮箱。",
        legal_url: '站内路径（如 "/privacy"）或 HTTPS 链接。',
        legal_label: "省略时按浏览器语言显示链接文字。",
      },
      "[gearbox]": {
        enabled: "设为 true 开启自适应升档，默认 false。",
        sensitivity: '"relaxed" 宽松，"balanced" 均衡（默认），"strict" 灵敏。',
      },
    },
  },
} satisfies AdminLocaleMessages["help"];
