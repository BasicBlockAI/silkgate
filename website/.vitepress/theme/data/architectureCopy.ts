import type { SiteLocale } from "./landingCopy";

export type FeatureId = "wasm-vm" | "kinematics" | "crawlers-gearbox";

interface Chapter {
  id: FeatureId | "pass-and-api" | "engine" | "api-shield";
  label: string;
  title: string;
  summary: string;
  contrast: { old: [string, string]; silk: [string, string] };
  pills: [string, string, string];
}

const en = {
  eyebrow: "SilkGate · Architecture",
  heading: "How SilkGate handles a request",
  intro: "The proxy reads a snapshot of your rules for each request. The checks that follow depend on whether the request comes from a browser, an API client or a crawler.",
  chapters: "Architecture",
  sections: [
    {
      id: "engine", label: "Proxy", title: "Reload rules while a stream is open",
      summary: "New requests use the updated rules. Open streams keep their original snapshot.",
      contrast: {
        old: ["Process restart", "Can interrupt open connections"],
        silk: ["Rule reload", "SSE streams stay open"],
      },
      pills: ["ArcSwap", "SSE and WebSocket", "< 25 MiB idle"],
    },
    {
      id: "wasm-vm", label: "Browser check", title: "Check for browser automation",
      summary: "The goal is for at least 95% of visitors to pass before the card appears at 200 ms.",
      contrast: {
        old: ["Proof of work", "Browser solves a hash puzzle"],
        silk: ["SilkGate", "WASM compares browser environments"],
      },
      pills: ["WASM < 16 KiB", "HTML < 4 KiB", "Hourly opcode rotation"],
    },
    {
      id: "kinematics", label: "Checkbox", title: "When the browser check is inconclusive",
      summary: "Visitors can use a mouse, touchscreen, keyboard or screen reader.",
      contrast: {
        old: ["IP block", "Everyone sharing the address gets 403"],
        silk: ["Checkbox", "The visitor can confirm access"],
      },
      pills: ["Closed Shadow DOM", "Background computation", "WCAG keyboard controls"],
    },
    {
      id: "pass-and-api", label: "Cookies", title: "How cookies survive a network change",
      summary: "By default, a change of IP alone leaves the cookie valid.",
      contrast: {
        old: ["Subnet binding", "Changing subnets requires another check"],
        silk: ["TLS binding", "The browser’s handshake profile must match"],
      },
      pills: ["AES-256-GCM AEAD", "TLS ClientHello", "~200 ns checks"],
    },
    {
      id: "api-shield", label: "API requests", title: "Rate limits and replay checks",
      summary: "Each route can require signed requests and set a per-session limit.",
      contrast: {
        old: ["IP limit", "An office shares one quota"],
        silk: ["Session limit", "Only the session over quota gets 429"],
      },
      pills: ["session_rpm per session_id", "X-Silkgate-Sig", "~1.1 µs verification"],
    },
    {
      id: "crawlers-gearbox", label: "Crawlers and load", title: "Verify search crawlers by source IP",
      summary: "When enabled, load checks prompt new visitors if a traffic surge slows the origin.",
      contrast: {
        old: ["User-Agent", "Any client can claim to be Googlebot"],
        silk: ["Source IP", "Check DNS or published IP ranges"],
      },
      pills: ["FCrDNS", "CIDR", "Dual-EWMA"],
    },
  ] satisfies Chapter[],
  lab: "Try the playground", docs: "Read the security model",
  stack: [
    ["Rustls", "TLS 1.3 · ClientHello"],
    ["ArcSwap", "Read the current rules"],
    ["Cookie · ~200 ns", "API signature · ~1.1 µs"],
    ["Hyper 1.x", "SSE and WebSocket"],
  ],
  memory: {
    title: "ArcSwap rule snapshots", swap: "Reload rules", current: "New requests", existing: "Open SSE stream",
    version: "Rules v", streams: ["SSE events", "WebSocket upgrade (101)"], buffer: "The proxy forwards data as it arrives.",
    size: ["Idle memory < 25 MiB", "With country and ASN data < 60 MiB"], lookup: "Local .mmdb lookups",
  },
  pass: {
    title: "Stateless session cookie", binding: "AES-256-GCM · TLS ClientHello", layer: "Step",
    layers: [
      { name: "Key rotation", detail: "SilkGate derives a new key each hour. It checks cookies against the current and previous keys." },
      { name: "Client profile", detail: "SilkGate uses the browser’s TLS handshake when available. If the proxy can’t see it, it uses HTTP headers." },
      { name: "Verification level", detail: "When a visitor checks the box, SilkGate updates the verification level and keeps the same session_id and remaining quota." },
      { name: "Authentication tag", detail: "SilkGate checks the AES-256-GCM tag before using the session data. A modified cookie fails this check." },
    ],
    clients: ["Wi-Fi ↔ 5G", "Copy to curl"],
    results: ["✓ Same TLS profile · Cookie accepted", "✕ 403 · TLS profile mismatch"],
  },
  figures: {
    contexts: ["Main thread", "Worker"], integrity: "WASM", keyboard: "WCAG · Tab + Space/Enter",
    reach: "Time to select the checkbox", background: "Background computation", motionGate: "Checkbox timing",
    report: "Encrypted report", check: "< 16 KiB · < 15 ms", target: "SilkGate",
    controller: "Dual-EWMA",
    probe: "WASM probe", vm: "Compare execution environments", sealSource: "Sealed", seal: "report",
    motion: "Pointer path", uncertain: "Inconclusive", confirm: "Checkbox", verified: "Verified",
    pressure: "Origin response time", recent: "Last 10 s", baseline: "5 min baseline", surge: "Extra checks",
  },
  replay: {
    signing: "How the browser SDK signs an API request in WASM",
    heading: "Replay window for 2,048 requests", arrived: "Received", pending: "Pending",
    path: ["SDK · < 3 KiB", "Target URL & Query Seal", "X-Silkgate-Sig"], hint: "Select #48 twice to see how SilkGate handles a replay.",
    accepted: "✓ Accepted", duplicate: "✕ 403 · Sequence number already used", mismatch: "✕ 403 · Query does not match the signature",
    altered: "Change query", reset: "Reset", advance: "Advance by 2,048", stale: "✕ 403 · Outside the window",
  },
  matrix: ["Traffic", "Check or rule", "Default"],
  crawlers: [
    ["Search engines", "FCrDNS", "Allow"], ["Link previews", "Subnet limit", "Allow"],
    ["AI search", "FCrDNS / CIDR", "Allow"], ["AI readers and IDEs", "Reader policy", "Challenge"],
    ["AI training", "Training policy", "Deny"], ["Impostors", "Failed IP check", "Deny"],
  ],
};

export type ArchitectureCopy = Omit<typeof en, "sections"> & { sections: Chapter[] };
export const ARCHITECTURE_COPY: Record<SiteLocale, ArchitectureCopy> = {
  en,
  "zh-CN": {
    eyebrow: "SilkGate · 技术架构",
    heading: "SilkGate 如何处理请求",
    intro: "SilkGate 收到请求后，先读取当前的规则快照。下面以浏览器访问、API 调用和搜索引擎抓取为例，说明代理如何判断是否放行。",
    chapters: "技术架构",
    sections: [
      {
        id: "engine", label: "反向代理", title: "更新规则时，现有连接怎么办？",
        summary: "新请求使用新规则，已经建立的流式连接继续使用原来的规则快照。",
        contrast: {
          old: ["重启进程", "已有连接可能中断"],
          silk: ["重载规则", "SSE 连接不中断"],
        },
        pills: ["ArcSwap 无锁读取", "WebSocket", "空闲 < 25 MiB"],
      },
      {
        id: "wasm-vm", label: "浏览器检测", title: "检测浏览器是否受自动化工具控制",
        summary: "验证卡片延迟 200 ms 显示，目标是让至少 95% 的访客提前通过验证。",
        contrast: {
          old: ["工作量证明", "浏览器计算哈希"],
          silk: ["SilkGate", "比对浏览器运行环境"],
        },
        pills: ["探针 < 16 KiB", "HTML < 4 KiB", "每小时更换操作码"],
      },
      {
        id: "kinematics", label: "勾选确认", title: "无法判断时，请访客勾选确认",
        summary: "复选框支持鼠标、触屏、键盘和屏幕阅读器。",
        contrast: {
          old: ["封禁 IP", "共用该 IP 的访客都收到 403"],
          silk: ["勾选确认", "访客可以单独完成验证"],
        },
        pills: ["Shadow DOM", "后台计算", "WCAG 键盘操作"],
      },
      {
        id: "pass-and-api", label: "会话 Cookie", title: "切换网络后，Cookie 还有效吗？",
        summary: "默认情况下，换了 IP 地址也可以继续使用原来的 Cookie。",
        contrast: {
          old: ["绑定网段", "切换网段后需要重新验证"],
          silk: ["绑定 TLS 特征", "浏览器的握手特征需匹配"],
        },
        pills: ["AES-256-GCM", "ClientHello", "~200 ns 验证"],
      },
      {
        id: "api-shield", label: "API 请求", title: "按会话限流，拦截重放请求",
        summary: "每条路由都可以单独设置请求次数上限，也可以要求每次请求都带签名。",
        contrast: {
          old: ["按 IP 限流", "整个办公室共用一份额度"],
          silk: ["按会话限流", "只有超限的会话收到 429"],
        },
        pills: ["session_id", "session_rpm", "验签 ~1.1 µs"],
      },
      {
        id: "crawlers-gearbox", label: "爬虫与负载", title: "根据来源 IP 核实爬虫身份",
        summary: "可选的负载检测会在流量激增且源站变慢时，请新访客勾选确认。",
        contrast: {
          old: ["只看 User-Agent", "谁都能自称 Googlebot"],
          silk: ["检查来源 IP", "核对 DNS 记录或官方 IP 网段"],
        },
        pills: ["FCrDNS", "CIDR", "Dual-EWMA"],
      },
    ],
    lab: "在线实测", docs: "查看安全模型",
    stack: [
      ["Rustls", "TLS 1.3 · ClientHello"],
      ["ArcSwap", "读取当前规则"],
      ["Cookie · ~200 ns", "接口验签 · ~1.1 µs"],
      ["Hyper 1.x", "SSE 与 WebSocket"],
    ],
    memory: {
      title: "ArcSwap 规则快照", swap: "重载规则", current: "新请求", existing: "已有 SSE 连接",
      version: "规则 v", streams: ["SSE 事件", "WebSocket 升级（101）"], buffer: "代理收到数据后立即转发。",
      size: ["空闲时 < 25 MiB", "加载国家和 ASN 数据后 < 60 MiB"], lookup: "本地查询 .mmdb 文件",
    },
    pass: {
      title: "无状态会话 Cookie", binding: "AES-256-GCM · TLS ClientHello", layer: "步骤",
      layers: [
        { name: "密钥轮换", detail: "SilkGate 每小时派生一个新密钥。验证 Cookie 时，当前和上一小时的密钥都有效。" },
        { name: "客户端特征", detail: "SilkGate 优先使用浏览器的 TLS 握手特征。如果代理拿不到握手信息，就用 HTTP 请求头中的特征。" },
        { name: "验证级别", detail: "访客勾选确认后，SilkGate 会更新验证级别，原来的 session_id 和剩余请求额度保持不变。" },
        { name: "AEAD 认证标签", detail: "SilkGate 先校验 AES-256-GCM 认证标签，再读取会话信息。修改过的 Cookie 无法通过校验。" },
      ],
      clients: ["Wi-Fi ↔ 5G", "复制到 curl"],
      results: ["✓ TLS 特征一致，Cookie 仍有效", "✕ 403 · TLS 特征不符"],
    },
    figures: {
      contexts: ["主线程", "Worker"], integrity: "WASM", keyboard: "WCAG · Tab + 空格或回车",
      reach: "访客勾选所需时间", background: "后台计算时间", motionGate: "复选框验证耗时",
      report: "加密后的检测结果", check: "< 16 KiB · < 15 ms", target: "SilkGate",
      controller: "Dual-EWMA",
      probe: "WASM 探针", vm: "比对运行环境", sealSource: "加密", seal: "结果",
      motion: "鼠标轨迹", uncertain: "无法判断", confirm: "勾选确认", verified: "通过验证",
      pressure: "源站响应时间", recent: "最近 10 秒", baseline: "5 分钟基线", surge: "增加验证",
    },
    replay: {
      signing: "浏览器 SDK 在 WASM 中为 API 请求签名的过程",
      heading: "防重放窗口覆盖 2,048 个请求", arrived: "已收到", pending: "未收到",
      path: ["SDK · < 3 KiB", "请求目标与参数密封", "X-Silkgate-Sig"], hint: "连续点击两次 #48，查看同一请求再次到达时的处理结果。",
      accepted: "✓ 验签通过", duplicate: "✕ 403 · 请求序号已用过", mismatch: "✕ 403 · 查询参数与签名不符",
      altered: "修改查询参数", reset: "重置", advance: "窗口前移 2,048", stale: "✕ 403 · 请求序号超出窗口",
    },
    matrix: ["来源", "验证方式或规则", "默认操作"],
    crawlers: [
      ["搜索引擎", "FCrDNS", "放行"], ["链接预览", "按网段限流", "放行"],
      ["AI 搜索", "FCrDNS / CIDR", "放行"], ["AI 阅读器和编程助手", "阅读器规则", "验证"],
      ["AI 训练爬虫", "训练爬虫规则", "拦截"], ["假冒爬虫", "来源 IP 验证失败", "拦截"],
    ],
  },
};
