import { COMPARISON } from "./defenseCopy";

export type SiteLocale = "en" | "zh-CN";
export type ScenarioId = "browser" | "scraper" | "cookie" | "api";

interface Scenario {
  id: ScenarioId;
  label: string;
  name: string;
  request: string;
  stages: [string, string][];
  status: "200" | "403";
  result: string;
  detail: string;
  measure: string;
  cost: string;
}

export function siteLinks(locale: SiteLocale) {
  const base = locale === "zh-CN" ? "/zh" : "";
  return {
    architecture: base + "/architecture",
    playground: base + "/playground",
    docs: base + "/docs/",
    console: base + "/#live-console",
  };
}

function embeddedAssets(probe: string, challenge: string, sdk: string, admin: string) {
  return [
    { label: probe, kib: 16, size: "< 16 KiB", icon: "speed" },
    { label: challenge, kib: 4, size: "< 4 KiB", icon: "check" },
    { label: sdk, kib: 3, size: "< 3 KiB", icon: "api" },
    { label: admin, kib: 140, size: "< 140 KiB", icon: "browser" },
  ] as const;
}

const en = {
  eyebrow: "SilkGate · Rust reverse proxy",
  heroHeading: "Bot filtering",
  heroAccent: "for sites and APIs",
  heroSub: "SilkGate checks browsers for automation and verifies search crawlers. You can set per-session rate limits and require signed requests on individual API routes.",
  ctaPlayground: "Try the playground",
  ctaArchitecture: "Architecture",
  ctaConsole: "View the web console",
  pipeline: "Request trace",
  scenarios: "Choose a request",
  timings: "Example",
  outcome: "Decision",
  flows: [
    {
      id: "browser", label: "Visitor", name: "First visit in a browser", request: "GET /",
      stages: [["Browser", "First visit"], ["SilkGate", "Browser check"], ["Origin", "Page served"]],
      status: "200", result: "Allowed", detail: "The browser passed the check automatically.",
      measure: "WASM execution", cost: "< 15 ms",
    },
    {
      id: "scraper", label: "Fake crawler", name: "Scraper posing as a search crawler", request: "GET /articles",
      stages: [["Crawler", "Googlebot?"], ["SilkGate", "DNS mismatch"], ["Origin", "No request"]],
      status: "403", result: "Blocked", detail: "The crawler’s IP failed the DNS check.",
      measure: "Origin requests", cost: "0",
    },
    {
      id: "cookie", label: "Copied cookie", name: "Browser cookie copied to curl", request: "GET /api/me",
      stages: [["curl", "Copied cookie"], ["SilkGate", "TLS mismatch"], ["API", "No request"]],
      status: "403", result: "Rejected", detail: "The TLS handshake didn’t match the browser’s.",
      measure: "Cookie check", cost: "~100 ns",
    },
    {
      id: "api", label: "API call", name: "Signed API request", request: "POST /api/chat",
      stages: [["Browser", "Signed call"], ["SilkGate", "Cookie ~100 ns"], ["API", "One call"]],
      status: "200", result: "Allowed", detail: "SilkGate accepted the signature. A replay would fail.",
      measure: "Replay check", cost: "~150 ns",
    },
  ] satisfies Scenario[],
  stats: [
    { num: "< 15 ms", label: "Browser check", note: "WASM execution, excluding network time" },
    { num: "~100 ns", label: "Cookie check", note: "In memory, no database lookup" },
    { num: "~10 MiB", label: "Static Rust binary", note: "TLS, automatic HTTPS, WASM, SDK and console" },
    { num: "< 20 MiB", label: "Idle memory", note: "< 50 MiB with country and ASN data" },
  ],
  featuresHeading: "What's in the binary",
  engine: {
    title: "CPU time per cookie check",
    summary: "At about 100 ns per cookie, one core could run roughly 10 million checks per second.",
    rates: "Cookie checks per second", core: "of one CPU core", duration: "CPU time per second",
    note: "Estimate for cookie checks alone. Proxying requests takes additional CPU time.",
    milliseconds: "~{value} ms",
  },
  timing: {
    title: "The first browser check",
    summary: "SilkGate delays the verification card by 200 ms. The goal is for at least 95% of visitors to pass before it appears.",
    rows: [["WASM execution", "< 15 ms"], ["One frame at 60 Hz", "16.7 ms"], ["Card appears", "200 ms"]],
  },
  network: {
    title: "Rate limits on a shared IP",
    summary: "Each session has its own quota. One person can hit the limit while everyone else in the office keeps working.",
    office: "1 office IP", quotas: "200 sessions", roam: "Wi-Fi ↔ 5G", mobile: "Same session",
    mismatch: "curl · TLS mismatch", blocked: "403 · Rejected",
  },
  kernel: {
    title: "One ~10 MiB static binary",
    summary: "The proxy streams responses as they arrive. The browser check, API signing SDK and web console are built in.",
    streaming: "SSE streaming and WebSocket upgrades",
  },
  assets: embeddedAssets("WASM probe", "Verification page", "API signing SDK", "Web console"),
  gzipNote: "Page, SDK and console sizes are gzip-compressed.",
  comparison: COMPARISON.en,
  docsLabel: "Documentation",
  copyright: "© 2026 SilkGate",
};

export type LandingLocaleCopy = typeof en;
export const LANDING_COPY: Record<SiteLocale, LandingLocaleCopy> = {
  en,
  "zh-CN": {
    eyebrow: "SilkGate · Rust 反向代理",
    heroHeading: "给网站和 API",
    heroAccent: "加上防爬规则",
    heroSub: "自动检测浏览器环境，核实搜索爬虫身份。可为指定接口开启请求签名，按会话限流。",
    ctaPlayground: "在线实测",
    ctaArchitecture: "技术架构",
    ctaConsole: "查看 Web 控制台",
    pipeline: "请求流程",
    scenarios: "选择请求示例",
    timings: "示例",
    outcome: "处理结果",
    flows: [
      {
        id: "browser", label: "首次访问", name: "浏览器首次访问", request: "GET /",
        stages: [["浏览器", "首次访问"], ["SilkGate", "检测浏览器"], ["源站", "返回页面"]],
        status: "200", result: "放行", detail: "浏览器自动通过验证，访客无需点击。",
        measure: "WASM 执行耗时", cost: "< 15 ms",
      },
      {
        id: "scraper", label: "假冒爬虫", name: "爬虫冒充 Googlebot", request: "GET /articles",
        stages: [["爬虫", "自称 Googlebot"], ["SilkGate", "DNS 验证失败"], ["源站", "未收到请求"]],
        status: "403", result: "拦截", detail: "爬虫的 IP 地址未通过 DNS 验证。",
        measure: "回源请求数", cost: "0",
      },
      {
        id: "cookie", label: "复制 Cookie", name: "将浏览器 Cookie 复制到 curl", request: "GET /api/me",
        stages: [["curl", "复制 Cookie"], ["SilkGate", "TLS 特征不符"], ["接口", "未收到请求"]],
        status: "403", result: "拒绝", detail: "curl 的 TLS 握手特征与浏览器不符。",
        measure: "Cookie 验证耗时", cost: "~100 ns",
      },
      {
        id: "api", label: "接口签名", name: "带签名的 API 请求", request: "POST /api/chat",
        stages: [["浏览器", "签名请求"], ["SilkGate", "~100 ns 验证 Cookie"], ["接口", "收到一次请求"]],
        status: "200", result: "放行", detail: "签名验证通过，再次使用同一签名会被拒绝。",
        measure: "防重放检查耗时", cost: "~150 ns",
      },
    ],
    stats: [
      { num: "< 15 ms", label: "浏览器检测", note: "仅计 WASM 执行时间，不含网络往返" },
      { num: "~100 ns", label: "Cookie 验证", note: "在内存中完成，无需查询数据库" },
      { num: "~10 MiB", label: "Rust 静态二进制文件", note: "内置 HTTPS 自动证书、WASM、SDK 和控制台" },
      { num: "< 20 MiB", label: "空闲内存占用", note: "加载国家和 ASN 数据后 < 50 MiB" },
    ],
    featuresHeading: "一个可执行文件里有什么",
    engine: {
      title: "验证 Cookie 需要多少 CPU 时间",
      summary: "按每次验证约 100 纳秒估算，单核每秒可验证约 1,000 万次。",
      rates: "每秒验证次数", core: "单核 CPU 占用", duration: "每秒占用的 CPU 时间",
      note: "仅估算验证 Cookie 的开销，不含请求转发。",
      milliseconds: "~{value} ms",
    },
    timing: {
      title: "浏览器首次访问时的验证",
      summary: "验证卡片延迟 200 毫秒显示，目标是让至少 95% 的访客在此之前自动通过验证。",
      rows: [["WASM 执行", "< 15 ms"], ["60 Hz 屏幕刷新一帧", "16.7 ms"], ["显示验证卡片", "200 ms"]],
    },
    network: {
      title: "共用一个 IP，按会话分别限流",
      summary: "每个会话都有独立的请求额度。即使有人用完了自己的额度，同事仍能正常访问。",
      office: "1 个出口 IP", quotas: "200 个会话", roam: "Wi-Fi ↔ 5G", mobile: "保留原会话",
      mismatch: "curl · TLS 特征不符", blocked: "403 · 拒绝",
    },
    kernel: {
      title: "单个约 10 MiB 的可执行文件",
      summary: "代理实时转发流式响应，内置浏览器检测、接口签名 SDK 和 Web 控制台。",
      streaming: "SSE 流式转发与 WebSocket 升级",
    },
    assets: embeddedAssets("WASM 探针", "验证页面", "接口签名 SDK", "Web 控制台"),
    gzipNote: "验证页面、SDK 和控制台按 gzip 压缩后计算。",
    comparison: COMPARISON["zh-CN"],
    docsLabel: "使用文档",
    copyright: "© 2026 SilkGate",
  },
};

export const NAVIGATION_COPY = {
  en: { en: "English", zh: "Simplified Chinese", main: "Main navigation", mobile: "Mobile navigation", extra: "More options" },
  "zh-CN": { en: "英文", zh: "简体中文", main: "主导航", mobile: "移动导航", extra: "更多选项" },
} satisfies Record<SiteLocale, Record<"en" | "zh" | "main" | "mobile" | "extra", string>>;
