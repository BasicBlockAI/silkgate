import type { SiteLocale } from "./landingCopy";

type Tone = "ok" | "warn" | "err";
type Verdict = [Tone, string];
type ComparisonRow = [string, Verdict, Verdict, Verdict, Verdict];
interface Comparison {
  eyebrow: string;
  title: string;
  note: string;
  columns: [string, string, string, string, string];
  metrics: { title: string; bars: [string, string, string, number, Tone][] }[];
  rows: ComparisonRow[];
  ratings: Record<Tone, string>;
}

export const COMPARISON: Record<SiteLocale, Comparison> = {
  en: {
    eyebrow: "Comparison",
    title: "Browser checks, rate limits and resource use",
    note: "These are example configurations and estimates. Results vary by device, traffic and rules. The browser check measures WASM execution only, excluding network time.",
    ratings: { ok: "Benefit", warn: "Trade-off", err: "Limitation" },
    metrics: [
      { title: "Time spent on the first check", bars: [
        ["SilkGate", "< 15 ms", "The verification card appears after 200 ms if needed.", 1.5, "ok"],
        ["Proof of work", "1,000–3,000 ms", "The browser solves a hash puzzle.", 65, "warn"],
        ["Image CAPTCHA", "4,000–8,000 ms", "The visitor selects matching images.", 100, "err"],
      ] },
      { title: "Session checks per second per core", bars: [
        ["SilkGate", "~10 million", "Estimated from ~100 ns per cookie check in memory.", 100, "ok"],
        ["Remote session store", "~20–50k", "Each lookup includes a network round trip.", 3, "warn"],
      ] },
      { title: "Idle memory use", bars: [
        ["SilkGate", "< 20 MiB", "< 50 MiB with country and ASN data.", 4, "ok"],
        ["Multi-service WAF", "1,024–4,096 MiB", "Includes the containers and database.", 100, "err"],
      ] },
    ],
    columns: ["Feature", "Proof of work", "WAF with IP limits", "Cloud proxy with CAPTCHA", "SilkGate"],
    rows: [
      ["First visit", ["err", "1–3 s of hashing"], ["warn", "Request must match access rules"], ["err", "May require a puzzle"], ["ok", "WASM check < 15 ms"]],
      ["Shared IP", ["warn", "Each browser solves a puzzle"], ["err", "One shared limit can trigger 429s"], ["warn", "IP reputation can trigger a 403"], ["ok", "Per-session limits"]],
      ["API replay", ["warn", "Proof alone allows replays"], ["err", "IP limits allow replays"], ["warn", "Requires separate API rules"], ["ok", "Optional 2,048-request replay window"]],
      ["Search and AI crawlers", ["warn", "Crawlers may need exemptions"], ["err", "User-Agent alone can be forged"], ["warn", "Depends on provider rules"], ["ok", "FCrDNS or IP ranges"]],
      ["Browser checks", ["warn", "Fixed puzzle format"], ["warn", "Rules inspect request headers"], ["warn", "Provider supplies the challenge"], ["ok", "Probe opcodes change hourly"]],
      ["Request processing", ["ok", "Quick proof check"], ["warn", "Evaluate matching rules"], ["warn", "Extra network hop"], ["ok", "Local cookie checks, SSE streaming"]],
      ["Deployment", ["warn", "Local proxy"], ["err", "Several services to maintain"], ["warn", "Traffic passes through the provider"], ["ok", "Single ~10 MiB binary, local TLS"]],
    ],
  },
  "zh-CN": {
    eyebrow: "方案对比",
    title: "浏览器验证、请求限流与资源占用",
    note: "图表以常见配置为例，数值仅供参考。实际结果取决于设备、流量和规则。浏览器检测只计 WASM 执行时间，不含网络往返。",
    ratings: { ok: "优点", warn: "取舍", err: "局限" },
    metrics: [
      { title: "首次验证耗时", bars: [
        ["SilkGate", "< 15 ms", "如果验证仍在进行，200 ms 后显示验证卡片。", 1.5, "ok"],
        ["工作量证明", "1,000–3,000 ms", "浏览器计算哈希。", 65, "warn"],
        ["图片验证码", "4,000–8,000 ms", "访客按提示选择图片。", 100, "err"],
      ] },
      { title: "单核每秒验证会话的次数", bars: [
        ["SilkGate", "约 1,000 万次", "按内存中每次验证 Cookie 的耗时（~100 ns）估算。", 100, "ok"],
        ["远程会话存储", "约 2–5 万次", "每次查询都要等待一次网络往返。", 3, "warn"],
      ] },
      { title: "空闲时的内存占用", bars: [
        ["SilkGate", "< 20 MiB", "加载国家和 ASN 数据后 < 50 MiB。", 4, "ok"],
        ["多服务 WAF", "1,024–4,096 MiB", "包括各个容器和数据库的内存占用。", 100, "err"],
      ] },
    ],
    columns: ["对比项", "工作量证明", "按 IP 限流的 WAF", "云代理与验证码", "SilkGate"],
    rows: [
      ["首次访问", ["err", "哈希计算耗时 1–3 秒"], ["warn", "请求需符合访问规则"], ["err", "可能需要填写验证码"], ["ok", "WASM 检测 < 15 ms"]],
      ["共用 IP", ["warn", "每个浏览器都要计算哈希"], ["err", "共用额度，超限返回 429"], ["warn", "IP 信誉可能触发 403"], ["ok", "每个会话单独限流"]],
      ["API 重放", ["warn", "仅做工作量证明仍可重放"], ["err", "仅按 IP 限流仍可重放"], ["warn", "需另设接口规则"], ["ok", "可选防重放窗口（2,048 次）"]],
      ["搜索引擎和 AI 爬虫", ["warn", "可能要为爬虫配置免验"], ["err", "仅看爬虫名称容易误判"], ["warn", "取决于服务商的规则"], ["ok", "FCrDNS 或 IP 网段"]],
      ["浏览器检测", ["warn", "计算题格式固定"], ["warn", "按规则检查请求头"], ["warn", "由服务商提供验证方式"], ["ok", "探针指令编码每小时更新"]],
      ["请求处理", ["ok", "验证计算结果较快"], ["warn", "逐条匹配规则"], ["warn", "多一次网络转发"], ["ok", "本地验证，支持 SSE 流式转发"]],
      ["部署方式", ["warn", "本地代理"], ["err", "需维护多个服务"], ["warn", "流量经过服务商"], ["ok", "单文件 ~10 MiB"]],
    ],
  },
};
