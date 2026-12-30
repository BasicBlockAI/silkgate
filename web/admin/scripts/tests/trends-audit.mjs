import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { act, flush, mount } from "./dom.mjs";
import { config, LOCALES, messages, metrics } from "./fixtures.mjs";
import { loadTsModule } from "./loader.mjs";

const { buildTrendSeries, collectTrendDomains, formatByteSize } = loadTsModule(
  "../src/utils/trend-helpers.ts",
);
const { TrafficTrendsCard } = loadTsModule("../src/components/TrafficTrendsCard.tsx");
const { AuditLogsPanel } = loadTsModule("../src/components/AuditLogsPanel.tsx");
const { adminApi } = loadTsModule("../src/api/client.ts");

describe("24h / 7d trend aggregation helpers (trend-helpers.ts)", () => {
  const nowUnix = 1_780_005_600; // exact hour boundary (494446 * 3600)
  const trends = {
    now_unix: nowUnix,
    minutes_24h: [
      {
        ts: nowUnix - 120,
        passed: 18,
        challenged: 2,
        blocked: 1,
        upstream_errors: 0,
        top_target: "a.example.com/home",
        top_source: "visitor · US",
      },
      {
        ts: nowUnix - 60,
        passed: 12,
        challenged: 4,
        blocked: 9,
        upstream_errors: 2,
        top_target: "b.example.com/api/chat",
        top_source: "ai_training · DE AS24940",
      },
    ],
    hours_7d: [
      { ts: nowUnix - 3600, passed: 240, challenged: 15, blocked: 30, upstream_errors: 3 },
    ],
    sites: {
      "b.example.com": {
        minutes_24h: [
          {
            ts: nowUnix - 60,
            passed: 5,
            challenged: 4,
            blocked: 9,
            upstream_errors: 2,
            top_target: "/api/chat",
            top_source: "ai_training · DE AS24940",
          },
        ],
      },
    },
  };

  it("fills zero gaps across 1h, 6h, 24h, and 7d ranges while keeping heaviest spike target", () => {
    const oneHour = buildTrendSeries(trends, "1h");
    assert.equal(oneHour.bars.length, 60);
    assert.equal(oneHour.passedTotal, 30);
    assert.equal(oneHour.challengedTotal, 6);
    assert.equal(oneHour.blockedTotal, 10);
    assert.equal(oneHour.upstreamErrorsTotal, 2);

    // 24h aggregates adjacent 1m points into 15m buckets and picks b.example.com/api/chat (weight 13 > 3):
    const day = buildTrendSeries(trends, "24h");
    assert.equal(day.bars.length, 96);
    const nonEmptyDayBar = day.bars.find((bar) => bar.total > 0);
    assert.ok(nonEmptyDayBar);
    assert.equal(nonEmptyDayBar.total, 46);
    assert.equal(nonEmptyDayBar.topTarget, "b.example.com/api/chat");
    assert.equal(nonEmptyDayBar.topSource, "ai_training · DE AS24940");

    // Per-site filtering isolates b.example.com:
    const siteB = buildTrendSeries(trends, "1h", "b.example.com");
    assert.equal(siteB.passedTotal, 5);
    assert.equal(siteB.blockedTotal, 9);

    const sevenDay = buildTrendSeries(trends, "7d");
    assert.equal(sevenDay.bars.length, 84);
    assert.equal(sevenDay.passedTotal, 240);
  });

  it("collects configured and active site domains and formats byte sizes cleanly", () => {
    const domains = collectTrendDomains(trends, [
      { host: "a.example.com", target: "http://127.0.0.1:3001" },
    ]);
    assert.deepEqual(domains, ["a.example.com", "b.example.com"]);
    assert.equal(formatByteSize(512), "512 B");
    assert.equal(formatByteSize(2048), "2.0 KB");
    assert.equal(formatByteSize(5 * 1024 * 1024), "5.0 MB");
  });
});

describe("TrafficTrendsCard & AuditLogsPanel UI flows", () => {
  it("switches ranges/domains on TrafficTrendsCard and drills down into the clicked bar window", async (context) => {
    const selections = [];
    const nowUnix = 1_780_005_600;
    const trendMetrics = {
      ...metrics,
      trends: {
        now_unix: nowUnix,
        minutes_24h: [
          {
            ts: nowUnix - 60,
            passed: 40,
            challenged: 5,
            blocked: 12,
            upstream_errors: 1,
            top_target: "shop.example.com/checkout",
            top_source: "ai_training · DE AS24940",
          },
        ],
        sites: {
          "shop.example.com": {
            minutes_24h: [{ ts: nowUnix - 60, passed: 22, challenged: 2, blocked: 8 }],
          },
        },
      },
    };
    const multiCfg = {
      ...config,
      sites: [{ host: "shop.example.com", target: "http://127.0.0.1:4000" }],
    };

    const root = mount(context, TrafficTrendsCard, {
      metrics: trendMetrics,
      config: multiCfg,
      messages,
      onInspectWindow: (sel) => selections.push(sel),
    });

    assert.ok(root.textContent.includes("shop.example.com/checkout"));
    await act(() => root.button(messages.trends.range1h).click());
    const domainSelect = root.find(".domain-filter");
    await act(() => {
      domainSelect.value = "shop.example.com";
      domainSelect.emit("change");
    });
    await act(() => root.button(messages.trends.inspectWindowButton).click());
    assert.equal(selections.length, 1);
    assert.equal(selections[0].host, "shop.example.com");
    assert.equal(selections[0].from, nowUnix - 60);
    assert.equal(selections[0].to, nowUnix - 1);
  });

  it("prompts to configure logging when off, and explores/traces/exports forensic rows when active", async (context) => {
    let jumpedToConfig = 0;
    let calls = [];
    context.mock.method(adminApi, "fetchAuditLogs", async (_tok, params) => {
      calls.push(params);
      return {
        enabled: false,
        event_log: "off",
        scope: "security",
        detail: "standard",
        file_path: "./data/events.jsonl",
        files_count: 0,
        total_disk_bytes: 0,
        max_disk_bytes: 0,
        truncated: false,
        items: [],
      };
    });

    const root = mount(context, AuditLogsPanel, {
      token: "",
      config,
      messages: LOCALES["zh-CN"],
      onConfigureLogging: () => {
        jumpedToConfig += 1;
      },
      expired() {},
    });
    await flush();
    assert.ok(root.textContent.includes(LOCALES["zh-CN"].auditLogs.disabledTitle));
    await act(() => root.button(LOCALES["zh-CN"].auditLogs.configureButton).click());
    assert.equal(jumpedToConfig, 1);

    // Now return forensic rows and verify session-tag trace + CSV export:
    calls = [];
    context.mock.method(adminApi, "fetchAuditLogs", async (_tok, params) => {
      calls.push(params);
      return {
        enabled: true,
        event_log: "file",
        scope: "all",
        detail: "forensic",
        file_path: "./data/events.jsonl",
        files_count: 3,
        total_disk_bytes: 1_572_864,
        max_disk_bytes: 62_914_560,
        truncated: false,
        items: [
          {
            ts: 1_780_003_540,
            kind: "access",
            request_id: "req_abc123456789",
            ip: "203.0.113.55",
            country: "SG",
            asn: 13335,
            as_org: "Cloudflare",
            host: "shop.example.com",
            method: "POST",
            path: "/checkout",
            query: "token=[REDACTED]&step=pay",
            status: 200,
            upstream_status: 200,
            upstream_target: "http://127.0.0.1:4000",
            action: "pass_human",
            category: "human",
            duration_ms: 14,
            upstream_ms: 11,
            bytes_in: 128,
            bytes_out: 4096,
            proto: "HTTP/2.0",
            tls_tier: "tier1",
            session_tag: "a1b2c3d4e5f6",
            ua: "Mozilla/5.0",
          },
        ],
      };
    });
    let exportedBlob = null;
    context.mock.method(adminApi, "exportAuditLogs", async (_tok, fmt) =>
      fmt === "csv" ? "\uFEFFts,kind\r\n1780003540,access\r\n" : '{"ts":1780003540}\n',
    );
    context.mock.method(URL, "createObjectURL", (blob) => {
      exportedBlob = blob;
      return "blob:audit";
    });

    await root.update({
      token: "",
      config,
      messages,
      initialWindow: { from: 1_780_003_500, to: 1_780_003_599, host: "shop.example.com" },
      onConfigureLogging() {},
      expired() {},
    });
    await flush();
    assert.ok(root.textContent.includes("/checkout"));

    // Expand forensic row, inspect redacted query & session_tag, and click "Trace session":
    await act(() => root.find(".audit-summary").click());
    assert.ok(root.find(".forensics").textContent.includes("token=[REDACTED]&step=pay"));
    assert.ok(root.find(".forensics").textContent.includes("req_abc123456789"));
    await act(() => root.button(messages.auditLogs.traceSession).click());
    assert.equal(root.find('input[type="search"]').value, "a1b2c3d4e5f6");

    // Export CSV:
    await act(() => root.button(messages.auditLogs.exportCsv).click());
    await flush();
    assert.ok(exportedBlob);
    const csvText = await exportedBlob.text();
    assert.ok(csvText.includes("1780003540,access"));
  });
});
