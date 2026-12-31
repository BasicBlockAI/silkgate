import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { act, flush, globals, mount } from "./dom.mjs";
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

  it("renders a compact empty state when no traffic has been recorded yet", (context) => {
    const nowUnix = 1_780_005_600;
    const emptyRoot = mount(context, TrafficTrendsCard, {
      metrics: { ...metrics, trends: { now_unix: nowUnix, minutes_24h: [], hours_7d: [], sites: {} } },
      config,
      messages,
    });
    assert.ok(emptyRoot.find(".trends-empty"));
    assert.equal(emptyRoot.querySelector(".trends-svg"), null);
  });

  it("keeps timestamp-pinned bar selection across 1-minute window rollover", async (context) => {
    const nowUnix = 1_780_005_600;
    const targetTs = nowUnix - 120;
    const selections = [];
    const trendRoot = mount(context, TrafficTrendsCard, {
      metrics: {
        ...metrics,
        trends: {
          now_unix: nowUnix,
          minutes_24h: [
            { ts: targetTs, passed: 9, challenged: 1, blocked: 2, top_target: "/pinned-slot" },
            { ts: nowUnix - 60, passed: 3, challenged: 0, blocked: 0 },
          ],
          hours_7d: [],
          sites: {},
        },
      },
      config,
      messages,
      onInspectWindow: (sel) => selections.push(sel),
    });
    await act(() => trendRoot.button(messages.trends.range1h).click());
    const svg = trendRoot.find(".trends-svg");
    await act(() => svg.emit("keydown", { key: "ArrowLeft" }));
    assert.ok(trendRoot.textContent.includes("/pinned-slot"));

    // Roll window forward by 1 minute: selection MUST remain on `targetTs` (`/pinned-slot`), not shift!
    await trendRoot.update({
      metrics: {
        ...metrics,
        trends: {
          now_unix: nowUnix + 60,
          minutes_24h: [
            { ts: targetTs, passed: 9, challenged: 1, blocked: 2, top_target: "/pinned-slot" },
            { ts: nowUnix - 60, passed: 3, challenged: 0, blocked: 0 },
            { ts: nowUnix, passed: 7, challenged: 0, blocked: 1, top_target: "/newer-slot" },
          ],
          hours_7d: [],
          sites: {},
        },
      },
      config,
      messages,
      onInspectWindow: (sel) => selections.push(sel),
    });
    assert.ok(trendRoot.textContent.includes("/pinned-slot"));
    await act(() => svg.emit("keydown", { key: "Enter" }));
    assert.equal(selections.at(-1)?.from, targetTs);
  });

  it("exports immediate search text before debounce, surfaces truncation notices, and reloads on refreshNonce", async (context) => {
    const targetTs = 1_780_005_480;
    const fetchCalls = [];
    let exportParams = null;
    context.mock.method(adminApi, "fetchAuditLogs", async (_tok, params) => {
      fetchCalls.push(params);
      return {
        enabled: true,
        event_log: "file",
        scope: "security",
        detail: "forensic",
        file_path: "./data/events.jsonl",
        files_count: 1,
        total_disk_bytes: 2048,
        max_disk_bytes: 10485760,
        truncated: false,
        items: [
          {
            ts: targetTs,
            kind: "intercept",
            ip: "198.51.100.8",
            host: "sub.example.com",
            method: "GET",
            path: "/wp-login.php",
            status: 403,
            action: "deny_403",
          },
        ],
      };
    });
    context.mock.method(adminApi, "exportAuditLogs", async (_tok, _fmt, params) => {
      exportParams = params;
      return { content: '{"ts":1}\n', truncated: true, incomplete: true, count: 5000 };
    });
    context.mock.method(URL, "createObjectURL", () => "blob:trunc");

    const auditRoot = mount(context, AuditLogsPanel, {
      token: "",
      config,
      messages,
      refreshNonce: 0,
      onConfigureLogging() {},
      expired() {},
    });
    await flush();
    assert.ok(auditRoot.textContent.includes("in 1 file"));

    // Type search query and IMMEDIATELY click Export JSONL without waiting 180ms:
    const searchInput = auditRoot.find('input[type="search"]');
    await act(() => {
      searchInput.value = "req_live_immediate";
      searchInput.emit("input");
    });
    await act(() => auditRoot.button(messages.auditLogs.exportJsonl).click());
    await flush();
    assert.equal(exportParams?.q, "req_live_immediate");
    assert.ok(auditRoot.textContent.includes("5000"));
    assert.ok(auditRoot.textContent.includes("Damaged or unreadable archive files were skipped"));

    // Incrementing `refreshNonce` from header Refresh reloads disk audit results:
    const beforeCount = fetchCalls.length;
    await auditRoot.update({
      token: "",
      config,
      messages,
      refreshNonce: 1,
      onConfigureLogging() {},
      expired() {},
    });
    await flush();
    assert.equal(fetchCalls.length, beforeCount + 1);
  });

  it("re-attaches ResizeObserver when transitioning from empty state or empty domain to active chart", async (context) => {
    const nowUnix = 1_780_005_600;
    const observedEls = [];
    let disconnected = 0;
    const multiCfg = {
      ...config,
      sites: [
        { host: "active.example.com", target: "http://127.0.0.1:4001" },
        { host: "idle.example.com", target: "http://127.0.0.1:4002" },
      ],
    };

    // 1. Mount empty -> 0 observed elements:
    const root = mount(context, TrafficTrendsCard, {
      metrics: { ...metrics, trends: { now_unix: nowUnix, minutes_24h: [], hours_7d: [], sites: {} } },
      config: multiCfg,
      messages,
    });
    globals(context, {
      ResizeObserver: class MockResizeObserver {
        constructor(cb) {
          this.cb = cb;
        }
        observe(el) {
          Object.defineProperty(el, "clientWidth", { value: 340, configurable: true });
          observedEls.push(el);
          this.cb();
        }
        disconnect() {
          disconnected += 1;
        }
      },
    });
    assert.equal(observedEls.length, 0);

    // 2. Traffic arrives -> chart mounts, ResizeObserver attaches and sets mobile viewBox 340:
    const activeMetrics = {
      ...metrics,
      trends: {
        now_unix: nowUnix,
        minutes_24h: [{ ts: nowUnix - 60, passed: 15, challenged: 2, blocked: 1 }],
        hours_7d: [],
        sites: {
          "active.example.com": {
            minutes_24h: [{ ts: nowUnix - 60, passed: 15, challenged: 2, blocked: 1 }],
          },
        },
      },
    };
    await root.update({ metrics: activeMetrics, config: multiCfg, messages });
    assert.equal(observedEls.length, 1);
    assert.equal(root.find(".trends-svg").getAttribute("viewBox"), "0 0 340 172");

    // 3. Switch to empty domain `idle.example.com` -> disconnects observer; switch back -> re-observes!
    const domainSelect = root.find(".domain-filter");
    await act(() => {
      domainSelect.value = "idle.example.com";
      domainSelect.emit("change");
    });
    assert.equal(disconnected, 1);
    await act(() => {
      domainSelect.value = "active.example.com";
      domainSelect.emit("change");
    });
    assert.equal(observedEls.length, 2);
    assert.equal(root.find(".trends-svg").getAttribute("viewBox"), "0 0 340 172");
  });

  it("ignores out-of-order fetch responses, clears stale rows on filter error, and suppresses stale export banners", async (context) => {
    const pendingFetches = [];
    context.mock.method(adminApi, "fetchAuditLogs", (_tok, params) => {
      return new Promise((resolve, reject) => {
        pendingFetches.push({ params, resolve, reject });
      });
    });
    let resolveExport = null;
    context.mock.method(adminApi, "exportAuditLogs", () => {
      return new Promise((resolve) => {
        resolveExport = resolve;
      });
    });
    context.mock.method(URL, "createObjectURL", () => "blob:race");

    const multiCfg = {
      ...config,
      sites: [{ host: "*.example.com", target: "http://127.0.0.1:4000" }],
    };
    const root = mount(context, AuditLogsPanel, {
      token: "",
      config: multiCfg,
      messages,
      initialWindow: { from: 1000, to: 1060, host: "*.example.com" },
      onConfigureLogging() {},
      expired() {},
    });

    // Drill-down sends `site: "*.example.com"` (not literal `host`) so exact sites are not over-selected:
    assert.equal(pendingFetches.length, 1);
    assert.equal(pendingFetches[0].params.site, "*.example.com");

    // Trigger a second fetch (`action = "blocked"`) BEFORE the first fetch resolves (out-of-order):
    await act(() => root.button(messages.auditLogs.filterBlocked).click());
    assert.equal(pendingFetches.length, 2);

    // Resolve the SECOND fetch first, then resolve the stale FIRST fetch: stale row MUST be ignored!
    await act(async () => {
      pendingFetches[1].resolve({
        enabled: true,
        event_log: "file",
        scope: "all",
        detail: "standard",
        file_path: "./data/events.jsonl",
        files_count: 2,
        total_disk_bytes: 4096,
        max_disk_bytes: 0,
        truncated: false,
        incomplete: true,
        items: [{ ts: 1050, kind: "intercept", ip: "198.51.100.2", path: "/fresh-blocked", status: 403, action: "deny_403" }],
      });
      await flush();
    });
    await act(async () => {
      pendingFetches[0].resolve({
        enabled: true,
        event_log: "file",
        scope: "all",
        detail: "standard",
        file_path: "./data/events.jsonl",
        files_count: 2,
        total_disk_bytes: 4096,
        max_disk_bytes: 0,
        truncated: false,
        items: [{ ts: 1010, kind: "access", ip: "198.51.100.1", path: "/stale-all", status: 200, action: "pass_human" }],
      });
      await flush();
    });
    assert.ok(root.textContent.includes("/fresh-blocked"));
    assert.ok(!root.textContent.includes("/stale-all"));
    assert.ok(root.textContent.includes(messages.auditLogs.incompleteNotice));

    // Start an export, then switch filter (`action = "error"`) while export is still in-flight:
    await act(() => root.button(messages.auditLogs.exportCsv).click());
    await act(() => root.button(messages.auditLogs.filterError).click());
    assert.equal(pendingFetches.length, 3);

    // Resolve the earlier export with `truncated: true`, and FAIL the new filter refresh:
    // stale truncation banner must NOT appear, and stale `/fresh-blocked` row must be cleared!
    await act(async () => {
      resolveExport({ content: "ts\r\n", truncated: true, count: 5000 });
      pendingFetches[2].reject(new Error("log_scan_busy"));
      await flush();
    });
    assert.ok(!root.textContent.includes("/fresh-blocked"));
    assert.ok(root.textContent.includes("log_scan_busy"));
    assert.ok(!root.textContent.includes("5000"));
    assert.equal(root.button(messages.auditLogs.exportCsv).disabled, true);
  });

  it("expands companion Observe-mode intercept + access rows and duplicate same-second rows independently", async (context) => {
    context.mock.method(adminApi, "fetchAuditLogs", async () => ({
      enabled: true,
      event_log: "file",
      scope: "all",
      detail: "forensic",
      file_path: "./data/events.jsonl",
      files_count: 1,
      total_disk_bytes: 2048,
      max_disk_bytes: 0,
      truncated: false,
      incomplete: false,
      items: [
        {
          ts: 1780009000,
          kind: "access",
          request_id: "req_shared_observe_01",
          ip: "198.51.100.44",
          host: "app.example.com",
          method: "POST",
          path: "/v1/submit",
          status: 503,
          upstream_status: 503,
          action: "upstream_5xx",
          category: "ai_training",
          duration_ms: 84,
        },
        {
          ts: 1780009000,
          kind: "intercept",
          id: 91,
          request_id: "req_shared_observe_01",
          ip: "198.51.100.44",
          host: "app.example.com",
          method: "POST",
          path: "/v1/submit",
          status: 403,
          action: "observe_deny_403",
          category: "ai_training",
          reason: "bot_category_policy",
        },
        {
          ts: 1780009000,
          kind: "access",
          ip: "198.51.100.55",
          host: "app.example.com",
          method: "GET",
          path: "/health",
          status: 200,
          action: "pass_human",
        },
        {
          ts: 1780009000,
          kind: "access",
          ip: "198.51.100.66",
          host: "app.example.com",
          method: "GET",
          path: "/health",
          status: 200,
          action: "pass_human",
        },
      ],
    }));

    const root = mount(context, AuditLogsPanel, {
      token: "",
      config,
      messages,
      onConfigureLogging() {},
      expired() {},
    });
    await flush();

    const summaries = root.querySelectorAll(".audit-summary");
    assert.equal(summaries.length, 4);

    // Row 0 (`access` 503 + `upstream_5xx`): real HTTP 503 and upstream_5xx both stay red (`badge-err`):
    assert.ok(summaries[0].querySelector(".badge").className.includes("badge-err"));
    assert.ok(summaries[0].querySelector(".outcome").className.includes("badge-err"));
    // Row 1 (`intercept` 403 + `observe_deny_403`): hypothetical Observe-mode 403 uses `badge-accent` (never alarming red `badge-err`):
    assert.ok(summaries[1].querySelector(".badge").className.includes("badge-accent"));
    assert.ok(summaries[1].querySelector(".outcome").className.includes("badge-accent"));

    // Click row 0 (`access` 503 sharing `ts`, `request_id`, and `path` with row 1 `intercept`):
    // ONLY 1 forensic drawer must render!
    await act(() => summaries[0].click());
    let drawers = root.querySelectorAll(".forensics");
    assert.equal(drawers.length, 1);
    assert.ok(drawers[0].textContent.includes("84 ms"));

    // Click row 1 (`intercept` `observe_deny_403` with same `ts`, `request_id`, `path`):
    // switches cleanly to row 1's single forensic drawer!
    await act(() => summaries[1].click());
    drawers = root.querySelectorAll(".forensics");
    assert.equal(drawers.length, 1);
    assert.ok(!drawers[0].textContent.includes("84 ms"));

    // Click row 2 (one of two same-second `access` rows without `request_id` on `/health`):
    // ONLY row 2 (`198.51.100.55`) expands, NOT row 3 (`198.51.100.66`)!
    await act(() => summaries[2].click());
    drawers = root.querySelectorAll(".forensics");
    assert.equal(drawers.length, 1);
    assert.ok(drawers[0].textContent.includes("198.51.100.55"));
    assert.ok(!drawers[0].textContent.includes("198.51.100.66"));
  });
});
