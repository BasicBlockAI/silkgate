import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";

describe("Web Admin funnel, path simulator, and inspector helpers (inspector-helpers.ts)", () => {
  const inspector = loadTsModule("../src/utils/inspector-helpers.ts");

  it("exports only diagnostic fields and resolves outcomes at the export timestamp", () => {
    const logging = { event_log: "file", file: "./audit.jsonl", max_file_size_mb: 15 };
    const diagnostics = {
      untrusted_private_proxy_hits: 1, untrusted_private_proxy_ip: "192.0.2.5",
      untrusted_cdn_hits: 0, untrusted_cdn_suspected: false, untrusted_cdn_sample_ip: null,
      missing_forwarded_proto_hits: 0, trusted_proxies: ["127.0.0.1"],
    };
    const geoip = { asn_db_loaded: true, country_db_loaded: false, escalate_datacenter_asn: true };
    const config = {
      proxy_bind: "127.0.0.1:8080", upstream_target: "http://127.0.0.1:9000",
      admin_entry_path: "/private-entry", admin_username: "sgadmin", auth_token: "private",
      security: { protection_mode: "observe", bypass_token_configured: true, bypass_token: "private" },
      expose_identity_headers: true, geoip: { ...geoip, deny_asns: [123] },
      logging: { ...logging, secret: "private" }, diagnostics: { ...diagnostics, secret: "private" },
    };
    const record = {
      id: 42, timestamp_unix: 1700000000, client_ip: "203.0.113.1", country: "US", asn: null,
      as_org: "", is_datacenter: false, method: "GET", path: "/docs", user_agent: "Example",
      category: "visitor", reason: "missing_cookie", action: "challenge_silent", verify_detail: "future_probe",
    };
    const payload = inspector.buildDiagnosticExportPayload(
      config, [{ ...record, password: "private" }], "challenged", "docs", 1700000013,
    );
    assert.deepEqual(payload, {
      exported_at: "2023-11-14T22:13:33.000Z", filter: "challenged", query: "docs", record_count: 1,
      gateway: {
        proxy_bind: config.proxy_bind, upstream_target: config.upstream_target, protection_mode: "observe",
        expose_identity_headers: true, bypass_token_configured: true, geoip, logging, diagnostics,
      },
      records: [{ ...record, effective_action: "abandoned_silent" }],
    });
    const minimal = inspector.buildDiagnosticExportPayload(
      { ...config, security: {}, logging: undefined, diagnostics: undefined },
      [{ ...record, verify_detail: undefined }], "all", "", 1700000001,
    );
    assert.equal(minimal.gateway.bypass_token_configured, false);
    assert.equal(minimal.gateway.diagnostics, null);
    assert.deepEqual(minimal.gateway.logging, { event_log: "off", file: "./data/events.jsonl", max_file_size_mb: 10 });
    assert.equal(minimal.records[0].verify_detail, null);
    assert.equal(minimal.records[0].effective_action, "challenge_silent");
  });

  it("redacts credentials embedded in otherwise exportable URLs, headers and search terms", () => {
    const config = {
      upstream_target: "https://user:private@origin.test", admin_entry_path: "/private-entry/",
      security: {}, geoip: {},
    };
    const record = {
      action: "deny_403", path: "/private-entry/docs?access_token=private&lang=en",
      user_agent: "Example Bearer private X-Silkgate-Bypass: custom#private",
    };
    const payload = inspector.buildDiagnosticExportPayload(config, [record], "all", "sg_byp_private");
    assert.ok(!JSON.stringify(payload).includes("private"));
    assert.ok(payload.records[0].path.endsWith("&lang=en"));
    assert.ok(payload.gateway.upstream_target.endsWith("@origin.test"));
  });

  it("simulates exact SilkGate path evaluation order including RFC handshakes and static assets", () => {
    const routes = [
      { pattern: "/api/webhook/*", level: "exempt" },
      { pattern: "/api/*", level: "silent", session_rpm: 30, require_dynamic_sig: true },
      { pattern: "/private-media/*", level: "checkbox" },
      { pattern: "/*", level: "silent" },
    ];

    // 1. Internal control endpoints:
    assert.deepEqual(inspector.simulatePathResolution("/__silkgate/verify", routes).kind, "internal");

    // 2. RFC wire-protocol handshakes:
    assert.equal(inspector.simulatePathResolution("/robots.txt", routes).kind, "rfc_protocol");
    assert.equal(
      inspector.simulatePathResolution("/.well-known/security.txt", routes).kind,
      "rfc_protocol",
    );
    assert.equal(
      inspector.simulatePathResolution("/.well-known/acme-challenge/Token_123-abc", routes).kind,
      "rfc_protocol",
    );
    assert.equal(
      inspector.simulatePathResolution("/repo.git/info/refs?service=git-upload-pack", routes).kind,
      "rfc_protocol",
    );

    // 3. Explicit first-match-wins route hits (supports full URLs & bare paths):
    const webhookHit = inspector.simulatePathResolution(
      "https://example.com/api/webhook/stripe?sig=1",
      routes,
    );
    assert.equal(webhookHit.kind, "route");
    assert.equal(webhookHit.routeIndex, 0);
    assert.equal(webhookHit.level, "exempt");

    const apiHit = inspector.simulatePathResolution("api/v1/chat?stream=true", routes);
    assert.equal(apiHit.kind, "route");
    assert.equal(apiHit.routeIndex, 1);
    assert.equal(apiHit.level, "silent");
    assert.equal(apiHit.matchedRule?.require_dynamic_sig, true);

    // 4. Static subresource extension exempted on catch-all `/*`, but honored on explicit `/private-media/*`:
    const publicAsset = inspector.simulatePathResolution("/assets/app.bbf12.js", routes);
    assert.equal(publicAsset.kind, "static_asset");
    assert.equal(publicAsset.level, "exempt");

    const privateAsset = inspector.simulatePathResolution("/private-media/chart.png", routes);
    assert.equal(privateAsset.kind, "route");
    assert.equal(privateAsset.routeIndex, 2);
    assert.equal(privateAsset.level, "checkbox");

    // 5. Servlet `;matrix` parameters, `%xx` escapes, and script `PATH_INFO` canonicalization:
    const matrixDotBypass = inspector.simulatePathResolution("/public/..;/private-media/chart.png", routes);
    assert.equal(matrixDotBypass.normalizedPath, "/private-media/chart.png");
    assert.equal(matrixDotBypass.kind, "route");
    assert.equal(matrixDotBypass.level, "checkbox");

    const matrixFakeJs = inspector.simulatePathResolution("/search;v=1.js", routes);
    assert.equal(matrixFakeJs.normalizedPath, "/search");
    assert.equal(matrixFakeJs.kind, "route");
    assert.equal(matrixFakeJs.level, "silent");

    const phpPathInfo = inspector.simulatePathResolution("/wp-login.php/logo.png", routes);
    assert.equal(phpPathInfo.kind, "route");
    assert.equal(phpPathInfo.level, "silent");

    const gitPathInfoSpoof = inspector.simulatePathResolution(
      "/wp-login.php/info/refs?service=git-upload-pack",
      routes,
    );
    assert.equal(gitPathInfoSpoof.kind, "route");
    assert.notEqual(gitPathInfoSpoof.kind, "rfc_protocol");

    const tripleEncodedHit = inspector.simulatePathResolution(
      "/%252570rivate-media/chart.png",
      routes,
    );
    assert.equal(tripleEncodedHit.normalizedPath, "/private-media/chart.png");
    assert.equal(tripleEncodedHit.level, "checkbox");

    // Source maps (.map) are never auto-exempted, and disabling `exemptStaticAssets` gates catch-all assets:
    const sourceMapHit = inspector.simulatePathResolution("/assets/app.js.map", routes);
    assert.equal(sourceMapHit.kind, "route");
    assert.equal(sourceMapHit.level, "silent");
    assert.equal(inspector.simulatePathResolution("/assets/app.js", routes, true).kind, "static_asset");
    const gatedStatic = inspector.simulatePathResolution("/assets/app.js", routes, false);
    assert.equal(gatedStatic.kind, "route");
    assert.equal(gatedStatic.level, "silent");

    // Catch-all `/*` with `session_rpm` or `require_dynamic_sig` MUST NOT show static assets as auto-exempt:
    const quotaCatchAll = [{ pattern: "/*", level: "silent", session_rpm: 60, require_dynamic_sig: false }];
    assert.equal(inspector.simulatePathResolution("/assets/app.js", quotaCatchAll, true).kind, "route");
    const sigCatchAll = [{ pattern: "/*", level: "silent", session_rpm: null, require_dynamic_sig: true }];
    assert.equal(inspector.simulatePathResolution("/assets/app.js", sigCatchAll, true).kind, "route");

    // Percent-encoded or matrix-suffixed well-known paths and encoded-control static paths match server raw-path guards:
    assert.equal(inspector.simulatePathResolution("/%72obots.txt", routes).kind, "route");
    assert.equal(inspector.simulatePathResolution("/robots.txt;v=1", routes).kind, "route");
    assert.equal(inspector.simulatePathResolution("/%5f_silkgate/verify", routes).kind, "route");
    assert.equal(inspector.simulatePathResolution("/wp-login.php%00.png", routes).kind, "route");

    // 6. Multi-domain host-scoped route matching (`chat.example.com/api/*` vs `*.sub.example.com/*`):
    const hostRoutes = [
      { host: "chat.example.com", pattern: "/api/*", level: "checkbox", session_rpm: 15 },
      { host: "*.docs.example.com", pattern: "/*", level: "exempt" },
      { pattern: "/*", level: "silent" },
    ];
    const chatHit = inspector.simulatePathResolution("chat.example.com/api/v1/chat", hostRoutes);
    assert.equal(chatHit.simulatedHost, "chat.example.com");
    assert.equal(chatHit.routeIndex, 0);
    assert.equal(chatHit.level, "checkbox");

    const blogFallback = inspector.simulatePathResolution("blog.example.com/api/v1/chat", hostRoutes);
    assert.equal(blogFallback.simulatedHost, "blog.example.com");
    assert.equal(blogFallback.routeIndex, 2);
    assert.equal(blogFallback.level, "silent");

    const docsWildcard = inspector.simulatePathResolution("https://api.docs.example.com:8443/guide", hostRoutes);
    assert.equal(docsWildcard.simulatedHost, "api.docs.example.com");
    assert.equal(docsWildcard.routeIndex, 1);
    assert.equal(docsWildcard.level, "exempt");

    // RFC protocol handshakes and static subresources remain exempt even on strict host-scoped domains:
    const rfcOnChat = inspector.simulatePathResolution("chat.example.com/robots.txt", hostRoutes);
    assert.equal(rfcOnChat.kind, "rfc_protocol");
    assert.equal(rfcOnChat.simulatedHost, "chat.example.com");
    assert.equal(rfcOnChat.level, "exempt");

    const staticOnChat = inspector.simulatePathResolution("chat.example.com/assets/app.woff2", hostRoutes);
    assert.equal(staticOnChat.kind, "static_asset");
    assert.equal(staticOnChat.level, "exempt");

    // 7. Virtual-host backend preview matches exact > longest wildcard > default fallback:
    const sites = [
      { host: "*.example.com", target: "http://127.0.0.1:4001" },
      { host: "*.dev.example.com", target: "http://127.0.0.1:4002" },
      { host: "api.dev.example.com", target: "http://127.0.0.1:4003", has_custom_tls: true },
    ];
    assert.deepEqual(
      inspector.resolveSimulatedBackend("api.dev.example.com", sites, "http://127.0.0.1:3000"),
      {
        target: "http://127.0.0.1:4003",
        matchedSiteHost: "api.dev.example.com",
        hasCustomTls: true,
        isDefaultFallback: false,
      },
    );
    assert.equal(
      inspector.resolveSimulatedBackend("pr-9.dev.example.com", sites, "http://127.0.0.1:3000")?.target,
      "http://127.0.0.1:4002",
    );
    assert.deepEqual(
      inspector.resolveSimulatedBackend("other.org", sites, "http://127.0.0.1:3000"),
      {
        target: "http://127.0.0.1:3000",
        matchedSiteHost: null,
        hasCustomTls: false,
        isDefaultFallback: true,
      },
    );
  });

  it("aggregates overview funnel KPIs and filters live intercept records accurately", () => {
    const summary = inspector.summarizeOverviewFunnel({
      human_passed_total: 900,
      exempt_passed_total: 100,
      silent_challenges_issued: 200,
      checkbox_challenges_issued: 15,
      silent_challenges_solved: 190,
      checkbox_challenges_solved: 10,
      challenges_escalated: 5,
      datacenter_escalations_total: 12,
      challenges_rejected: 3,
      cookie_exports_blocked: 4,
      replays_or_pools_blocked: 2,
      dynamic_sigs_blocked: 7,
      session_rate_limited_total: 5,
      upstream_errors_total: 0,
      recent_60s_passed: 80,
      recent_60s_intercepted: 20,
      verified_seo: { allowed: 50, challenged: 0, denied: 0 },
      social_preview: { allowed: 10, challenged: 0, denied: 0 },
      ai_search: { allowed: 12, challenged: 0, denied: 0 },
      ai_coding: { allowed: 0, challenged: 4, denied: 1 },
      ai_training: { allowed: 0, challenged: 0, denied: 30 },
      spoofed_seo: { allowed: 0, challenged: 0, denied: 9 },
      top_routes: [],
      top_asns: [],
      gearbox: {
        enabled: false,
        active_gear: "normal",
        origin_stress_pct: 0,
        baseline_latency_ms: 0,
        fast_latency_ms: 0,
        fast_error_rate_bps: 0,
        auto_escalations_total: 0,
      },
    });
    assert.equal(summary.recent60sPassPct, 80);
    assert.equal(summary.recent60sInterceptPct, 20);
    assert.equal(summary.humanAndExemptTotal, 1000);
    assert.equal(summary.zeroClickRatePct, 95);
    assert.equal(summary.botDeniedTotal, 40);
    assert.equal(summary.apiShieldTotal, 12);
    assert.equal(summary.sessionIntegrityTotal, 9);
    assert.equal(summary.threatsMitigatedTotal, 61);

    const sampleRecords = [
      {
        id: 1,
        timestamp_unix: 1700000001,
        client_ip: "203.0.113.5",
        asn: 24940,
        as_org: "Hetzner Online",
        country: "DE",
        is_datacenter: true,
        method: "GET",
        path: "/docs",
        user_agent: "GPTBot/1.2",
        category: "ai_training",
        reason: "bot_category_policy",
        action: "deny_403",
      },
      {
        id: 2,
        timestamp_unix: 1700000002,
        client_ip: "198.51.100.9",
        asn: 14061,
        as_org: "DigitalOcean",
        country: "US",
        is_datacenter: false,
        method: "POST",
        path: "/api/v1/chat",
        user_agent: "python-requests/2.32",
        category: "api_shield",
        reason: "missing_dynamic_sig",
        action: "sig_403_json",
      },
      {
        id: 3,
        timestamp_unix: 1700000003,
        client_ip: "192.0.2.44",
        asn: null,
        as_org: "",
        country: "JP",
        is_datacenter: false,
        method: "GET",
        path: "/docs",
        user_agent: "Mozilla/5.0",
        category: "visitor",
        reason: "missing_cookie",
        action: "observe_silent",
      },
    ];

    const counts = inspector.countInterceptFilterGroups(sampleRecords);
    assert.deepEqual(counts, {
      all: 3,
      blocked: 1,
      challenged: 0,
      api_shield: 1,
      observed: 1,
    });
    assert.equal(inspector.filterInterceptRecords(sampleRecords, "api_shield", "").length, 1);
    assert.equal(inspector.filterInterceptRecords(sampleRecords, "all", "AS24940").length, 1);
    assert.equal(inspector.filterInterceptRecords(sampleRecords, "all", "python-requests").length, 1);

    // Copy-paste round-trip for `host + path` and full `https://host/path` URLs:
    const vhostRecords = [
      { ...sampleRecords[1], host: "chat.example.com", path: "/api/v1/chat" },
      { ...sampleRecords[0], host: "blog.example.com", path: "/api/v1/chat" },
    ];
    for (const pasted of [
      "chat.example.com/api/v1/chat",
      "POST chat.example.com/api/v1/chat",
      "https://chat.example.com/api/v1/chat",
    ]) {
      const matched = inspector.filterInterceptRecords(vhostRecords, "all", pasted);
      assert.equal(matched.length, 1, pasted);
      assert.equal(matched[0].host, "chat.example.com");
    }
  });

  it("searches probe diagnoses by localized text and raw code, including unknown codes", () => {
    const { LOCALES } = loadTsModule("../src/i18n/index.ts");
    const records = [
      "cdp_devtools_attached", "kinematics_dead_center_or_linear", "software_webgl_gpu",
      "automation_webdriver", "future_probe", null, undefined,
    ].map((verify_detail, id) => ({
      id, verify_detail, action: "failed_challenge", category: "visitor", reason: "missing_cookie",
    }));
    for (const [locale, query, expected] of [
      ["en", " F12 ", 0],
      ["zh-CN", "cdp_devtools_attached", 0],
      ["zh-CN", "瞬移", 1],
      ["en", "swiftshader", 2],
      ["zh-CN", "WebDriver", 3],
      ["en", "FUTURE_PROBE", 4],
    ]) {
      const matches = inspector.filterInterceptRecords(records, "challenged", query, (row) =>
        inspector.interceptSearchText(row, LOCALES[locale], 1700000000),
      );
      assert.deepEqual(matches, [records[expected]], query);
    }
  });

  it("resolves 4-state challenge verification outcomes and badge tones across pending, passed, failed, and TTL-abandoned windows", () => {
    const nowUnix = 1_765_000_200;

    // 1. Active pending window (<= 12s Silent, <= 122s Checkbox) -> warn:
    assert.equal(
      inspector.resolveEffectiveInterceptAction("challenge_silent", nowUnix - 8, nowUnix),
      "challenge_silent",
    );
    assert.equal(inspector.resolveInterceptBadgeTone("challenge_silent"), "warn");
    assert.equal(
      inspector.resolveEffectiveInterceptAction("challenge_checkbox", nowUnix - 120, nowUnix),
      "challenge_checkbox",
    );
    assert.equal(inspector.resolveInterceptBadgeTone("challenge_checkbox"), "warn");

    // 2. Expired without submission (> 12s Silent, > 122s Checkbox) -> abandoned_* -> neutral:
    assert.equal(
      inspector.resolveEffectiveInterceptAction("challenge_silent", nowUnix - 13, nowUnix),
      "abandoned_silent",
    );
    assert.equal(inspector.resolveInterceptBadgeTone("abandoned_silent"), "neutral");
    assert.equal(
      inspector.resolveEffectiveInterceptAction("challenge_checkbox", nowUnix - 123, nowUnix),
      "abandoned_checkbox",
    );
    assert.equal(inspector.resolveInterceptBadgeTone("abandoned_checkbox"), "neutral");

    // 3. In-place correlated passes and failures remain immutable regardless of age:
    assert.equal(
      inspector.resolveEffectiveInterceptAction("passed_silent", nowUnix - 3600, nowUnix),
      "passed_silent",
    );
    assert.equal(
      inspector.resolveEffectiveInterceptAction("passed_checkbox", nowUnix - 3600, nowUnix),
      "passed_checkbox",
    );
    assert.equal(
      inspector.resolveEffectiveInterceptAction("failed_challenge", nowUnix - 3600, nowUnix),
      "failed_challenge",
    );
    assert.equal(inspector.resolveInterceptBadgeTone("passed_silent"), "ok");
    assert.equal(inspector.resolveInterceptBadgeTone("passed_checkbox"), "ok");
    assert.equal(inspector.resolveInterceptBadgeTone("failed_challenge"), "err");
    assert.equal(inspector.resolveInterceptBadgeTone("deny_403"), "err");
    assert.equal(inspector.resolveInterceptBadgeTone("sig_403_json"), "err");
    assert.equal(inspector.resolveInterceptBadgeTone("rate_limit_429"), "err");
    assert.equal(inspector.resolveInterceptBadgeTone("api_403_json"), "warn");
    assert.equal(inspector.resolveInterceptBadgeTone("observe_checkbox"), "accent");
    assert.equal(inspector.classifyInterceptFilterGroup("sig_403_json"), "api_shield");
    assert.equal(inspector.classifyInterceptFilterGroup("rate_limit_429"), "api_shield");
    assert.equal(inspector.classifyInterceptFilterGroup("api_403_json"), "challenged");
    assert.equal(inspector.simulatePathResolution("/assets/app.js", [], false).level, "silent");
    assert.equal(inspector.simulatePathResolution("/assets/app.js", [], true).level, "exempt");

    // 4. All 4 challenge verification outcomes remain under the "challenged" filter tab:
    for (const action of [
      "challenge_silent",
      "challenge_checkbox",
      "passed_silent",
      "passed_checkbox",
      "failed_challenge",
      "abandoned_silent",
      "abandoned_checkbox",
    ]) {
      assert.equal(inspector.classifyInterceptFilterGroup(action), "challenged");
    }
  });
});
