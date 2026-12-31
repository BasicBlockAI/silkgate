import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";

describe("Web Admin pure policy helpers (policy-helpers.ts)", () => {
  const helpers = loadTsModule("../src/utils/policy-helpers.ts");

  it("generates alphanumeric bypass tokens and accepts only 24–256 visible ASCII characters", () => {
    const bytes = Uint8Array.from({ length: 36 }, (_, index) => index);
    const generated = helpers.generateBypassToken(bytes);
    assert.equal(helpers.generateBypassToken(bytes), generated);
    assert.match(generated, /^sg_byp_[A-Za-z0-9]{36}$/);
    assert.match(helpers.generateBypassToken(), /^sg_byp_[A-Za-z0-9]{36}$/);
    for (const valid of [generated, "!".repeat(24), "~".repeat(256)]) {
      assert.ok(helpers.isValidBypassToken(valid));
    }
    const badCharacters = [" ", "\t", "\n", "é", "\x7f"].map((char) => "a".repeat(24) + char + "b");
    for (const invalid of ["", "a".repeat(23), "a".repeat(257), ...badCharacters]) {
      assert.equal(helpers.isValidBypassToken(invalid), false);
    }
  });

  it("formats live cookie lifetimes in both locales without zero-valued units", () => {
    const englishLabels = loadTsModule("../src/i18n/en.ts").enMessages.help.duration;
    const chineseLabels = loadTsModule("../src/i18n/zh-CN.ts").zhCnMessages.help.duration;
    for (const [seconds, english, chinese] of [
      [60, "= 1m", "= 1 分"],
      [90, "= 1m 30s", "= 1 分 30 秒"],
      [3600, "= 1h", "= 1 小时"],
      [14400, "= 4h", "= 4 小时"],
      [86400, "= 1d", "= 1 天"],
      [90001, "= 1d 1h 1s", "= 1 天 1 小时 1 秒"],
      [604800, "= 7d", "= 7 天"],
    ]) {
      assert.equal(helpers.formatDurationHint(seconds, englishLabels), english);
      assert.equal(helpers.formatDurationHint(seconds, chineseLabels), chinese);
    }
    for (const invalid of [NaN, Infinity, -1, 0, 1.5]) {
      assert.equal(helpers.formatDurationHint(invalid, englishLabels), "");
    }
  });

  it("distinguishes unlimited verification from low subnet caps and incomplete inputs", () => {
    assert.deepEqual(helpers.evaluateVerifyRpmNotice(0), { tone: "ok", key: "unlimitedRecommended" });
    for (const rpm of [1, 29]) {
      assert.deepEqual(helpers.evaluateVerifyRpmNotice(rpm), { tone: "warn", key: "lowThresholdWarning" });
    }
    for (const rpm of [30, 10000, NaN, -1]) {
      assert.equal(helpers.evaluateVerifyRpmNotice(rpm), null);
    }
  });

  it("parses valid ASN CSV inputs and deduplicates entries", () => {
    assert.deepEqual(helpers.parseAsnCsvInput(""), []);
    assert.deepEqual(helpers.parseAsnCsvInput("   "), []);
    assert.deepEqual(
      helpers.parseAsnCsvInput("24940, AS14061, as16509, 24940, "),
      [24940, 14061, 16509],
    );
    assert.deepEqual(helpers.parseAsnCsvInput("4294967295"), [4294967295]);
  });

  it("rejects zero, negative, non-numeric, and overflowing ASN inputs", () => {
    assert.equal(helpers.parseAsnCsvInput("0"), null);
    assert.equal(helpers.parseAsnCsvInput("AS0"), null);
    assert.equal(helpers.parseAsnCsvInput("-42"), null);
    assert.equal(helpers.parseAsnCsvInput("24940, invalid"), null);
    assert.equal(helpers.parseAsnCsvInput("4294967296"), null);
    assert.equal(helpers.parseAsnCsvInput("12.5"), null);
  });

  it("splits IP/CIDR CSV lists, detects loopback, and matches normalized deny lists", () => {
    assert.deepEqual(helpers.splitIpCsvInput(" 203.0.113.10 , , 198.51.100.0/24 "), [
      "203.0.113.10",
      "198.51.100.0/24",
    ]);
    assert.equal(helpers.isLoopbackIp("127.0.0.1"), true);
    assert.equal(helpers.isLoopbackIp("127.0.88.5"), true);
    assert.equal(helpers.isLoopbackIp("::1"), true);
    assert.equal(helpers.isLoopbackIp("203.0.113.10"), false);

    const denyList = ["192.0.2.88/32", "2001:db8::5/128", "198.51.100.9"];
    assert.equal(helpers.isIpInDenyList("192.0.2.88", denyList), true);
    assert.equal(helpers.isIpInDenyList("2001:db8::5", denyList), true);
    assert.equal(helpers.isIpInDenyList("198.51.100.9", denyList), true);
    assert.equal(helpers.isIpInDenyList("203.0.113.1", denyList), false);
  });

  it("formats offline MMDB country and ASN tags cleanly", () => {
    assert.equal(
      helpers.formatInterceptNetworkTag({
        country: "DE",
        asn: 24940,
        as_org: "Hetzner Online GmbH",
      }),
      "DE · AS24940 Hetzner Online GmbH",
    );
    assert.equal(
      helpers.formatInterceptNetworkTag({ country: "US", asn: null, as_org: null }),
      "US",
    );
    assert.equal(
      helpers.formatInterceptNetworkTag({ country: "", asn: 16509, as_org: "" }),
      "AS16509",
    );
    assert.equal(helpers.formatInterceptNetworkTag({}), "-");
  });

  it("applies and detects 1-click crawler & AI attitude presets while preserving rate caps", () => {
    const baseBots = {
      seo_engines: "allow",
      social_previews: "allow",
      social_preview_rpm: 18,
      ai_search: "allow",
      ai_coding: "challenge",
      ai_coding_rpm: 7,
      ai_training: "deny",
      spoofed_bots: "deny",
      auto_sync_official_feeds: true,
    };
    assert.equal(helpers.detectActiveBotPreset(baseBots), "ai_referral");

    const seoOnly = helpers.applyBotPreset(baseBots, "seo_only");
    assert.equal(helpers.detectActiveBotPreset(seoOnly), "seo_only");
    assert.equal(seoOnly.ai_search, "deny");
    assert.equal(seoOnly.social_preview_rpm, 18);
    assert.equal(seoOnly.ai_coding_rpm, 7);
    assert.equal(seoOnly.auto_sync_official_feeds, true);

    const humanOnly = helpers.applyBotPreset(seoOnly, "human_only");
    assert.equal(helpers.detectActiveBotPreset(humanOnly), "human_only");
    assert.equal(humanOnly.seo_engines, "deny");

    const customMix = { ...baseBots, ai_training: "challenge" };
    assert.equal(helpers.detectActiveBotPreset(customMix), "custom");
  });

  it("orders 1-click route templates safely for first-match-wins specificity and detects dynamic sig", () => {
    const initialRoutes = [{ pattern: "/*", level: "silent" }];
    assert.equal(helpers.hasAnyDynamicSigRoute(initialRoutes), false);

    // Clicking API Shield first, then Webhook & App Exempt must still place exempt routes ABOVE /api/*
    const withApi = helpers.upsertQuickRouteTemplate(initialRoutes, "api_shield");
    assert.equal(helpers.hasAnyDynamicSigRoute(withApi), true);
    const withWebhookAfter = helpers.upsertQuickRouteTemplate(withApi, "webhook_exempt");
    const withAppAfter = helpers.upsertQuickRouteTemplate(withWebhookAfter, "app_exempt");
    const withFeedAfter = helpers.upsertQuickRouteTemplate(withAppAfter, "feed_exempt");
    assert.deepEqual(
      withFeedAfter.map((route) => route.pattern),
      ["/rss.xml", "/api/mobile/*", "/api/webhook/*", "/api/*", "/*"],
    );
    assert.equal(helpers.isPathExemptByFirstMatch("/rss.xml", withFeedAfter), true);
    assert.equal(helpers.isPathExemptByFirstMatch("/api/mobile/v1/profile", withFeedAfter), true);

    // Reverse click order must produce the exact same safe specificity order without duplicates
    const withWebhookFirst = helpers.upsertQuickRouteTemplate(initialRoutes, "webhook_exempt");
    const withApiSecond = helpers.upsertQuickRouteTemplate(withWebhookFirst, "api_shield");
    const deduplicated = helpers.upsertQuickRouteTemplate(withApiSecond, "api_shield");
    assert.deepEqual(
      deduplicated.map((route) => route.pattern),
      ["/api/webhook/*", "/api/*", "/*"],
    );
    assert.equal(deduplicated[1].session_rpm, 30);
    assert.equal(deduplicated[1].require_dynamic_sig, true);

    // First-match-wins wildcard exemption check mirrors Rust `RouteRule::matches_path`:
    assert.equal(helpers.isPathExemptByFirstMatch("/api/webhook/stripe", deduplicated), true);
    assert.equal(helpers.isPathExemptByFirstMatch("/api/webhook", deduplicated), true);
    assert.equal(helpers.isPathExemptByFirstMatch("/api/webhooks-other", deduplicated), false);
    assert.equal(helpers.isPathExemptByFirstMatch("/api/v1/chat", deduplicated), false);
    const shadowedExempt = [
      { pattern: "/api/*", level: "silent" },
      { pattern: "/api/webhook/*", level: "exempt" },
    ];
    assert.equal(helpers.isPathExemptByFirstMatch("/api/webhook/stripe", shadowedExempt), false);
  });

  it("counts non-default advanced overrides accurately for the collapsed drawer summary", () => {
    const cleanDefaults = {
      allowIpsInput: "",
      denyIpsInput: "",
      verifyRpm: 0,
      escalateDatacenterAsn: true,
      escalateAsnsInput: "",
      denyAsnsInput: "",
      cookieDomain: "",
      strictIp: false,
      exposeIdentityHeaders: false,
      contactEmail: "",
      legalUrl: "",
      gearbox: { enabled: false, sensitivity: "balanced" },
    };
    assert.equal(helpers.countAdvancedCustomizations(cleanDefaults), 0);
    const configured = { ...cleanDefaults, bypassTokenConfigured: true };
    assert.equal(helpers.countAdvancedCustomizations({ ...configured, bypassTokenMode: "unchanged" }), 1);
    assert.equal(helpers.countAdvancedCustomizations({ ...configured, bypassTokenMode: "clear" }), 0);
    assert.equal(helpers.countAdvancedCustomizations({ ...configured, bypassTokenMode: "set" }), 1);
    assert.equal(helpers.countAdvancedCustomizations({ ...cleanDefaults, bypassTokenMode: "set" }), 1);
    for (const event_log of ["file", "stdout", "off"]) {
      const logging = { event_log, max_file_size_mb: 25 };
      assert.equal(helpers.countAdvancedCustomizations({ ...configured, logging }), event_log === "off" ? 1 : 2);
    }
    assert.equal(
      helpers.countAdvancedCustomizations({
        ...cleanDefaults,
        allowIpsInput: "203.0.113.10",
        verifyRpm: 120,
        cookieDomain: "example.com",
        gearbox: { enabled: true, sensitivity: "strict" },
      }),
      4,
    );
  });

  it("formats Content-Signal headers and reconciles origin discovery routes and robots.txt conflicts", () => {
    const bots = {
      seo_engines: "allow",
      social_previews: "allow",
      social_preview_rpm: 12,
      ai_search: "allow",
      ai_coding: "challenge",
      ai_coding_rpm: 10,
      ai_training: "deny",
      spoofed_bots: "deny",
      auto_sync_official_feeds: false,
      feed_refresh_secs: 43200,
      verified_bot_cidrs: [],
      remote_feeds: [],
    };
    assert.equal(
      helpers.formatContentSignalHeader(bots),
      "search=yes, ai-input=yes, ai-train=no",
    );
    assert.equal(
      helpers.formatContentSignalHeader({ ...bots, seo_engines: "deny", ai_training: "allow" }),
      "search=no, ai-input=yes, ai-train=yes",
    );

    const initialRoutes = [
      { pattern: "/api/*", level: "silent" },
      { pattern: "/*", level: "silent" },
    ];
    const candidates = ["/robots.txt", "/llms.txt", "/docs/quickstart.md"];
    assert.deepEqual(helpers.filterUnexemptedDiscoveryPaths(candidates, initialRoutes), [
      "/llms.txt",
      "/docs/quickstart.md",
    ]);

    const updatedRoutes = helpers.prependDiscoveredExemptRoutes(initialRoutes, [
      "/llms.txt",
      "/docs/quickstart.md",
      "/llms.txt",
    ]);
    assert.deepEqual(
      updatedRoutes.map((rule) => [rule.pattern, rule.level]),
      [
        ["/llms.txt", "exempt"],
        ["/docs/quickstart.md", "exempt"],
        ["/api/*", "silent"],
        ["/*", "silent"],
      ],
    );
    assert.deepEqual(helpers.filterUnexemptedDiscoveryPaths(candidates, updatedRoutes), []);

    const conflicts = [
      {
        field: "ai_coding",
        gateway_action: "challenge",
        robots_action: "allow",
        source_hint: "User-agent: ChatGPT-User",
      },
      {
        field: "ai_search",
        gateway_action: "allow",
        robots_action: "deny",
        source_hint: "User-agent: OAI-SearchBot",
      },
    ];
    assert.equal(helpers.filterActiveBotConflicts(conflicts, bots).length, 2);
    const aligned = helpers.alignBotsWithConflicts(bots, conflicts);
    assert.equal(aligned.ai_coding, "allow");
    assert.equal(aligned.ai_search, "deny");
    assert.deepEqual(helpers.filterActiveBotConflicts(conflicts, aligned), []);
  });

  it("blocks 1-click quick allowlisting on bare site root or wildcards and detects SPA root-exempt conflicts", () => {
    for (const rootOrWildcard of ["", "api/test", "/", "//", "/*", "/api/v1/*", "/%2a", "/%2e/", "/docs/.."]) {
      assert.equal(helpers.isQuickAllowlistablePath(rootOrWildcard), false, `expected false for ${rootOrWildcard}`);
    }
    for (const safePath of ["/api/stats", "/webhook/stripe", "/llms.txt", "/api/v1/items"]) {
      assert.equal(helpers.isQuickAllowlistablePath(safePath), true, `expected true for ${safePath}`);
    }

    assert.equal(
      helpers.hasRootExemptSpaConflict([
        { pattern: "/", level: "exempt" },
        { pattern: "/*", level: "silent" },
      ]),
      true,
    );
    assert.equal(
      helpers.hasRootExemptSpaConflict([
        { pattern: "/", level: "exempt" },
        { pattern: "/api/*", level: "checkbox" },
      ]),
      true,
    );
    assert.equal(
      helpers.hasRootExemptSpaConflict([
        { pattern: "/", level: "silent" },
        { pattern: "/api/*", level: "silent" },
      ]),
      false,
    );
    assert.equal(
      helpers.hasRootExemptSpaConflict([{ pattern: "/*", level: "exempt" }]),
      false,
    );
    assert.equal(
      helpers.hasRootExemptSpaConflict([
        { pattern: "/*", level: "silent" },
        { pattern: "/", level: "exempt" },
      ]),
      false,
    );

    // Host-isolated root exemption on static.example.com must not false-warn for app.example.com:
    assert.equal(
      helpers.hasRootExemptSpaConflict([
        { host: "static.example.com", pattern: "/", level: "exempt" },
        { host: "app.example.com", pattern: "/api/*", level: "checkbox" },
      ]),
      false,
    );
    assert.equal(helpers.isValidRouteHostPattern("chat.example.com"), true);
    assert.equal(helpers.isValidRouteHostPattern("*.example.com"), true);
    assert.equal(helpers.isValidRouteHostPattern("*.com"), false);
    assert.equal(helpers.isValidRouteHostPattern("https://chat.example.com"), false);
    assert.equal(helpers.isValidRouteHostPattern("chat.example.com:8080"), false);

    const hostScopedRoutes = [
      { host: "webhook.example.com", pattern: "/hook", level: "exempt" },
      { pattern: "/*", level: "silent" },
    ];
    assert.equal(helpers.isPathExemptByFirstMatch("/hook", hostScopedRoutes, "webhook.example.com"), true);
    assert.equal(helpers.isPathExemptByFirstMatch("/hook", hostScopedRoutes, "app.example.com"), false);
  });

  it("enforces host-scoped 1-click allowlisting whenever multi-domain sites or route hosts exist", () => {
    const plainRoutes = [{ pattern: "/*", level: "silent" }];
    const scopedRoutes = [
      { host: "bank.example.com", pattern: "/api/*", level: "checkbox" },
      { pattern: "/*", level: "silent" },
    ];
    const configuredSites = [{ host: "blog.example.com" }];

    assert.equal(helpers.hasMultiDomainPolicy(undefined, plainRoutes), false);
    assert.equal(helpers.hasMultiDomainPolicy([], plainRoutes), false);
    assert.equal(helpers.hasMultiDomainPolicy(configuredSites, plainRoutes), true);
    assert.equal(helpers.hasMultiDomainPolicy([], scopedRoutes), true);

    // Single-site mode still allows hostless quick allowlisting on exact non-root paths:
    assert.equal(helpers.canQuickAllowlistIntercept("/api/hook", undefined, false), true);
    assert.equal(helpers.canQuickAllowlistIntercept("/", "blog.example.com", false), false);

    // Multi-domain mode blocks hostless or malformed-host rows while allowing valid domain-tagged rows:
    assert.equal(helpers.canQuickAllowlistIntercept("/api/hook", undefined, true), false);
    assert.equal(helpers.canQuickAllowlistIntercept("/api/hook", "", true), false);
    assert.equal(helpers.canQuickAllowlistIntercept("/api/hook", "   ", true), false);
    assert.equal(helpers.canQuickAllowlistIntercept("/api/hook", "evil@host", true), false);
    assert.equal(helpers.canQuickAllowlistIntercept("/api/hook", "blog.example.com", true), true);
    assert.equal(helpers.canQuickAllowlistIntercept("/", "blog.example.com", true), false);

    // Wildcard, IPv6 compression, invalid IPv6/port rejection, and localhost simulation coverage:
    assert.equal(helpers.normalizeSimulatedHost("Chat.Example.COM.:8443"), "chat.example.com");
    assert.equal(helpers.normalizeSimulatedHost("[2001:DB8:0:0::1]:443"), "2001:db8::1");
    assert.equal(helpers.normalizeSimulatedHost("[garbage]"), null);
    assert.equal(helpers.normalizeSimulatedHost("[::1]:99999"), null);
    assert.equal(helpers.normalizeSimulatedHost("[::1]:0"), null);
    assert.equal(helpers.normalizeSimulatedHost("foo:bar:baz"), null);
    assert.equal(helpers.isValidRouteHostPattern("[2001:DB8:0:0::1]"), true);
    assert.equal(helpers.isValidRouteHostPattern("[garbage]"), false);
    assert.equal(helpers.isValidRouteHostPattern("foo:bar:baz"), false);
    assert.equal(helpers.canonicalizeRouteHostScope("[2001:DB8:0:0::1]"), "2001:db8::1");
    assert.equal(helpers.hostPatternMatches("[2001:db8:0:0::1]", "2001:db8::1"), true);
    assert.equal(helpers.applyHostToSimulatorInput("", "localhost"), "localhost/");
    assert.equal(helpers.applyHostToSimulatorInput("/api/chat", "[2001:DB8:0:0::1]"), "[2001:db8::1]/api/chat");
    assert.equal(helpers.normalizeSimulatedHost("evil@example.com"), null);
    assert.equal(helpers.hostPatternMatches("*.dev.example.com", "pr-42.dev.example.com"), true);
    assert.equal(helpers.hostPatternMatches("*.dev.example.com", "a.b.dev.example.com"), true);
    assert.equal(helpers.hostPatternMatches("*.dev.example.com", "dev.example.com"), false);
  });

  it("preserves domain-scoped rules in quick templates, origin discovery, and shadowed-rule detection", () => {
    const multiDomainRoutes = [
      { host: "chat.example.com", pattern: "/api/webhook/*", level: "exempt" },
      { host: "chat.example.com", pattern: "/api/*", level: "checkbox", session_rpm: 15 },
      { host: "shop.example.com", pattern: "/api/*", level: "silent", session_rpm: 120 },
      { pattern: "/*", level: "silent" },
    ];

    // 1. Clicking global `api_shield` keeps both `chat` and `shop` `/api/*` rules intact AND inserts
    //    the global `/api/*` after them (before `/*`) so neither domain rule is shadowed:
    const withGlobalApi = helpers.upsertQuickRouteTemplate(multiDomainRoutes, "api_shield", null);
    assert.deepEqual(
      withGlobalApi.map((r) => [r.host ?? null, r.pattern, r.level, r.session_rpm ?? null]),
      [
        ["chat.example.com", "/api/webhook/*", "exempt", null],
        ["chat.example.com", "/api/*", "checkbox", 15],
        ["shop.example.com", "/api/*", "silent", 120],
        [null, "/api/*", "silent", 30],
        [null, "/*", "silent", null],
      ],
    );
    assert.equal(helpers.findFirstShadowedRoute(withGlobalApi), null);

    // 2. Domain-scoped template updates only the chosen domain and leaves other domains untouched:
    const withShopWebhook = helpers.upsertQuickRouteTemplate(
      withGlobalApi,
      "webhook_exempt",
      "Shop.Example.COM.",
    );
    assert.deepEqual([withShopWebhook[0].host, withShopWebhook[0].pattern], [
      "shop.example.com",
      "/api/webhook/*",
    ]);
    assert.deepEqual([withShopWebhook[1].host, withShopWebhook[1].pattern], [
      "chat.example.com",
      "/api/webhook/*",
    ]);

    // 3. Domain-scoped origin discovery preserves other domains' `/llms.txt` rules:
    const routesWithChatLlms = [
      { host: "chat.example.com", pattern: "/llms.txt", level: "checkbox" },
      { pattern: "/*", level: "silent" },
    ];
    assert.deepEqual(
      helpers.filterUnexemptedDiscoveryPaths(["/llms.txt"], routesWithChatLlms, "docs.example.com"),
      ["/llms.txt"],
    );
    const afterDocsDiscovery = helpers.prependDiscoveredExemptRoutes(
      routesWithChatLlms,
      ["/llms.txt"],
      "Docs.Example.com.",
    );
    assert.deepEqual(
      afterDocsDiscovery.map((r) => [r.host ?? null, r.pattern, r.level]),
      [
        ["docs.example.com", "/llms.txt", "exempt"],
        ["chat.example.com", "/llms.txt", "checkbox"],
        [null, "/*", "silent"],
      ],
    );

    // 4. Shadowed-rule detection catches global-over-domain and wildcard-over-exact shadowing without false positives:
    const shadowedGlobal = [
      { pattern: "/api/*", level: "silent" },
      { host: "chat.example.com", pattern: "/api/chat", level: "checkbox" },
      { pattern: "/*", level: "silent" },
    ];
    const warn1 = helpers.findFirstShadowedRoute(shadowedGlobal);
    assert.equal(warn1?.ruleIndex, 1);
    assert.equal(warn1?.blockerIndex, 0);

    const shadowedWildcard = [
      { host: "*.example.com", pattern: "/*", level: "silent" },
      { host: "chat.example.com", pattern: "/login*", level: "checkbox" },
    ];
    const warn2 = helpers.findFirstShadowedRoute(shadowedWildcard);
    assert.equal(warn2?.ruleIndex, 1);
    assert.equal(warn2?.blockerIndex, 0);

    // `/api/*` does NOT cover `/api*` (because `/apikey` matches `/api*` only), and incomplete draft rows are ignored:
    assert.equal(
      helpers.findFirstShadowedRoute([
        { pattern: "", level: "silent" },
        { pattern: "/api/*", level: "silent" },
        { pattern: "/api*", level: "checkbox" },
      ]),
      null,
    );
  });

  it("extracts registrable base domains (including multi-part ccTLDs) and suggests 1-click cross-subdomain signing scopes", () => {
    assert.equal(helpers.extractRegistrableBaseDomain("www.example.com"), "example.com");
    assert.equal(helpers.extractRegistrableBaseDomain("*.api.example.com"), "example.com");
    assert.equal(helpers.extractRegistrableBaseDomain("api.shop.example.com.cn"), "example.com.cn");
    assert.equal(helpers.extractRegistrableBaseDomain("portal.brand.co.uk"), "brand.co.uk");
    assert.equal(helpers.extractRegistrableBaseDomain("www.example.co.nz"), "example.co.nz");
    assert.equal(helpers.extractRegistrableBaseDomain("www.service.com.hk"), "service.com.hk");
    assert.equal(helpers.extractRegistrableBaseDomain("api.tenant.github.io"), "tenant.github.io");
    for (const invalid of [
      "",
      "localhost",
      "127.0.0.1",
      "[::1]",
      "com",
      "co.uk",
      "co.nz",
      "tenant.github.io",
      "app.vercel.app",
      "site.pages.dev",
    ]) {
      assert.equal(helpers.extractRegistrableBaseDomain(invalid), null);
    }

    const multiSubSites = [
      { host: "www.example.com", target: "http://127.0.0.1:3000" },
      { host: "api.example.com", target: "http://127.0.0.1:4000" },
    ];
    const sigRoutes = [
      { host: "api.example.com", pattern: "/v1/*", level: "silent", require_dynamic_sig: true },
      { pattern: "/*", level: "silent" },
    ];
    // Suggests `example.com` when dynamic sig is enabled across multiple sibling subdomains and no scope is configured yet:
    assert.equal(
      helpers.suggestCrossSubdomainScope(multiSubSites, sigRoutes, "", ""),
      "example.com",
    );
    // Clears suggestion as soon as `cookieDomain` or `apiSigDomainsInput` covers `example.com`:
    assert.equal(
      helpers.suggestCrossSubdomainScope(multiSubSites, sigRoutes, "example.com", ""),
      null,
    );
    assert.equal(
      helpers.suggestCrossSubdomainScope(multiSubSites, sigRoutes, "", "example.com"),
      null,
    );
    assert.deepEqual(
      helpers.activeCrossSubdomainScopes(".Example.COM", "extra.org, example.com"),
      ["example.com", "extra.org"],
    );

    // Counts `autoInjectSdk` and `apiSigDomainsInput` in collapsed Advanced Settings badge:
    const baseSummary = {
      allowIpsInput: "",
      denyIpsInput: "",
      verifyRpm: 0,
      escalateDatacenterAsn: true,
      escalateAsnsInput: "",
      denyAsnsInput: "",
      cookieDomain: "",
      autoInjectSdk: true,
      apiSigDomainsInput: "example.com",
      strictIp: false,
      exposeIdentityHeaders: false,
      contactEmail: "",
      legalUrl: "",
      gearbox: { enabled: false, sensitivity: "balanced" },
    };
    assert.equal(helpers.countAdvancedCustomizations(baseSummary), 2);
  });
});

describe("Gateway diagnostics", () => {
  const { collectActiveDiagnostics } = loadTsModule("../src/utils/diagnostics-helpers.ts");
  const geoip = { asn_db_loaded: true, country_db_loaded: true };
  const diagnostics = {
    untrusted_private_proxy_hits: 0, untrusted_private_proxy_ip: null,
    untrusted_cdn_suspected: false, untrusted_cdn_hits: 0, untrusted_cdn_sample_ip: null,
    missing_forwarded_proto_hits: 0, trusted_proxies: [],
  };
  const bridge = { untrusted_private_proxy_hits: 12, untrusted_private_proxy_ip: "172.17.0.1" };
  const cdn = { untrusted_cdn_suspected: true, untrusted_cdn_hits: 27, untrusted_cdn_sample_ip: "203.0.113.7" };
  const proto = { missing_forwarded_proto_hits: 1 };
  const collect = (signals, databases = {}) => collectActiveDiagnostics({
    diagnostics: { ...diagnostics, ...signals }, geoip: { ...geoip, ...databases },
  });

  it("stays empty on healthy and older gateways", () => {
    assert.deepEqual(collect({}), []);
    assert.deepEqual(collectActiveDiagnostics({ geoip }), []);
  });

  it("requires both a private proxy address and forwarded requests", () => {
    assert.deepEqual(collect(bridge), [
      { id: "untrusted_private_proxy", severity: "warn", ip: "172.17.0.1", hits: 12 },
    ]);
    assert.deepEqual(collect({ ...bridge, untrusted_private_proxy_ip: null }), []);
    assert.deepEqual(collect({ ...bridge, untrusted_private_proxy_hits: 0 }), []);
  });

  it("requires the gateway's CDN assessment and a sample peer", () => {
    assert.deepEqual(collect(cdn), [
      { id: "untrusted_cdn", severity: "warn", ip: "203.0.113.7", hits: 27 },
    ]);
    assert.deepEqual(collect({ ...cdn, untrusted_cdn_suspected: false }), []);
    assert.deepEqual(collect({ ...cdn, untrusted_cdn_sample_ip: "" }), []);
  });

  it("reports missing X-Forwarded-Proto until the counter clears", () => {
    assert.deepEqual(collect(proto), [{ id: "missing_forwarded_proto", severity: "warn", hits: 1 }]);
    assert.deepEqual(collect({ missing_forwarded_proto_hits: 0 }), []);
  });

  it("shows one download notice when either or both offline databases are missing", () => {
    const notice = [{ id: "geoip_unloaded", severity: "info" }];
    for (const [asn_db_loaded, country_db_loaded] of [[true, false], [false, true], [false, false]]) {
      assert.deepEqual(collect({}, { asn_db_loaded, country_db_loaded }), notice);
    }
    assert.deepEqual(collectActiveDiagnostics({ geoip: { ...geoip, asn_db_loaded: false } }), notice);
  });

  it("orders proxy, CDN and scheme warnings ahead of the GeoIP notice", () => {
    const alerts = collect({ ...proto, ...cdn, ...bridge }, { country_db_loaded: false });
    assert.deepEqual(alerts.map(({ id }) => id), [
      "untrusted_private_proxy", "untrusted_cdn", "missing_forwarded_proto", "geoip_unloaded",
    ]);
  });
});
