import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { act, mount } from "./dom.mjs";
import { config, LOCALES, messages, metrics, record, studio } from "./fixtures.mjs";
import { loadTsModule } from "./loader.mjs";

const {
  COUNTRY_PRESETS,
  ISO_COUNTRY_CODES,
  canonicalizeCountryList,
  countryFlagEmoji,
  formatCountryChipLabel,
  normalizeCountryCode,
  parseCountryTokenList,
  resolveEffectiveCountryStatus,
  resolveExplicitCountryOverride,
  resolvePendingCountryInput,
  searchCountries,
} = loadTsModule("../src/utils/country-helpers.ts");
const { createDraft, changedPolicy, advancedInputErrors } = loadTsModule("../src/utils/draft.ts");
const { formatGatewayErrorDetail } = loadTsModule("../src/utils/error-messages.ts");
const { adminApi } = loadTsModule("../src/api/client.ts");
const { PolicyEditorPanel } = loadTsModule("../src/components/PolicyEditorPanel.tsx");
const { Intelligence } = loadTsModule("../src/components/Intelligence.tsx");
const { InterceptsPanel } = loadTsModule("../src/components/InterceptsPanel.tsx");

describe("ISO 3166-1 alpha-2 country helpers (country-helpers.ts)", () => {
  it("normalizes all 250 ISO codes, rejects pseudo/invalid codes, and aliases UK search to GB", () => {
    assert.equal(ISO_COUNTRY_CODES.length, 250);
    assert.deepEqual([...ISO_COUNTRY_CODES].sort(), ISO_COUNTRY_CODES);
    for (const code of ISO_COUNTRY_CODES) {
      assert.equal(normalizeCountryCode(` ${code.toLowerCase()} `), code);
    }
    for (const bad of ["", "C", "CHN", "UK", "ZZ", "XX", "12"]) {
      assert.equal(normalizeCountryCode(bad), null);
    }
    assert.deepEqual(canonicalizeCountryList([" hk ", "cn", "CN", "invalid"]), ["CN", "HK"]);
    assert.deepEqual(parseCountryTokenList("cn, HK，tw、uk; sg"), {
      valid: ["CN", "HK", "SG", "TW"],
      invalid: ["UK"],
    });
    assert.equal(countryFlagEmoji("CN"), "🇨🇳");
    assert.ok(formatCountryChipLabel("CN", "zh-CN").includes("CN"));
    assert.equal(searchCountries("uk", "en")[0], "GB");
    assert.ok(searchCountries("japan", "en").includes("JP"));
    assert.ok(searchCountries("中国", "zh-CN").includes("CN"));
    assert.ok(!searchCountries("CN", "en", ["CN"]).includes("CN"));

    // Exact code & multi-word name resolution without duplicate-neighbor drift:
    assert.deepEqual(resolvePendingCountryInput("DE", "en", ["DE"]), { codes: ["DE"], invalid: [] });
    assert.deepEqual(resolvePendingCountryInput("United States", "en", []), { codes: ["US"], invalid: [] });
    assert.deepEqual(resolvePendingCountryInput("United States", "en", ["US"]), { codes: ["US"], invalid: [] });
    assert.deepEqual(resolvePendingCountryInput("CN HK TW", "en", []), {
      codes: ["CN", "HK", "TW"],
      invalid: [],
    });
  });

  it("evaluates 3-tier country rule status and explicit override detection identically to Rust core", () => {
    const geoip = {
      target_countries: ["CN", "HK"],
      non_target_action: "deny",
      escalate_countries: ["SG"],
      deny_countries: ["DE"],
    };
    assert.equal(resolveEffectiveCountryStatus("DE", geoip), "denied");
    assert.equal(resolveExplicitCountryOverride("DE", geoip), "deny");
    assert.equal(resolveEffectiveCountryStatus("SG", geoip), "escalated");
    assert.equal(resolveExplicitCountryOverride("SG", geoip), "escalate");
    assert.equal(resolveEffectiveCountryStatus("CN", geoip), "target");
    assert.equal(resolveExplicitCountryOverride("CN", geoip), "target");
    assert.equal(resolveEffectiveCountryStatus("US", geoip), "denied");
    assert.equal(resolveExplicitCountryOverride("US", geoip), null);
  });

  it("validates non-empty target countries and maps server country errors in both locales", () => {
    const draft = createDraft(config);
    const invalidDraft = {
      ...draft,
      advanced: { ...draft.advanced, nonTargetAction: "escalate", targetCountries: [] },
    };
    assert.equal(advancedInputErrors(config, invalidDraft.advanced).targetCountries, "targetCountriesRequired");
    assert.equal(changedPolicy(config, invalidDraft), null);

    const validDraft = {
      ...draft,
      advanced: {
        ...draft.advanced,
        nonTargetAction: "escalate",
        targetCountries: ["HK", "CN"],
        denyCountries: ["DE"],
      },
    };
    assert.deepEqual(changedPolicy(config, validDraft), {
      geoip: {
        escalate_datacenter_asn: true,
        escalate_asns: [],
        deny_asns: [],
        target_countries: ["CN", "HK"],
        non_target_action: "escalate",
        deny_countries: ["DE"],
      },
    });

    for (const locale of ["en", "zh-CN"]) {
      const dict = LOCALES[locale];
      assert.equal(
        formatGatewayErrorDetail(
          "`geoip.target_countries` must contain at least one ISO country code when `geoip.non_target_action` is `escalate`",
          dict,
        ),
        dict.errors.targetCountriesRequired,
      );
      assert.equal(
        formatGatewayErrorDetail("unknown ISO 3166-1 country code `UK` (use `GB` for United Kingdom)", dict),
        dict.errors.invalidCountryCode,
      );
      assert.equal(
        formatGatewayErrorDetail(
          "country `CN` cannot appear in both `geoip.target_countries` and `geoip.deny_countries`",
          dict,
        ),
        dict.errors.countryOverlap,
      );
    }
  });
});

describe("Country Policy Studio, Overview Countries tab, and Live Inspector remedies", () => {
  it("selects presets, handles multi-word & duplicate Enter, downloads GeoIP while preserving draft, and auto-commits pending input on Save", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const geoIpCalls = context.mock.method(adminApi, "updateGeoIp", async () => ({
      ...studio.config,
      geoip: { ...studio.config.geoip, country_db_loaded: true, asn_db_loaded: true },
    }));
    const unloadedConfig = {
      ...studio.config,
      geoip: { ...studio.config.geoip, country_db_loaded: false, asn_db_loaded: false },
    };
    const root = mount(context, PolicyEditorPanel, {
      ...studio,
      config: unloadedConfig,
      onUpdateGeoIp: async () => true,
    });

    const section = root.find("#countries");
    const [, stepUpChoice, denyChoice] = section.querySelectorAll(".choice");
    await act(() => stepUpChoice.click());

    // Missing `.mmdb` warning and empty targetCountries validation error appear immediately:
    assert.ok(section.textContent.includes(messages.policyEditor.countryDbMissingNotice));
    assert.ok(section.textContent.includes(messages.errors.targetCountriesRequired));

    // Clicking the Greater China preset populates CN, HK, MO, TW and clears the error:
    await act(() => section.button(messages.policyEditor.presetGreaterChina).click());
    assert.equal(section.textContent.includes(messages.errors.targetCountriesRequired), false);
    assert.equal(section.querySelectorAll(".country-chip").length, COUNTRY_PRESETS.greater_china.length);

    // Downloading GeoIP DB while draft is dirty succeeds and preserves unsaved draft chips:
    await act(() => section.button(messages.diagnostics.download).click());
    assert.equal(geoIpCalls.mock.callCount(), 1);
    assert.equal(section.querySelectorAll(".country-chip").length, COUNTRY_PRESETS.greater_china.length);

    // Deny mode surfaces the SEO crawler reminder:
    await act(() => denyChoice.click());
    assert.ok(section.textContent.includes(messages.policyEditor.nonTargetDenySeoNotice));
    await act(() => stepUpChoice.click());

    const [, escalateInput, denyInput] = section.querySelectorAll(".country-search-input");
    // WAI-ARIA combobox semantics:
    assert.equal(escalateInput.getAttribute("role"), "combobox");
    await act(() => escalateInput.input("United States"));
    assert.equal(escalateInput.getAttribute("aria-expanded"), "true");
    assert.ok(escalateInput.getAttribute("aria-activedescendant"));
    assert.equal(section.find(".country-option").getAttribute("tabIndex"), "-1");

    // Multi-word country name ("United States") commits cleanly on Enter:
    await act(() => escalateInput.emit("keydown", { key: "Enter" }));
    // Batch comma input deduplicates `HK` out of `targetCountries`:
    await act(() => escalateInput.input("hk, sg,"));

    // Entering `DE` + Enter TWICE must stay `["DE"]` and never drift to `DK` (Denmark):
    await act(() => {
      denyInput.input("DE");
      denyInput.emit("keydown", { key: "Enter" });
    });
    await act(() => {
      denyInput.input("DE");
      denyInput.emit("keydown", { key: "Enter" });
    });

    // Typing `FR` without pressing Enter marks the form dirty and commits on `Ctrl+S`:
    await act(() => denyInput.input("FR"));
    await act(() => window.emit("keydown", { key: "s", ctrlKey: true }));

    assert.deepEqual(update.mock.calls[0].arguments[1], {
      geoip: {
        escalate_datacenter_asn: true,
        escalate_asns: [],
        deny_asns: [],
        target_countries: ["CN", "MO", "TW"],
        non_target_action: "escalate",
        escalate_countries: ["HK", "SG", "US"],
        deny_countries: ["DE", "FR"],
      },
    });
  });

  it("renders Overview Countries tab with localized names and uses regional-rule wording for overrides", async (context) => {
    const calls = [];
    const regionalConfig = {
      ...config,
      geoip: {
        ...config.geoip,
        country_db_loaded: true,
        asn_db_loaded: true,
        target_countries: ["CN", "HK"],
        non_target_action: "escalate",
        escalate_countries: [],
        deny_countries: ["DE"],
      },
    };
    const regionalMetrics = {
      ...metrics,
      top_countries: [
        { country: "CN", allowed: 120, challenged: 2, denied: 0 },
        { country: "US", allowed: 15, challenged: 48, denied: 0 },
        { country: "DE", allowed: 0, challenged: 0, denied: 91 },
      ],
      top_routes: [],
      top_asns: [],
    };
    const root = mount(context, Intelligence, {
      config: regionalConfig,
      metrics: regionalMetrics,
      messages: LOCALES["zh-CN"],
      busy: false,
      updatingGeoIp: false,
      onUpdateGeoIp: async () => true,
      onSetAsnRule: async () => true,
      onSetCountryRule: async (country, mode) => {
        calls.push([country, mode]);
        return true;
      },
    });

    const rows = root.querySelectorAll(".network");
    assert.equal(rows.length, 3);
    assert.ok(rows[0].textContent.includes(LOCALES["zh-CN"].topCountries.targetBadge));

    // Non-target `US` offers `加入目标地区` (`target`) and `封禁` (`deny`), without a dead reset button:
    const usButtons = rows[1].querySelectorAll("button").map((b) => b.textContent);
    assert.deepEqual(usButtons, [
      LOCALES["zh-CN"].topCountries.targetButton,
      LOCALES["zh-CN"].topCountries.denyButton,
    ]);
    await act(() => rows[1].querySelectorAll("button")[0].click());

    // Explicitly blocked `DE` under active regional policy labels clear as `恢复地区默认`:
    const deClearBtn = rows[2].querySelectorAll("button").at(-1);
    assert.equal(deClearBtn.textContent, LOCALES["zh-CN"].topCountries.useRegionalButton);
    await act(() => deClearBtn.click());
    assert.deepEqual(calls, [
      ["US", "target"],
      ["DE", "clear"],
    ]);
  });

  it("exposes context-aware 1-click country remedies in Live Inspector and sends POST /api/geoip/country-rule", async (context) => {
    const httpCalls = [];
    context.mock.method(globalThis, "fetch", async (url, init) => {
      httpCalls.push([url, init.method, JSON.parse(init.body)]);
      return Response.json({});
    });
    await adminApi.setCountryRule("tok", "US", "escalate");
    assert.deepEqual(httpCalls, [["./api/geoip/country-rule", "POST", { country: "US", mode: "escalate" }]]);

    const uiCalls = [];
    const root = mount(context, InterceptsPanel, {
      items: [record(1, "8.8.4.4", { country: "US" }), record(2, "5.9.10.11", { country: "DE" })],
      config: {
        ...config,
        geoip: { ...config.geoip, escalate_countries: ["DE"], deny_countries: [] },
      },
      messages,
      busy: false,
      onAllowlist: async () => true,
      onSetIpRule: async () => true,
      onSetCountryRule: async (country, mode) => {
        uiCalls.push([country, mode]);
        return true;
      },
    });

    await act(() => {
      root.button("Verify US").click();
      root.button("Reset DE").click();
    });
    assert.deepEqual(uiCalls, [
      ["US", "escalate"],
      ["DE", "clear"],
    ]);
  });
});
