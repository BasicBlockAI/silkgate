import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";

function collectLeafPaths(record, prefix = "") {
  const keys = [];
  for (const [key, value] of Object.entries(record)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      keys.push(...collectLeafPaths(value, fullKey));
    } else {
      assert.equal(typeof value, "string", `Expected string at ${fullKey}`);
      assert.ok(value.trim().length > 0, `Empty locale string at ${fullKey}`);
      keys.push(fullKey);
    }
  }
  return keys.sort();
}

describe("Web Admin & Visitor Challenge i18n dictionary integrity", () => {
  const i18n = loadTsModule("../src/i18n/index.ts");

  it("enforces 100% key parity and non-empty strings between Admin en and zh-CN", () => {
    const enKeys = collectLeafPaths(i18n.LOCALES.en);
    const zhKeys = collectLeafPaths(i18n.LOCALES["zh-CN"]);
    assert.deepEqual(enKeys, zhKeys);
    assert.ok(enKeys.length >= 90);
  });

  it("translates all 20 ChallengeForensicDetail wire codes in both admin locales", () => {
    const codes = [
      "verify_rate_limited", "malformed_submission", "token_invalid_or_tls_mismatch", "token_expired",
      "nonce_replayed", "vm_proof_invalid", "tls_ua_contradiction", "automation_webdriver",
      "worker_env_mismatch", "worker_unavailable", "software_webgl_gpu", "webgl_shader_mismatch",
      "cdp_devtools_attached", "layout_geometry_anomaly", "checkbox_telemetry_missing",
      "checkbox_pow_invalid", "untrusted_synthetic_event", "timing_bounds_anomaly",
      "kinematics_dead_center_or_linear", "trajectory_replayed",
    ].sort();
    for (const locale of ["en", "zh-CN"]) {
      assert.deepEqual(collectLeafPaths(i18n.LOCALES[locale].intercepts.verifyDetails), codes, locale);
    }
  });

  it("resolves initial Admin locale safely across browser language preferences", () => {
    const originalDescriptor = Object.getOwnPropertyDescriptor(globalThis, "navigator");
    try {
      Object.defineProperty(globalThis, "navigator", {
        value: { language: "zh-CN" },
        configurable: true,
      });
      assert.equal(i18n.resolveInitialLocale(), "zh-CN");

      Object.defineProperty(globalThis, "navigator", {
        value: { language: "fr-FR" },
        configurable: true,
      });
      assert.equal(i18n.resolveInitialLocale(), "en");
    } finally {
      if (originalDescriptor) {
        Object.defineProperty(globalThis, "navigator", originalDescriptor);
      }
    }
  });

  it("enforces all 10 visitor challenge locales with non-empty script-safe copy", () => {
    const { VISITOR_LOCALES } = loadTsModule("../../challenge/locales.ts");
    const expectedCodes = ["en", "zh-CN", "zh-TW", "ja", "ko", "es", "fr", "de", "pt", "ru"];
    assert.deepEqual(Object.keys(VISITOR_LOCALES), expectedCodes);

    const expectedFields = ["confirm", "failed", "footer", "legalDefault", "noscript", "verifying"];
    for (const code of expectedCodes) {
      const entry = VISITOR_LOCALES[code];
      assert.deepEqual(Object.keys(entry).sort(), expectedFields);
      for (const field of expectedFields) {
        assert.ok(entry[field].trim().length > 0, `Empty ${code}.${field}`);
        assert.equal(entry[field].includes("<script"), false, `Unsafe markup in ${code}.${field}`);
      }
    }
  });
});
