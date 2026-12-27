import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";

describe("Visual policy changes", () => {
  const { createDraft, changedPolicy } = loadTsModule("../src/utils/draft.ts");
  const config = {
    security: { protection_mode: "enforce", allow_ips: [], deny_ips: [] },
    geoip: { escalate_asns: [100], deny_asns: [] },
    challenge: {}, bots: {}, routes: [{ pattern: "/*", level: "silent" }],
  };
  const draft = createDraft(config);

  function editAdvanced(source, fields) {
    const initial = createDraft(source);
    return changedPolicy(source, { ...initial, advanced: { ...initial.advanced, ...fields } });
  }

  it("keeps existing secrets unless explicitly setting or disabling a configured token", () => {
    const configured = { ...config, security: { ...config.security, bypass_token_configured: true } };
    const token = "a".repeat(24);
    assert.equal(draft.advanced.bypassTokenMode, "unchanged");
    assert.equal(draft.advanced.bypassTokenInput, "");
    for (const source of [config, configured]) {
      assert.deepEqual(editAdvanced(source, { bypassTokenInput: token }), {});
      assert.deepEqual(editAdvanced(source, { bypassTokenMode: "set", bypassTokenInput: " " + token + " " }),
        { bypass_token: token });
      for (const bypassTokenInput of ["", "   ", token.slice(1), token + " a"]) {
        assert.equal(editAdvanced(source, { bypassTokenMode: "set", bypassTokenInput }), null);
      }
    }
    assert.deepEqual(editAdvanced(config, { bypassTokenMode: "clear" }), {});
    assert.deepEqual(editAdvanced(configured, { bypassTokenMode: "clear" }), { bypass_token: "" });
  });

  it("diffs event stream settings without writing the server's file path", () => {
    assert.deepEqual(draft.advanced.logging, { event_log: "off", max_file_size_mb: 10 });
    const logging = { event_log: "file", max_file_size_mb: 10 };
    const local = { ...config, logging: { ...logging, file: "custom.jsonl" } };
    assert.deepEqual(editAdvanced(config, { logging }), { logging });
    assert.deepEqual(editAdvanced(local, { logging }), {});
    for (const change of [{ event_log: "stdout" }, { event_log: "off" }, { max_file_size_mb: 1 }, { max_file_size_mb: 100 }]) {
      const edited = { ...logging, ...change };
      assert.deepEqual(editAdvanced(local, { logging: edited }), { logging: edited });
    }
    for (const max_file_size_mb of [0, 101, 1.5, NaN]) {
      assert.equal(editAdvanced(local, { logging: { ...logging, max_file_size_mb } }), null);
    }
  });

  it("submits only edited fields, ignoring equivalent list and route formatting", () => {
    const equivalent = {
      ...draft,
      routes: [{ ...draft.routes[0], session_rpm: null, require_dynamic_sig: false }],
      advanced: { ...draft.advanced, escalateAsnsInput: " AS100, 100 " },
    };
    assert.deepEqual(changedPolicy(config, equivalent), {});
    assert.deepEqual(changedPolicy(config, { ...equivalent, mode: "observe" }), { protection_mode: "observe" });
  });

  it("keeps an invalid ASN draft dirty and prevents submission", () => {
    const advanced = { ...draft.advanced, denyAsnsInput: "bad" };
    assert.equal(changedPolicy(config, { ...draft, advanced }), null);
  });
});
