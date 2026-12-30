import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { act, flush, globals, h, mount } from "./dom.mjs";
import { config, LOCALES, messages, metrics, record } from "./fixtures.mjs";
import { loadTsModule } from "./loader.mjs";

const { adminApi, UnauthorizedError, getSavedAdminToken, saveAdminToken } = loadTsModule("../src/api/client.ts");
const { useGateway } = loadTsModule("../src/api/useGateway.ts");
const { GatewayErrorDetail } = loadTsModule("../src/components/GatewayErrorDetail.tsx");

describe("Admin HTTP client", () => {
  it("sends authenticated writes to their relative paths with the expected payloads", async (context) => {
    const calls = [];
    context.mock.method(globalThis, "fetch", async (url, init) => {
      calls.push([url, init.method, init.body ? JSON.parse(init.body) : null]);
      if (url !== "./api/auth/logout") assert.equal(init.headers.get("authorization"), "Bearer example");
      return Response.json({});
    });
    await adminApi.updateConfig("example", { routes: [] });
    await adminApi.allowlistPath("example", "/demo");
    await adminApi.setIpRule("example", "192.0.2.1", "clear");
    await adminApi.setAsnRule("example", 24940, "escalate");
    await adminApi.syncBotFeeds("example");
    await adminApi.validateRawToml("example", "# validate");
    await adminApi.applyRawToml("example", "# apply");
    await adminApi.logout();
    assert.deepEqual(calls, [
      ["./api/config", "PUT", { routes: [] }],
      ["./api/routes/allowlist", "POST", { pattern: "/demo" }],
      ["./api/security/ip-rule", "POST", { ip: "192.0.2.1", mode: "clear" }],
      ["./api/geoip/asn-rule", "POST", { asn: 24940, mode: "escalate" }],
      ["./api/bots/feeds/sync", "POST", null],
      ["./api/config/validate", "POST", { toml: "# validate" }],
      ["./api/config/toml", "PUT", { toml: "# apply" }],
      ["./api/auth/logout", "POST", null],
    ]);
  });

  it("falls back to the response status on a non-JSON read failure", async (context) => {
    context.mock.method(globalThis, "fetch", async () => new Response("unavailable", { status: 503 }));
    await assert.rejects(adminApi.fetchRawToml(""), /HTTP 503/);
  });

  it("trims, forgets and tolerates unavailable browser storage", (context) => {
    const values = new Map();
    globals(context, { sessionStorage: {
      getItem: (key) => values.get(key),
      setItem: (key, value) => values.set(key, value),
      removeItem: (key) => values.delete(key),
    } });
    saveAdminToken("  example  ");
    assert.equal(getSavedAdminToken(), "example");
    saveAdminToken(" ");
    assert.equal(getSavedAdminToken(), "");
    globalThis.sessionStorage = undefined;
    saveAdminToken("example");
    assert.equal(getSavedAdminToken(), "");
  });
});

async function gateway(context) {
  const lock = context.mock.fn();
  const setLocale = context.mock.fn();
  const connection = { lock, setLocale, token: "" };
  const responses = new Map([
    ["./api/config", config], ["./api/intercepts", { items: [record(1, "192.0.2.1")] }],
    ["./api/metrics", metrics], ["./api/metrics/reset", { ...metrics, recent_60s_passed: 9 }],
  ]);
  context.mock.method(globalThis, "fetch", async (url) => {
    const result = responses.get(url);
    if (result instanceof Error) throw result;
    return result instanceof Response ? result : Response.json(result);
  });

  let state;
  function Status({ locale = "en", dirty = false }) {
    state = useGateway(connection, dirty, false);
    const raw = state.notice?.rawDetail;
    return raw ? h(GatewayErrorDetail, { raw, messages: LOCALES[locale] }) : null;
  }
  const root = mount(context, Status, {});
  await flush();
  return { root, lock, setLocale, responses, get current() { return state; } };
}

describe("Gateway state and localized failures", () => {
  it("retranslates a write failure while preserving its diagnostic through a locale switch", async (context) => {
    const gatewayView = await gateway(context);
    await act(() => gatewayView.current.write(async () => { throw new Error("loopback"); }, "savedHotReloaded"));
    assert.equal(gatewayView.current.notice.message, "saveFailed");
    assert.equal(gatewayView.root.find("p").textContent, messages.errors.loopback);
    await gatewayView.root.update({ locale: "zh-CN" });
    assert.equal(gatewayView.root.find("p").textContent, LOCALES["zh-CN"].errors.loopback);
    assert.equal(gatewayView.root.find("code").textContent, "loopback");
    assert.equal(gatewayView.current.busy, false);
  });

  it("uses GeoIP guidance on checksum failure and clears the notice on success", async (context) => {
    const gatewayView = await gateway(context);
    await act(() => gatewayView.current.write(async () => { throw new Error("SHA-256 mismatch"); }, "geoIpUpdated"));
    assert.equal(gatewayView.current.notice.message, "geoIpUpdateFailed");
    assert.equal(gatewayView.root.find("p").textContent, messages.errors.geoIp);
    await act(() => gatewayView.current.write(async () => config, "geoIpUpdated"));
    assert.equal(gatewayView.current.notice.message, "geoIpUpdated");
    assert.equal(gatewayView.root.textContent, "");
  });

  it("retains telemetry after a failed reset and clears events and history on success", async (context) => {
    const gatewayView = await gateway(context);
    const url = "./api/metrics/reset";
    const success = gatewayView.responses.get(url);
    gatewayView.responses.set(url, Response.json({ error: "csrf_header_required" }, { status: 403 }));
    await act(() => gatewayView.current.resetTelemetry());
    assert.equal(gatewayView.root.find("p").textContent, messages.errors.csrf);
    assert.equal(gatewayView.current.telemetry.events.length, 1);
    gatewayView.responses.set(url, success);
    await act(() => gatewayView.current.resetTelemetry());
    assert.deepEqual(gatewayView.current.telemetry.events, []);
    assert.deepEqual(gatewayView.current.telemetry.history, [{ traffic: 9, human: 0, defense: 0 }]);
  });

  it("marks failed polls stale, then refreshes without overwriting a dirty draft", async (context) => {
    const gatewayView = await gateway(context);
    assert.equal(gatewayView.setLocale.mock.callCount(), 1);
    gatewayView.responses.set("./api/metrics", new Error("offline"));
    await act(() => gatewayView.current.refresh());
    assert.equal(gatewayView.current.stale, true);
    gatewayView.responses.set("./api/metrics", metrics);
    gatewayView.responses.set("./api/config", { ...config, routes: [] });
    await gatewayView.root.update({ dirty: true });
    await act(() => gatewayView.current.refresh());
    assert.equal(gatewayView.current.stale, false);
    assert.deepEqual(gatewayView.current.config.routes, config.routes);
    await act(() => gatewayView.current.setPaused(true));
    assert.ok(gatewayView.current.paused);
  });

  it("dismisses diagnostics in memory when storage is blocked and locks expired sessions", async (context) => {
    const gatewayView = await gateway(context);
    assert.equal(gatewayView.current.diagnostics.alerts[0].id, "geoip_unloaded");
    await act(() => gatewayView.current.diagnostics.dismiss("geoip_unloaded"));
    assert.deepEqual(gatewayView.current.diagnostics.alerts, []);
    await act(() => gatewayView.current.write(async () => { throw new UnauthorizedError(); }, "ipRuleUpdated"));
    assert.deepEqual(gatewayView.lock.mock.calls[0].arguments, [true]);
    assert.equal(gatewayView.current.notice, null);
  });

  it("auto-refreshes config after an external SIGHUP bumps config_revision while clean", async (context) => {
    const gatewayView = await gateway(context);
    gatewayView.responses.set("./api/config", { ...config, config_revision: 1 });
    gatewayView.responses.set("./api/intercepts", { items: [], config_revision: 1 });
    await act(() => gatewayView.current.refresh());
    assert.equal(gatewayView.current.config.config_revision, 1);

    const reloadedSites = [{ host: "new.example.com", target: "http://127.0.0.1:9009" }];
    gatewayView.responses.set("./api/config", {
      ...config,
      config_revision: 2,
      sites: reloadedSites,
    });
    gatewayView.responses.set("./api/intercepts", { items: [], config_revision: 2 });

    // While dirty, background polls must NOT overwrite the operator's draft:
    await gatewayView.root.update({ dirty: true });
    await act(() => gatewayView.current.refresh(false));
    assert.equal(gatewayView.current.config.config_revision, 1);

    // Once clean, the next background poll detects `config_revision: 2` and pulls the SIGHUP-reloaded `sites`:
    await gatewayView.root.update({ dirty: false });
    await act(() => gatewayView.current.refresh(false));
    assert.equal(gatewayView.current.config.config_revision, 2);
    assert.deepEqual(gatewayView.current.config.sites, reloadedSites);
  });
});
