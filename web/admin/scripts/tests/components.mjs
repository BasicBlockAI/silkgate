import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { act, globals, mount } from "./dom.mjs";
import { config, messages, record } from "./fixtures.mjs";
import { loadTsModule } from "./loader.mjs";

const { DiagnosticsBanner } = loadTsModule("../src/components/DiagnosticsBanner.tsx");
const { BypassTokenField } = loadTsModule("../src/components/BypassTokenField.tsx");
const { InterceptsPanel } = loadTsModule("../src/components/InterceptsPanel.tsx");
const { ActivityList } = loadTsModule("../src/components/ActivityList.tsx");
const { RoutesShieldCard } = loadTsModule("../src/components/RoutesShieldCard.tsx");

describe("Diagnostics and advanced settings", () => {
  it("omits a healthy banner and routes each diagnostic to its action", async (context) => {
    const calls = [];
    const copy = messages.diagnostics;
    globals(context, { navigator: { clipboard: { writeText: (text) => calls.push(text) } } });
    const props = {
      messages, alerts: [], dismiss: (name) => calls.push(name),
      onEditToml: () => calls.push("editor"), onUpdateGeoIp: () => calls.push("download"),
    };
    const root = mount(context, DiagnosticsBanner, props);
    assert.equal(root.firstChild, null);
    const alerts = [
      { id: "untrusted_private_proxy", severity: "warn", hits: 19, ip: "10.0.1.2" },
      { id: "untrusted_cdn", severity: "warn", hits: 1, ip: "192.0.2.2" },
      { id: "missing_forwarded_proto", severity: "warn", hits: 2 },
      { id: "geoip_unloaded", severity: "info" },
    ];
    await root.update({ ...props, alerts });
    assert.equal(root.querySelectorAll("article").length, 4);
    assert.ok(root.textContent.includes("10.0.1.2"));
    await act(() => {
      root.button(copy.editToml).click();
      root.button(copy.copyDirective).click();
      root.button(copy.download).click();
      root.find(".icon-button").click();
    });
    assert.deepEqual(calls, ["editor", copy.nginxDirective, "download", alerts[0].id]);
    await root.update({ ...props, alerts, busy: true, updatingGeoIp: true });
    assert.ok(root.button(copy.downloading).disabled);
    assert.ok(root.button(copy.editToml).disabled);
  });

  it("shows invalid token feedback and keeps generated values undoable", async (context) => {
    const copy = messages.policyEditor;
    const draft = { bypassTokenMode: "unchanged", bypassTokenInput: "" };
    const props = { messages, configured: false, draft, update: (patch) => Object.assign(draft, patch) };
    const root = mount(context, BypassTokenField, props);
    assert.ok(root.textContent.includes(copy.bypassOff));
    root.find("input").input("short");
    await root.update(props);
    assert.equal(root.find("input").getAttribute("aria-invalid"), "true");
    assert.equal(root.find(".err").textContent, copy.bypassInvalid);
    root.button(copy.bypassGenerate).click();
    await root.update(props);
    assert.match(root.find("code").textContent, /sg_byp_[A-Za-z0-9]{36}/);
    root.button(copy.bypassUndo).click();
    await root.update({ ...props, configured: true });
    assert.equal(root.querySelector("code"), null);
    root.button(copy.bypassDisable).click();
    await root.update({ ...props, configured: true });
    assert.ok(root.textContent.includes(copy.bypassPendingRemoval));
    assert.equal(draft.bypassTokenMode, "clear");
  });
});

const items = [
  record(1, "192.0.2.7", { verify_detail: "unknown reason", is_datacenter: true, asn: 24940 }),
  record(2, "192.0.2.7", { action: "challenge_silent" }),
  record(3, "127.0.0.1"),
];
const panelProps = { items, config, messages };
const copy = messages.intercepts;

describe("Live Inspector", () => {
  it("distinguishes an empty feed from an empty search and clears with Escape", async (context) => {
    const root = mount(context, InterceptsPanel, { ...panelProps, items: [] });
    assert.equal(root.find(".empty").textContent, copy.empty);
    assert.ok(root.button(copy.exportJson).disabled);
    await root.update(panelProps);
    const search = root.find("input");
    await act(() => search.input("missing"));
    assert.equal(root.find(".empty").textContent, copy.noMatchEmpty);
    await act(() => search.emit("keydown", { key: "Escape" }));
    assert.equal(search.value, "");
    assert.equal(root.querySelectorAll("article").length, 3);
    assert.ok(root.button("Export JSON (3)"));
  });

  it("expands forensics, holds the focused record, and restores focus on Escape", async (context) => {
    const changes = [];
    const props = { items, messages, onInspect: (held) => changes.push(held) };
    const root = mount(context, ActivityList, props);
    const summary = root.find(".event-summary");
    await act(() => summary.click());
    assert.equal(summary.getAttribute("aria-expanded"), "true");
    assert.ok(root.find(".forensics").textContent.includes("unknown reason"));
    assert.ok(!root.textContent.includes(copy.filterIp));
    await root.update({ ...props, items: [] });
    const button = root.find(".forensics button");
    await act(() => button.focus());
    await act(() => button.emit("keydown", { key: "Escape" }));
    assert.equal(root.querySelector(".forensics"), null);
    assert.equal(document.activeElement, summary);
    assert.equal(summary.getAttribute("aria-expanded"), "false");
    assert.deepEqual(changes, [true, false]);
    await act(() => summary.emit("focusout", { relatedTarget: null }));
    assert.equal(root.querySelector("article"), null);
  });

  it("switches from an outcome filter to all records from the selected IP", async (context) => {
    const root = mount(context, InterceptsPanel, panelProps);
    await act(() => root.querySelectorAll(".seg-btn")[1].click());
    assert.equal(root.querySelectorAll("article").length, 2);
    await act(() => root.find(".event-summary").click());
    await act(() => root.button(copy.filterIp).click());
    assert.equal(root.find("input").value, items[0].client_ip);
    assert.equal(document.activeElement, root.find("input"));
    assert.equal(root.querySelector(".forensics"), null);
    assert.ok(root.button("Export JSON (2)"));
    assert.ok(root.querySelectorAll("article").every((row) => row.textContent.includes(items[0].client_ip)));
    await act(() => root.button(messages.ui.clear).click());
    assert.equal(root.querySelectorAll("article").length, 3);
  });

  it("keeps the exact selected IP from the held snapshot when new events arrive", async (context) => {
    const root = mount(context, InterceptsPanel, {
      ...panelProps, items: [...items, record(4, "192.0.2.70"), record(5, "192.0.2.71", { path: "/192.0.2.7" })],
    });
    await act(() => root.find(".event-summary").click());
    await root.update({ ...panelProps, items: [] });
    await act(() => root.button(copy.filterIp).click());
    assert.equal(root.querySelectorAll("article").length, 2);
    await act(() => root.find("input").input("192.0.2"));
    assert.equal(root.querySelectorAll("article").length, 4);
    await act(() => root.button(messages.ui.clear).click());
    assert.equal(root.find(".empty").textContent, copy.empty);
  });

  it("exports only the active results and passes the selected row to remedies", async (context) => {
    const calls = [];
    const root = mount(context, InterceptsPanel, {
      ...panelProps, onSetIpRule: (...args) => calls.push(args), onAllowlist: (path) => calls.push(path),
    });
    let file;
    context.mock.method(URL, "createObjectURL", (blob) => { file = blob; return "blob:local"; });
    assert.equal(root.querySelectorAll(".remedies")[2].querySelectorAll("button").length, 1);
    root.button(copy.allowlistButton).click();
    root.button(copy.blockIpButton).click();
    assert.deepEqual(calls, [items[0].path, [items[0].client_ip, "deny"]]);
    await act(() => root.find("input").input("/product/2"));
    root.button("Export JSON (1)").click();
    const payload = JSON.parse(await file.text());
    assert.equal(payload.record_count, 1);
    assert.equal(payload.records[0].id, items[1].id);
  });

  it("prompts for confirmation before blocking an IP while untrusted CDN traffic is suspected", async (context) => {
    const calls = [];
    const cdnConfig = {
      ...panelProps.config,
      diagnostics: {
        untrusted_private_proxy_hits: 0,
        untrusted_private_proxy_ip: null,
        untrusted_cdn_suspected: true,
        untrusted_cdn_hits: 33,
        untrusted_cdn_sample_ip: "198.51.100.41",
        missing_forwarded_proto_hits: 0,
        trusted_proxies: ["127.0.0.1/32"],
      },
    };
    const root = mount(context, InterceptsPanel, {
      ...panelProps,
      config: cdnConfig,
      onSetIpRule: (...args) => calls.push(args),
    });
    let accepted = false;
    const prompts = [];
    const previousConfirm = window.confirm;
    window.confirm = (message) => {
      prompts.push(message);
      return accepted;
    };
    try {
      root.button(copy.blockIpButton).click();
      assert.equal(calls.length, 0);
      assert.equal(prompts.length, 1);
      assert.ok(prompts[0].includes(items[0].client_ip));
      accepted = true;
      root.button(copy.blockIpButton).click();
      assert.deepEqual(calls, [[items[0].client_ip, "deny"]]);
    } finally {
      window.confirm = previousConfirm;
    }
  });

  it("holds rows on mouse hover and releases the snapshot on pointer leave", async (context) => {
    const root = mount(context, ActivityList, panelProps);
    const list = root.find(".event-list");
    await act(() => list.emit("pointerenter", { pointerType: "mouse" }));
    await root.update({ ...panelProps, items: [] });
    assert.equal(root.querySelectorAll("article").length, 3);
    await act(() => list.emit("pointerleave"));
    assert.equal(root.querySelectorAll("article").length, 0);
  });

  it("hides the 1-click exempt button on bare homepage / rows while keeping it on API paths and forwarding host", (context) => {
    const allowlistCalls = [];
    const rootAndApiItems = [
      record(10, "203.0.113.50", { path: "/" }),
      record(11, "203.0.113.51", { host: "chat.example.com", path: "/api/stats", action: "api_403_json" }),
    ];
    const root = mount(context, InterceptsPanel, {
      ...panelProps,
      items: rootAndApiItems,
      onAllowlist: (...args) => allowlistCalls.push(args),
    });
    const remedyGroups = root.querySelectorAll(".remedies");
    assert.equal(remedyGroups.length, 2);
    assert.equal(
      remedyGroups[0].querySelectorAll("button").some((btn) => btn.textContent === copy.allowlistButton),
      false,
    );
    const allowBtn = remedyGroups[1].querySelectorAll("button").find((btn) => btn.textContent === copy.allowlistButton);
    assert.ok(allowBtn);
    assert.equal(root.find(".host-tag").textContent, "chat.example.com");
    allowBtn.click();
    assert.deepEqual(allowlistCalls, [["/api/stats", "chat.example.com"]]);
  });

  it("withholds 1-click exempt on hostless rows whenever multi-domain sites or route hosts are configured", (context) => {
    const allowlistCalls = [];
    const multiSiteConfig = {
      ...config,
      sites: [
        { host: "bank.example.com", target: "http://127.0.0.1:4000", has_custom_tls: true },
        { host: "blog.example.com", target: "http://127.0.0.1:3001", has_custom_tls: false },
      ],
    };
    const rows = [
      record(20, "203.0.113.60", { host: "", path: "/vault/export", action: "api_403_json" }),
      record(21, "203.0.113.61", { host: "blog.example.com", path: "/vault/export", action: "api_403_json" }),
    ];
    const root = mount(context, InterceptsPanel, {
      ...panelProps,
      config: multiSiteConfig,
      items: rows,
      onAllowlist: (...args) => allowlistCalls.push(args),
    });
    const remedyGroups = root.querySelectorAll(".remedies");
    assert.equal(remedyGroups.length, 2);
    // Hostless planted row MUST NOT expose 1-click global allowlisting in multi-domain mode:
    assert.equal(
      remedyGroups[0].querySelectorAll("button").some((btn) => btn.textContent === copy.allowlistButton),
      false,
    );
    // Host-tagged row exposes 1-click allowlist scoped strictly to `blog.example.com`:
    const scopedBtn = remedyGroups[1].querySelectorAll("button").find((btn) => btn.textContent === copy.allowlistButton);
    assert.ok(scopedBtn);
    scopedBtn.click();
    assert.deepEqual(allowlistCalls, [["/vault/export", "blog.example.com"]]);
  });

  it("filters by exact domain, updates tab counts, and keeps receiving live events without freezing", async (context) => {
    const multiSiteConfig = {
      ...config,
      sites: [
        { host: "chat.example.com", target: "http://127.0.0.1:8000" },
        { host: "blog.example.com", target: "http://127.0.0.1:3001" },
      ],
    };
    const initialRows = [
      record(31, "203.0.113.71", { host: "chat.example.com", path: "/api/chat", action: "sig_403_json" }),
      record(32, "203.0.113.72", { host: "blog.example.com", path: "/feed", action: "deny_403" }),
    ];
    const root = mount(context, InterceptsPanel, {
      ...panelProps,
      config: multiSiteConfig,
      items: initialRows,
    });
    const domainSelect = root.find(".domain-filter");
    await act(() => {
      domainSelect.value = "chat.example.com";
      domainSelect.emit("change");
    });
    assert.equal(root.querySelectorAll("article").length, 1);
    assert.ok(!root.find(".stream-hint").textContent.includes(messages.ui.held));
    assert.equal(root.querySelectorAll(".tab-count")[0].textContent, "1");

    // Live arrival of a new `chat.example.com` event updates the table immediately (not frozen!):
    const nextRows = [
      record(33, "203.0.113.73", { host: "chat.example.com", path: "/api/models", action: "deny_403" }),
      ...initialRows,
    ];
    await root.update({ ...panelProps, config: multiSiteConfig, items: nextRows });
    assert.equal(root.querySelectorAll("article").length, 2);
    assert.equal(root.querySelectorAll(".tab-count")[0].textContent, "2");

    // Resetting to All domains and clicking "Filter domain" inside expanded forensics scopes to `blog.example.com`:
    await act(() => {
      domainSelect.value = "";
      domainSelect.emit("change");
    });
    assert.equal(root.querySelectorAll("article").length, 3);
    const blogSummary = root.querySelectorAll(".event-summary")[2];
    await act(() => blogSummary.click());
    await act(() => root.button(copy.filterDomain).click());
    assert.equal(domainSelect.value, "blog.example.com");
    assert.equal(root.querySelectorAll("article").length, 1);
  });
});

describe("Route policy", () => {
  it("reports the matching route, signature and RPM and clears them for an exemption", async (context) => {
    let routes = config.routes;
    const props = { routes, messages, onChange: (next) => { routes = next; } };
    const root = mount(context, RoutesShieldCard, props);
    await act(() => root.find("#simulation").input("/api/status"));
    const verdict = root.find(".verdict");
    assert.ok(verdict.textContent.includes("/api/*"));
    assert.ok(verdict.textContent.includes(messages.pathSimulator.badgeDynamicSig));
    assert.ok(verdict.textContent.includes("42"));
    const level = root.find("select");
    level.value = "exempt";
    level.emit("change");
    assert.deepEqual(routes[0], { ...config.routes[0], level: "exempt", require_dynamic_sig: false, session_rpm: null });
    await root.update({ ...props, routes });
    assert.ok(root.find(".rpm input").disabled);
    assert.ok(root.find(".switch").disabled);
    assert.equal(root.querySelector(".snippet"), null);
    assert.ok(verdict.textContent.includes(messages.policyEditor.levelExempt));
  });

  it("edits and reorders rules without losing the changed options", async (context) => {
    let routes = [...config.routes, { pattern: "/*", level: "silent" }];
    const props = { messages, onChange: (next) => { routes = next; } };
    const root = mount(context, RoutesShieldCard, { ...props, routes });
    root.find(".pattern input").input("/store/*");
    await root.update({ ...props, routes });
    root.find(".rpm input").input("");
    await root.update({ ...props, routes });
    root.find(".switch").click();
    await root.update({ ...props, routes });
    root.find(".down").click();
    await root.update({ ...props, routes });
    assert.deepEqual(routes[1], { pattern: "/store/*", level: "silent", session_rpm: null, require_dynamic_sig: false });
    root.find(".remove").click();
    await root.update({ ...props, routes });
    assert.equal(routes.length, 1);
    root.button(messages.policyEditor.addRouteButton).click();
    await root.update({ ...props, routes });
    assert.equal(routes[0].pattern, "");
    root.button(messages.policyEditor.tplWebhookExempt).click();
    assert.equal(routes[0].level, "exempt");
  });

  it("renders a non-blocking SPA warning when bare root / is exempted above protected routes", async (context) => {
    let routes = [
      { pattern: "/", level: "exempt" },
      { pattern: "/*", level: "silent" },
    ];
    const props = { messages, onChange: (next) => { routes = next; } };
    const root = mount(context, RoutesShieldCard, { ...props, routes });
    const warning = root.find(".notice");
    assert.equal(warning.className, "notice warn");
    assert.equal(warning.textContent, messages.policyEditor.rootExemptSpaWarning);

    const levelSelect = root.find("select");
    levelSelect.value = "silent";
    levelSelect.emit("change");
    await root.update({ ...props, routes });
    assert.equal(root.querySelector(".notice"), null);
  });

  it("displays configured virtual hosts and scopes route rules by optional domain filter", async (context) => {
    let routes = [
      { host: "chat.example.com", pattern: "/api/*", level: "checkbox", session_rpm: 20 },
      { pattern: "/*", level: "silent" },
    ];
    const sites = [
      { host: "chat.example.com", target: "http://127.0.0.1:8000", has_custom_tls: true },
      { host: "*.blog.example.com", target: "http://127.0.0.1:4000", has_custom_tls: false },
    ];
    const props = {
      messages,
      sites,
      defaultTarget: "http://127.0.0.1:3000",
      onChange: (next) => { routes = next; },
    };
    const root = mount(context, RoutesShieldCard, { ...props, routes });
    assert.ok(root.find(".sites-overview").textContent.includes("chat.example.com"));
    assert.ok(root.find(".sites-overview").textContent.includes(messages.policyEditor.sitesCustomTlsBadge));
    await act(() => root.find("#simulation").input("chat.example.com/api/completions"));
    assert.ok(root.find(".verdict").textContent.includes("chat.example.com/api/*"));
    assert.ok(root.find(".verdict").textContent.includes("http://127.0.0.1:8000"));

    // Clicking the wildcard site chip updates both the simulator input/backend preview and template scope:
    const siteButtons = root.querySelectorAll(".interactive");
    await act(() => siteButtons[1].click());
    assert.equal(root.find("#simulation").value, "app.blog.example.com/api/completions");
    assert.ok(root.find(".verdict").textContent.includes("http://127.0.0.1:4000"));
    assert.equal(root.find(".template-scope").value, "*.blog.example.com");
    await act(() => root.button(messages.policyEditor.tplApiShield).click());
    await root.update({ ...props, routes });
    // Both `chat.example.com` `/api/*` and newly added `*.blog.example.com` `/api/*` coexist:
    assert.equal(routes.filter((r) => r.pattern === "/api/*").length, 2);
    assert.ok(root.querySelector("#known-route-hosts"));

    const hostInput = root.find(".host-filter");
    hostInput.input("invalid:8080");
    await root.update({ ...props, routes });
    assert.equal(root.find(".host-filter").getAttribute("aria-invalid"), "true");
    hostInput.input("");
    await root.update({ ...props, routes });
    assert.equal("host" in routes[0], false);
    // Global `/api/*` at rule #1 now shadows `*.blog.example.com` `/api/*` at rule #2 -> warning shown!
    assert.ok(root.find(".notice").textContent.includes("#2"));
  });
});

describe("Shared controls", () => {
  const { HelpTip, Mark } = loadTsModule("../src/components/Controls.tsx");

  it("shows contextual help by mouse or keyboard and dismisses it on Escape or an outside press", async (context) => {
    const root = mount(context, HelpTip, { label: "Session RPM", text: "Per session" });
    document.documentElement = { clientWidth: 800, clientHeight: 600 };
    const trigger = root.find("button");
    const card = root.find(".help-tip-card");
    const wrapper = root.find(".help-tip");
    card.offsetWidth = 150;
    assert.equal(trigger.getAttribute("aria-describedby"), card.id);
    await act(() => wrapper.emit("pointerenter", { pointerType: "mouse" }));
    assert.equal(trigger.getAttribute("aria-expanded"), "true");
    await act(() => wrapper.emit("pointerleave"));
    assert.equal(trigger.getAttribute("aria-expanded"), "false");
    await act(() => trigger.emit("focus"));
    assert.equal(trigger.getAttribute("aria-expanded"), "true");
    await act(() => document.emit("keydown", { key: "Escape" }));
    assert.equal(trigger.getAttribute("aria-expanded"), "false");
    await act(() => trigger.click());
    await act(() => document.emit("pointerdown", { composedPath: () => [document] }));
    assert.equal(trigger.getAttribute("aria-expanded"), "false");
  });

  it("gives the decorative mark a unique gradient set and hides it from assistive technology", (context) => {
    const root = mount(context, Mark, {});
    const gradients = root.querySelectorAll("linearGradient");
    assert.ok(gradients.length > 0);
    assert.equal(new Set(gradients.map((gradient) => gradient.id)).size, gradients.length);
    assert.equal(root.find("svg").getAttribute("aria-hidden"), "true");
  });
});
