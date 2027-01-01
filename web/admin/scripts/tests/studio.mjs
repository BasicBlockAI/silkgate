import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { act, flush, mount } from "./dom.mjs";
import { LOCALES, messages, studio } from "./fixtures.mjs";
import { loadTsModule } from "./loader.mjs";

const { PolicyEditorPanel } = loadTsModule("../src/components/PolicyEditorPanel.tsx");
const { TomlStudioCard } = loadTsModule("../src/components/TomlStudioCard.tsx");
const { adminApi, UnauthorizedError } = loadTsModule("../src/api/client.ts");
const source = Array.from({ length: 30 }, (_, index) => "# " + index).join("\n");
const copy = messages.tomlStudio;

async function openToml(context, options = {}) {
  context.mock.method(adminApi, "fetchRawToml", async () => ({ toml: source }));
  const root = mount(context, TomlStudioCard, { ...studio, ...options });
  await flush();
  return root;
}

describe("TOML editor", () => {
  it("locates the parser's full line and keeps the raw diagnostic behind localized guidance", async (context) => {
    const error = "TOML error at line 12, column 5: invalid cookie_domain";
    context.mock.method(adminApi, "validateRawToml", async () => ({ valid: false, error }));
    const chinese = LOCALES["zh-CN"];
    const root = await openToml(context, { messages: chinese });
    const editor = root.find(".toml");
    assert.equal(root.find("kbd").textContent, chinese.ui.shortcut);
    await act(() => editor.input(source + "\n"));
    await act(() => root.button(chinese.tomlStudio.validateButton).click());
    await flush();
    assert.ok(root.find(".notice").textContent.includes(chinese.errors.cookieDomain));
    assert.equal(root.find(".notice code").textContent, error);
    assert.ok(root.button(chinese.tomlStudio.applyButton).disabled);
    root.button("定位到第 12 行").click();
    assert.equal(document.activeElement, editor);
    assert.equal(editor.value.slice(...editor.selection), "# 11");
    assert.deepEqual(editor.scroll, { top: 130, left: 0, behavior: "smooth" });
    await act(() => editor.input(source));
    assert.equal(root.querySelector(".notice"), null);
  });

  it("shows an unrecognized error without a jump and lets the operator reset the draft", async (context) => {
    context.mock.method(adminApi, "validateRawToml", async () => { throw new Error("syntax diagnostic"); });
    const root = await openToml(context);
    await act(() => root.find(".toml").input("invalid"));
    await act(() => root.button(copy.validateButton).click());
    await flush();
    assert.equal(root.find(".notice code").textContent, "syntax diagnostic");
    assert.equal(root.find(".notice").querySelector("button"), null);
    await act(() => root.button(copy.reloadFromActiveButton).click());
    assert.equal(root.find(".toml").value, source);
  });

  it("displays validation totals and applies the latest edit once on the save shortcut", async (context) => {
    const summary = {
      upstream_target: "http://example.org", protection_mode: "observe", routes_count: 7,
      dynamic_sig_routes_count: 1, allow_ips_count: 3, deny_ips_count: 6,
    };
    context.mock.method(adminApi, "validateRawToml", async () => ({ valid: true, summary }));
    const apply = context.mock.method(adminApi, "applyRawToml", async (token, toml) => ({ config: {}, toml }));
    const root = await openToml(context);
    await act(() => root.find(".toml").input("updated"));
    await act(() => root.button(copy.validateButton).click());
    await flush();
    assert.ok(root.find(".notice").textContent.includes(summary.upstream_target));
    await act(() => {
      window.emit("keydown", { key: "s", ctrlKey: true, repeat: true });
      window.emit("keydown", { key: "S", metaKey: true });
    });
    await flush();
    assert.deepEqual(apply.mock.calls.map((call) => call.arguments), [["", "updated"]]);
    assert.ok(root.button(copy.applyButton).disabled);
  });

  it("offers a line jump on direct apply errors and respects reduced motion", async (context) => {
    context.mock.method(adminApi, "applyRawToml", async () => { throw new Error("at line 1"); });
    const root = await openToml(context, { write: (operation) => operation().catch(() => false) });
    window.matchMedia = () => ({ matches: true });
    const editor = root.find(".toml");
    await act(() => editor.input("bad"));
    await act(() => root.button(copy.applyButton).click());
    await flush();
    root.button("Jump to line 1").click();
    assert.deepEqual(editor.selection, [0, 3]);
    assert.equal(editor.scroll.behavior, "instant");
  });

  it("handles a failed initial read and treats an expired session separately on retry", async (context) => {
    const expired = context.mock.fn();
    const errors = [new Error("offline"), new UnauthorizedError()];
    context.mock.method(adminApi, "fetchRawToml", async () => { throw errors.shift(); });
    const root = mount(context, TomlStudioCard, { ...studio, expired });
    await flush();
    await act(() => root.button(messages.ui.retry).click());
    await flush();
    assert.equal(expired.mock.callCount(), 1);
  });
});

describe("Visual policy form", () => {
  it("opens a closed invalid textarea, focuses it and submits only corrected newline entries", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const root = mount(context, PolicyEditorPanel, studio);
    const [, deny] = root.querySelectorAll(
      'textarea[placeholder="' + messages.policyEditor.ipListPlaceholder + '"]',
    );
    await act(() => deny.input("127.0.0.7"));
    assert.equal(deny.getAttribute("aria-invalid"), "true");
    assert.equal(deny.nextSibling.textContent, messages.errors.loopback);
    assert.ok(deny.getAttribute("aria-describedby").includes(deny.nextSibling.id));
    await act(() => window.emit("keydown", { key: "s", ctrlKey: true }));
    assert.equal(update.mock.callCount(), 0);
    assert.equal(deny.closest("details").open, true);
    assert.equal(document.activeElement, deny);
    assert.equal(deny.scrolled.block, "center");
    await act(() => deny.input("192.0.2.0/24\n2001:db8::/32"));
    assert.equal(deny.getAttribute("aria-invalid"), "false");
    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.deepEqual(update.mock.calls[0].arguments[1], { deny_ips: ["192.0.2.0/24", "2001:db8::/32"] });
  });

  it("shows inline feedback for each optional text field and removes it on discard", async (context) => {
    const root = mount(context, PolicyEditorPanel, studio);
    for (const [placeholder, invalid, issue] of [
      ["cookieDomainPlaceholder", "localhost", "cookieDomain"],
      ["contactEmailPlaceholder", "ops@", "contactEmail"],
      ["legalUrlPlaceholder", "//invalid", "legalUrl"],
      ["ipListPlaceholder", "invalid", "invalidIp"],
    ]) {
      const field = root.find('[placeholder="' + messages.policyEditor[placeholder] + '"]');
      await act(() => field.input(invalid));
      assert.equal(field.nextSibling.textContent, messages.errors[issue]);
      await act(() => root.button(messages.policyEditor.discardChanges).click());
      assert.equal(root.querySelector(".dock"), null);
      assert.equal(field.getAttribute("aria-invalid"), "false");
    }
  });

  it("keeps advanced edits in the same draft when logging and gearbox options change", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const root = mount(context, PolicyEditorPanel, studio);
    const advanced = root.find("#advanced");
    // Progressive disclosure: while logging is "off", only Destination + Gearbox sensitivity selects render:
    assert.equal(advanced.querySelectorAll("select").length, 2);
    const [logging] = advanced.querySelectorAll("select");
    await act(() => {
      logging.value = "file";
      logging.emit("change");
    });
    const [, scopeSelect, detailSelect, sensitivity] = advanced.querySelectorAll("select");
    await act(() => {
      scopeSelect.value = "all";
      scopeSelect.emit("change");
    });
    await act(() => {
      detailSelect.value = "forensic";
      detailSelect.emit("change");
    });
    await act(() => advanced.querySelectorAll(".switch").at(-1).click());
    assert.ok(!sensitivity.disabled);
    await act(() => {
      sensitivity.value = "strict";
      sensitivity.emit("change");
    });
    await act(() => window.emit("keydown", { key: "s", metaKey: true }));
    assert.deepEqual(update.mock.calls[0].arguments[1], {
      logging: {
        event_log: "file",
        scope: "all",
        detail: "forensic",
        max_file_size_mb: 10,
        max_files: 5,
        compress_rotated: true,
        exclude_health_checks: true,
        exclude_static_assets: false,
        redact_sensitive_query: true,
        propagate_request_id: false,
        exclude_paths: [],
      },
      gearbox: { enabled: true, sensitivity: "strict" },
    });
  });

  it("moves between studio tabs by keyboard, including wraparound and Home/End", async (context) => {
    context.mock.method(adminApi, "fetchRawToml", async () => ({ toml: source }));
    const root = mount(context, PolicyEditorPanel, studio);
    const visual = root.find("#studio-visual");
    const raw = root.find("#studio-toml");
    for (const [tab, key, destination] of [
      [visual, "ArrowLeft", raw], [raw, "ArrowRight", visual], [visual, "End", raw], [raw, "Home", visual],
    ]) {
      await act(() => tab.emit("keydown", { key }));
      assert.equal(document.activeElement, destination);
      assert.equal(destination.getAttribute("aria-selected"), "true");
    }
    assert.equal(visual.emit("keydown", { key: "ArrowRight", altKey: true }).defaultPrevented, undefined);
    assert.equal(visual.emit("keydown", { key: "Escape" }).defaultPrevented, undefined);
  });
});

describe("Advanced setting interactions", () => {
  it("submits numbers, switches, ASN rules and the legal label as typed values", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const root = mount(context, PolicyEditorPanel, studio);
    const [network, identity, , , , footer] = root.find("#advanced").querySelectorAll("details");
    const [escalate, deny] = network.querySelectorAll("input");
    await act(() => escalate.input("AS24940"));
    await act(() => deny.input("bad"));
    assert.equal(deny.nextSibling.textContent, messages.statusBanner.invalidAsnFormat);
    await act(() => deny.input("14061"));
    await act(() => network.find(".switch").click());
    const numericInputs = identity.querySelectorAll('[type="number"]');
    for (const [index, value] of [600, 15, 40, 25].entries()) {
      await act(() => numericInputs[index].input(String(value)));
    }
    for (const toggle of identity.querySelectorAll(".switch")) await act(() => toggle.click());
    await act(() => footer.querySelectorAll("input").at(-1).input("Privacy"));
    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    const patch = update.mock.calls[0].arguments[1];
    assert.equal(patch.cookie_ttl_secs, 600);
    assert.equal(patch.verify_rate_limit_per_min, 15);
    assert.equal(patch.bots.social_preview_rpm, 40);
    assert.equal(patch.bots.ai_coding_rpm, 25);
    assert.equal(patch.strict_ip_binding, true);
    assert.equal(patch.exempt_static_assets, false);
    assert.equal(patch.expose_identity_headers, true);
    assert.equal(patch.challenge.legal_label, "Privacy");
    assert.deepEqual(patch.geoip, { escalate_datacenter_asn: false, escalate_asns: [24940], deny_asns: [14061] });
  });

  it("moves focus on a crawler shortcut and edits a preset before saving", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const root = mount(context, PolicyEditorPanel, studio);
    await root.update({ ...studio, crawlerJump: 1 });
    assert.equal(document.activeElement.id, "crawlers");
    const preset = root.find(".presets").querySelectorAll(".choice")[1];
    assert.ok(preset.textContent.includes(messages.policyEditor.presetSeoOnlyTitle));
    await act(() => preset.click());
    await act(() => root.find("#protection").querySelectorAll(".choice")[1].click());
    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    const patch = update.mock.calls[0].arguments[1];
    assert.equal(patch.bots.ai_search, "deny");
    assert.equal(patch.protection_mode, "observe");
  });

  it("reminds operators to exempt non-browser callers before switching to Enforce and inserts the App template at the top", async (context) => {
    const observeConfig = {
      ...studio.config,
      security: { ...studio.config.security, protection_mode: "observe" },
    };
    const root = mount(context, PolicyEditorPanel, { ...studio, config: observeConfig });
    assert.equal(root.find("#protection").querySelector(".notice"), null);
    await act(() => root.find("#protection").querySelectorAll(".choice")[0].click());
    assert.equal(
      root.find("#protection .notice").textContent,
      messages.policyEditor.enforceNonBrowserHint,
    );

    await root.update(studio);
    assert.equal(
      root.find("#protection .notice").textContent,
      messages.policyEditor.enforceNonBrowserHint,
    );
    await act(() => root.button(messages.policyEditor.tplAppExempt).click());
    assert.equal(root.find("#protection").querySelector(".notice"), null);
    assert.equal(root.find("#rule-0 input").value, "/api/mobile/*");
  });

  it("scans origin agent readiness, exempts discovered files, aligns robots.txt conflicts and enables Content-Signal", async (context) => {
    const discover = context.mock.method(adminApi, "discoverOrigin", async () => ({
      discovered_files: ["/robots.txt", "/llms.txt", "/sitemap.xml"],
      missing_exempt_routes: ["/llms.txt", "/docs/intro.md"],
      bot_conflicts: [
        {
          field: "ai_coding",
          gateway_action: "challenge",
          robots_action: "allow",
          source_hint: "User-agent: ChatGPT-User",
        },
      ],
      content_signal_preview: "search=yes, ai-input=yes, ai-train=no",
    }));
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const crawlerConfig = {
      ...studio.config,
      bots: {
        ...studio.config.bots,
        seo_engines: "allow",
        social_previews: "allow",
        ai_search: "allow",
        ai_coding: "challenge",
        ai_training: "deny",
        spoofed_bots: "deny",
      },
    };
    const root = mount(context, PolicyEditorPanel, { ...studio, config: crawlerConfig });

    await act(() => root.button(messages.policyEditor.discoveryScanButton).click());
    await flush();
    assert.equal(discover.mock.calls.length, 1);
    assert.ok(root.find("#crawlers").textContent.includes("/llms.txt"));

    const exemptBtnLabel = messages.policyEditor.discoveryExemptButton.replace("{count}", "2");
    await act(() => root.button(exemptBtnLabel).click());
    assert.equal(root.find("#rule-0 input").value, "/llms.txt");
    assert.equal(root.find("#rule-1 input").value, "/docs/intro.md");

    await act(() => root.button(messages.policyEditor.discoveryAlignBotsButton).click());
    assert.ok(root.find("#crawlers").textContent.includes(messages.policyEditor.discoveryAligned));

    const crawlersSwitches = root.find("#crawlers").querySelectorAll(".switch");
    await act(() => crawlersSwitches[1].click());
    await act(() => root.button(messages.policyEditor.saveHotReload).click());

    const patch = update.mock.calls[0].arguments[1];
    assert.equal(patch.bots.ai_coding, "allow");
    assert.equal(patch.bots.emit_content_signals, true);
    assert.equal(patch.routes[0].pattern, "/llms.txt");
    assert.equal(patch.routes[0].level, "exempt");
    assert.equal(patch.routes[1].pattern, "/docs/intro.md");
  });

  it("scopes origin discovery to a selected site in multi-domain mode without wiping other domains", async (context) => {
    const discover = context.mock.method(adminApi, "discoverOrigin", async (_token, host) => ({
      scanned_host: host || null,
      discovered_files: ["/robots.txt", "/llms.txt"],
      missing_exempt_routes: ["/llms.txt"],
      bot_conflicts: [],
      content_signal_preview: "search=yes, ai-input=yes, ai-train=no",
    }));
    const multiDomainConfig = {
      ...studio.config,
      sites: [
        { host: "chat.example.com", target: "http://127.0.0.1:8000" },
        { host: "docs.example.com", target: "http://127.0.0.1:8001" },
      ],
      routes: [
        { host: "chat.example.com", pattern: "/llms.txt", level: "checkbox" },
        { pattern: "/*", level: "silent" },
      ],
    };
    const root = mount(context, PolicyEditorPanel, { ...studio, config: multiDomainConfig });
    assert.ok(root.find("#protection").textContent.includes(messages.policyEditor.gatewayWideScopeNote));

    const scopeSelect = root.find(".discovery-scope");
    assert.equal(scopeSelect.value, "chat.example.com");
    await act(() => {
      scopeSelect.value = "docs.example.com";
      scopeSelect.emit("change");
    });
    await act(() => root.button(messages.policyEditor.discoveryScanButton).click());
    await flush();
    assert.deepEqual(discover.mock.calls[0].arguments, ["", "docs.example.com"]);
    assert.ok(root.find(".discovery-box").textContent.includes("docs.example.com"));

    const exemptBtn = messages.policyEditor.discoveryExemptButton.replace("{count}", "1");
    await act(() => root.button(exemptBtn).click());
    assert.equal(root.find("#rule-0 .host-filter").value, "docs.example.com");
    assert.equal(root.find("#rule-0 .pattern input").value, "/llms.txt");
    // `chat.example.com`'s `/llms.txt` rule remains intact at `#rule-1`:
    assert.equal(root.find("#rule-1 .host-filter").value, "chat.example.com");
    assert.equal(root.find("#rule-1 .pattern input").value, "/llms.txt");
  });

  it("keeps single-site route tables clutter-free and reveals per-domain rules on demand for silkgate-nginx", async (context) => {
    const root = mount(context, PolicyEditorPanel, studio);

    // 1. Single-site default: compact backend bar, single-site simulator placeholder, zero `.host-filter` inputs:
    assert.ok(root.find(".compact-single"));
    assert.equal(root.querySelectorAll(".host-filter").length, 0);
    assert.equal(
      root.find("#simulation").getAttribute("placeholder"),
      messages.pathSimulator.singleSitePlaceholder,
    );

    // 2. Clicking "Per-domain rules" (`silkgate-nginx` / `ForwardAuth`) reveals the Domain column and guidance:
    await act(() => root.button(messages.policyEditor.perDomainRulesButton).click());
    assert.equal(root.querySelector(".compact-single"), null);
    assert.ok(root.querySelectorAll(".host-filter").length > 0);
    assert.ok(
      root.find(".sites-overview").textContent.includes(messages.policyEditor.perDomainForwardAuthHint),
    );
    assert.equal(
      root.find("#simulation").getAttribute("placeholder"),
      messages.pathSimulator.inputPlaceholder,
    );

    // 3. Clicking "Hide domain column" while no domains are set returns cleanly to single-site simplicity:
    await act(() => root.button(messages.policyEditor.hideDomainRulesButton).click());
    assert.ok(root.find(".compact-single"));
    assert.equal(root.querySelectorAll(".host-filter").length, 0);
  });

  it("scans an unsaved newly added draft site directly without forcing a save first and simulates localhost/", async (context) => {
    const discover = context.mock.method(adminApi, "discoverOrigin", async (_token, host, draftTarget) => ({
      scanned_host: host || null,
      discovered_files: ["/robots.txt", "/llms.txt"],
      missing_exempt_routes: draftTarget?.target === "http://127.0.0.1:4900" ? ["/llms.txt"] : [],
      bot_conflicts: [],
      content_signal_preview: "search=yes, ai-input=yes, ai-train=no",
    }));
    const root = mount(context, PolicyEditorPanel, studio);

    await act(() => root.button(messages.policyEditor.addSiteButton).click());
    await act(() => root.find(".site-host-input").input("localhost"));
    await act(() => root.find(".site-target-input").input("http://127.0.0.1:4900"));

    // Simulator test button on `localhost` resolves `localhost/` to the new site's backend (`4900`):
    await act(() => root.find(".test-site").click());
    assert.equal(root.find("#simulation").value, "localhost/");
    assert.ok(root.find(".verdict").textContent.includes("http://127.0.0.1:4900"));

    // Clicking "Scan origin" BEFORE saving sends the unsaved draft target (`http://127.0.0.1:4900`):
    await act(() => root.button(messages.policyEditor.discoveryScanButton).click());
    await flush();
    assert.deepEqual(discover.mock.calls[0].arguments, [
      "",
      "localhost",
      { target: "http://127.0.0.1:4900" },
    ]);
  });

  it("adds, configures, simulates, and hot-saves multi-domain sites and default backend in Visual Builder", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const root = mount(context, PolicyEditorPanel, studio);

    await act(() => root.button(messages.policyEditor.addSiteButton).click());
    const hostInput = root.find(".site-host-input");
    const targetInput = root.find(".site-target-input");
    await act(() => hostInput.input("Shop.Example.COM."));
    await act(() => targetInput.input("http://127.0.0.1:4500"));

    // Expand TLS & Host options and verify paired cert/key validation catches half-configured certs:
    await act(() => root.button(messages.policyEditor.siteOptionsButton).click());
    const optionInputs = root.find(".site-row-options").querySelectorAll("input");
    await act(() => optionInputs[0].input("/etc/ssl/shop.crt"));
    assert.equal(optionInputs[1].getAttribute("aria-invalid"), "true");
    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.equal(update.mock.callCount(), 0);

    await act(() => optionInputs[1].input("/etc/ssl/shop.key"));
    assert.equal(optionInputs[1].getAttribute("aria-invalid"), null);

    // Clicking the site test button populates `#simulation` and previews `http://127.0.0.1:4500`:
    await act(() => root.find(".test-site").click());
    assert.equal(root.find("#simulation").value, "shop.example.com/");
    assert.ok(root.find(".verdict").textContent.includes("http://127.0.0.1:4500"));

    await act(() => root.find("#default-upstream-target").input("http://127.0.0.1:3500"));
    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.equal(update.mock.callCount(), 1);
    assert.deepEqual(update.mock.calls[0].arguments[1], {
      upstream_target: "http://127.0.0.1:3500",
      sites: [
        {
          host: "shop.example.com",
          target: "http://127.0.0.1:4500",
          cert_file: "/etc/ssl/shop.crt",
          key_file: "/etc/ssl/shop.key",
        },
      ],
    });
  });

  it("exposes 1-click HTML sdk.js auto-injection and cross-subdomain scope enablement inside RoutesShieldCard", async (context) => {
    const multiSubStudio = {
      ...studio,
      config: {
        ...studio.config,
        sites: [
          { host: "www.example.com", target: "http://127.0.0.1:3000" },
          { host: "api.example.com", target: "http://127.0.0.1:4000" },
          { host: "www.second.org", target: "http://127.0.0.1:5000" },
          { host: "api.second.org", target: "http://127.0.0.1:6000" },
        ],
      },
    };
    const update = context.mock.method(adminApi, "updateConfig", async () => multiSubStudio.config);
    const root = mount(context, PolicyEditorPanel, multiSubStudio);

    // Enable Dynamic API Shield via the quick route template:
    await act(() => root.button(messages.policyEditor.tplApiShield).click());

    // Both the `auto_inject_sdk` switch and the 1-click `example.com` cross-subdomain banner appear:
    const autoInjectSwitch = Array.from(root.querySelectorAll("[role=switch]")).find((el) =>
      el.textContent.includes(messages.policyEditor.routesSdkAutoInjectLabel),
    );
    assert.ok(autoInjectSwitch, "expected autoInjectSdk switch inside RoutesShieldCard");
    await act(() => autoInjectSwitch.click());

    const sharedDomainBtn = root.button(
      messages.policyEditor.routesSdkEnableDomainButton.replace("{domain}", "example.com"),
    );
    await act(() => sharedDomainBtn.click());

    // Second hosted domain pair (`second.org`) now offers a 1-click button that preserves `cookie_domain = "example.com"`
    // and appends `"second.org"` into `api_sig_domains` without overwriting the first domain!
    const secondDomainBtn = root.button(
      messages.policyEditor.routesSdkEnableDomainButton.replace("{domain}", "second.org"),
    );
    await act(() => secondDomainBtn.click());

    // Active scope badge now confirms both `example.com` and `second.org` are enabled:
    assert.ok(
      root.textContent.includes(
        messages.policyEditor.routesSdkCrossDomainActive.replace(
          "{domains}",
          "example.com, *.example.com · second.org, *.second.org",
        ),
      ),
    );
    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.equal(update.mock.callCount(), 1);
    const sentPatch = update.mock.calls[0].arguments[1];
    assert.equal(sentPatch.auto_inject_sdk, true);
    assert.equal(sentPatch.cookie_domain, "example.com");
    assert.deepEqual(sentPatch.api_sig_domains, ["second.org"]);
    assert.ok(sentPatch.routes.some((r) => r.require_dynamic_sig === true));
  });

  it("configures 1-click CDN presets, detected proxy trust, and standalone :443 ACME Auto-HTTPS with manual retry", async (context) => {
    const nowUnix = Math.floor(Date.now() / 1000);
    const acmeStudio = {
      ...studio,
      config: {
        ...studio.config,
        proxy_bind: "0.0.0.0:443",
        diagnostics: {
          untrusted_private_proxy_hits: 5,
          untrusted_private_proxy_ip: "172.18.0.2",
          untrusted_cdn_suspected: false,
          untrusted_cdn_hits: 0,
          untrusted_cdn_sample_ip: null,
          missing_forwarded_proto_hits: 0,
          trusted_proxies: ["127.0.0.1/32", "::1/128"],
          trust_cloudflare_ips: false,
        },
        sites: [
          { host: "app.example.com", target: "http://127.0.0.1:3000" },
          { host: "*.wild.example.com", target: "http://127.0.0.1:3001" },
        ],
        acme_status: {
          enabled: true,
          directory_url: "https://acme-v02.api.letsencrypt.org/directory",
          http_redirect_active: true,
          http_redirect_addr: "0.0.0.0:80",
          domains: [
            {
              domain: "app.example.com",
              state: "valid",
              expires_at_unix: nowUnix + 75 * 86400,
              next_retry_unix: 0,
            },
          ],
          skipped_wildcards: ["*.wild.example.com"],
        },
      },
    };
    const update = context.mock.method(adminApi, "updateConfig", async () => acmeStudio.config);
    const retry = context.mock.method(adminApi, "retryAcme", async () => acmeStudio.config);
    const root = mount(context, PolicyEditorPanel, acmeStudio);

    // Jump straight to `#cdn-proxy-settings` via `cdnJump`:
    await root.update({ ...acmeStudio, cdnJump: 1 });
    assert.equal(root.find("#cdn-proxy-settings").open, true);

    // Click Cloudflare preset and "+ Trust detected proxy 172.18.0.2":
    await act(() => root.button(messages.policyEditor.cdnPresetCloudflare).click());
    await act(() =>
      root
        .button(
          messages.policyEditor.trustDetectedProxyButton.replace("{ip}", "172.18.0.2"),
        )
        .click(),
    );

    // Trigger immediate ACME retry and enable built-in Let's Encrypt ACME:
    assert.ok(root.find("#tls-acme-settings").textContent.includes("0.0.0.0:80"));
    await act(() => root.button(messages.policyEditor.acmeRetryNowButton).click());
    await flush();
    assert.equal(retry.mock.callCount(), 1);

    const acmeSwitch = Array.from(root.querySelectorAll("[role=switch]")).find((el) =>
      el.textContent.includes(messages.policyEditor.acmeEnabledLabel),
    );
    assert.ok(acmeSwitch);
    await act(() => acmeSwitch.click());
    assert.ok(root.find("#tls-acme-settings").textContent.includes("*.wild.example.com"));

    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.equal(update.mock.callCount(), 1);
    assert.deepEqual(update.mock.calls[0].arguments[1], {
      trust_cloudflare_ips: true,
      real_ip_header: "CF-Connecting-IP",
      trusted_proxies: ["127.0.0.1/32", "::1/128", "172.18.0.2"],
      tls: { acme_enabled: true },
    });
  });

  it("configures anomaly webhook alerts, auto-detects platform format, sends a test alert, and hot-saves", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const testAlert = context.mock.method(adminApi, "testAlert", async () => ({
      delivered: true,
      resolved_format: "feishu",
      sent_at_unix: 1_780_000_100,
    }));
    const root = mount(context, PolicyEditorPanel, studio);

    const alertsGroup = root.find("#alerts-settings");
    const enableSwitch = alertsGroup.find("[role=switch]");
    await act(() => enableSwitch.click());

    const urlInput = alertsGroup.find('input[type="url"]');
    await act(() =>
      urlInput.input("https://open.feishu.cn/open-apis/bot/v2/hook/demo-uuid"),
    );
    // Live auto-detected badge immediately shows Feishu / Lark:
    assert.ok(
      alertsGroup.textContent.includes(messages.policyEditor.alertsPlatformFeishu),
    );

    const secretInput = alertsGroup.find('input[type="password"]');
    await act(() => secretInput.input("SEC_feishu_signing_key"));

    // Click 1-click "Send test alert" before saving:
    await act(() =>
      root.button(messages.policyEditor.alertsTestButton).click(),
    );
    await flush();
    assert.equal(testAlert.mock.callCount(), 1);
    assert.deepEqual(testAlert.mock.calls[0].arguments, [
      "",
      {
        webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/demo-uuid",
        secret: "SEC_feishu_signing_key",
        format: "auto",
        locale: "auto",
      },
    ]);
    assert.ok(
      alertsGroup.textContent.includes(
        messages.policyEditor.alertsTestSentUnsaved.replace(
          "{platform}",
          messages.policyEditor.alertsPlatformFeishu,
        ),
      ),
    );

    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.equal(update.mock.callCount(), 1);
    assert.deepEqual(update.mock.calls[0].arguments[1], {
      alerts: {
        enabled: true,
        webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/demo-uuid",
        secret: "SEC_feishu_signing_key",
      },
    });
  });

  it("configures SMTP email alerts via provider preset, sends a test email, and adds a custom 5m rule", async (context) => {
    const update = context.mock.method(adminApi, "updateConfig", async () => studio.config);
    const testEmail = context.mock.method(adminApi, "testEmail", async () => ({
      delivered: true,
      recipients: 2,
      sent_at_unix: 1_780_000_200,
    }));
    const root = mount(context, PolicyEditorPanel, studio);

    const alertsGroup = root.find("#alerts-settings");
    await act(() => alertsGroup.find("[role=switch]").click());

    // Toggle SMTP Email channel ON and select 1-click QQ Mail preset:
    const emailCard = alertsGroup.find(".alert-channel-card");
    await act(() => emailCard.find("[role=switch]").click());
    await act(() => root.button(messages.policyEditor.alertsEmailPresetQq).click());
    assert.ok(emailCard.textContent.includes(messages.policyEditor.alertsEmailAuthCodeHint));

    const userField = emailCard.querySelector(
      `input[placeholder="${messages.policyEditor.alertsSmtpUsernamePlaceholder}"]`,
    );
    const pwField = emailCard.find('input[type="password"]');
    const toField = emailCard.querySelector(
      `input[placeholder="${messages.policyEditor.alertsEmailToPlaceholder}"]`,
    );
    await act(() => userField.input("alerts@example.com"));
    await act(() => pwField.input("qq_smtp_auth_code"));
    await act(() => toField.input("ops@example.com, oncall@example.com"));

    // Send live test email before saving:
    await act(() => root.button(messages.policyEditor.alertsEmailTestButton).click());
    await flush();
    assert.equal(testEmail.mock.callCount(), 1);
    assert.deepEqual(testEmail.mock.calls[0].arguments, [
      "",
      {
        smtp_host: "smtp.qq.com",
        smtp_port: 465,
        tls: "implicit_tls",
        username: "alerts@example.com",
        password: "qq_smtp_auth_code",
        to: ["ops@example.com", "oncall@example.com"],
        locale: "auto",
      },
    ]);

    // Add a custom 5-minute SMS API rule routed to Email only:
    await act(() => root.button(messages.policyEditor.alertsRuleAddButton).click());
    const ruleCard = alertsGroup.find(".alert-rule-card");
    const ruleInputs = ruleCard.querySelectorAll("input");
    const ruleSelects = ruleCard.querySelectorAll("select");
    await act(() => ruleInputs[0].input("SMS API abuse"));
    await act(() => ruleInputs[1].input("api.example.com"));
    await act(() => ruleInputs[2].input("/api/sms/*"));
    await act(() => {
      ruleSelects[1].value = "email";
      ruleSelects[1].emit("change");
    });
    await act(() => {
      ruleSelects[2].value = "300";
      ruleSelects[2].emit("change");
    });

    await act(() => root.button(messages.policyEditor.saveHotReload).click());
    assert.equal(update.mock.callCount(), 1);
    assert.deepEqual(update.mock.calls[0].arguments[1], {
      alerts: {
        enabled: true,
        email: {
          enabled: true,
          smtp_host: "smtp.qq.com",
          username: "alerts@example.com",
          password: "qq_smtp_auth_code",
          to: ["ops@example.com", "oncall@example.com"],
        },
        rules: [
          {
            name: "SMS API abuse",
            enabled: true,
            signal: "api_abuse",
            host: "api.example.com",
            path: "/api/sms/*",
            window_secs: 300,
            threshold: 20,
            channels: "email",
          },
        ],
      },
    });
  });
});
