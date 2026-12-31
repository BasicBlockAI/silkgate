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

  it("diffs event stream and compliance audit log settings without writing the server's file path", () => {
    const baseLogging = {
      event_log: "off",
      scope: "security",
      detail: "standard",
      max_file_size_mb: 10,
      max_files: 5,
      compress_rotated: true,
      exclude_health_checks: true,
      exclude_static_assets: false,
      redact_sensitive_query: true,
      propagate_request_id: false,
      exclude_paths: [],
    };
    assert.deepEqual(draft.advanced.logging, baseLogging);
    const logging = { ...baseLogging, event_log: "file", scope: "all", detail: "forensic" };
    const local = { ...config, logging: { ...logging, file: "custom.jsonl" } };
    assert.deepEqual(editAdvanced(config, { logging }), { logging });
    assert.deepEqual(editAdvanced(local, { logging }), {});
    for (const change of [
      { event_log: "stdout" },
      { event_log: "off" },
      { max_file_size_mb: 0 },
      { max_file_size_mb: 1024 },
      { max_files: 15 },
      { compress_rotated: false },
      { propagate_request_id: true },
    ]) {
      const edited = { ...logging, ...change };
      assert.deepEqual(editAdvanced(local, { logging: edited }), { logging: edited });
    }
    assert.deepEqual(
      editAdvanced(local, { loggingExcludePathsInput: " /healthz\n/internal/*\n/healthz " }),
      { logging: { ...logging, exclude_paths: ["/healthz", "/internal/*"] } },
    );
    for (const max_file_size_mb of [-1, 1025, 1.5, NaN]) {
      assert.equal(editAdvanced(local, { logging: { ...logging, max_file_size_mb } }), null);
    }
    for (const max_files of [0, 31, 2.5, NaN]) {
      assert.equal(editAdvanced(local, { logging: { ...logging, max_files } }), null);
    }
    const over1024Utf8BytesUnicode = `/${"日".repeat(401)}`; // 402 chars, 1204 UTF-8 bytes (> 1024 B)
    for (const loggingExcludePathsInput of [
      "relative/path",
      "/*/middle",
      "/has space",
      over1024Utf8BytesUnicode,
    ]) {
      assert.equal(editAdvanced(local, { loggingExcludePathsInput }), null);
    }

    // Comma+slash paths (`/reports/a,/b`) and >256-char paths round-trip AND survive editing losslessly:
    const longPath = `/${"segment/".repeat(45)}end`;
    const commaCfg = {
      ...local,
      logging: { ...logging, exclude_paths: ["/reports/a,/b", longPath] },
    };
    const commaDraft = createDraft(commaCfg);
    assert.deepEqual(changedPolicy(commaCfg, commaDraft), {});
    assert.deepEqual(changedPolicy(commaCfg, { ...commaDraft, mode: "observe" }), {
      protection_mode: "observe",
    });
    assert.deepEqual(
      editAdvanced(commaCfg, {
        loggingExcludePathsInput: `${commaDraft.advanced.loggingExcludePathsInput}\n/new-entry`,
      }),
      {
        logging: {
          ...logging,
          exclude_paths: ["/reports/a,/b", longPath, "/new-entry"],
        },
      },
    );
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

  it("diffs auto_inject_sdk and canonicalizes api_sig_domains while rejecting bare TLDs or IPs", () => {
    assert.equal(draft.advanced.autoInjectSdk, false);
    assert.equal(draft.advanced.apiSigDomainsInput, "");
    assert.deepEqual(editAdvanced(config, { autoInjectSdk: true }), { auto_inject_sdk: true });
    assert.deepEqual(
      editAdvanced(config, {
        apiSigDomainsInput: " .Example.COM , sub.brand.org , example.com ",
      }),
      { api_sig_domains: ["example.com", "sub.brand.org"] },
    );

    const configured = {
      ...config,
      security: {
        ...config.security,
        auto_inject_sdk: true,
        api_sig_domains: ["example.com"],
      },
    };
    assert.deepEqual(changedPolicy(configured, createDraft(configured)), {});
    assert.deepEqual(
      editAdvanced(configured, { autoInjectSdk: false, apiSigDomainsInput: "" }),
      { auto_inject_sdk: false, api_sig_domains: [] },
    );

    for (const badDomains of ["localhost", "127.0.0.1", "com", "example.com, bad host"]) {
      assert.equal(editAdvanced(config, { apiSigDomainsInput: badDomains }), null);
    }
  });

  it("diffs CDN presets, trusted_proxies, real_ip_header, and standalone ACME Auto-HTTPS settings", () => {
    const {
      applyCdnPreset,
      detectActiveCdnPreset,
      appendTrustedProxyEntry,
      deduceEligibleSiteAcmeDomains,
    } = loadTsModule("../src/utils/policy-helpers.ts");

    assert.equal(detectActiveCdnPreset(false, ""), "standard_xff");
    assert.deepEqual(applyCdnPreset("cloudflare"), {
      trustCloudflareIps: true,
      realIpHeader: "CF-Connecting-IP",
    });
    assert.equal(detectActiveCdnPreset(true, "CF-Connecting-IP"), "cloudflare");
    assert.equal(detectActiveCdnPreset(false, "Ali-CDN-Real-IP"), "aliyun_cdn");
    assert.equal(detectActiveCdnPreset(false, "EO-Connecting-IP"), "tencent_eo");
    assert.equal(
      appendTrustedProxyEntry("127.0.0.1/32, ::1/128", "172.18.0.2"),
      "127.0.0.1/32, ::1/128, 172.18.0.2",
    );
    assert.equal(
      appendTrustedProxyEntry("127.0.0.1/32, 172.18.0.2/32", "172.18.0.2"),
      "127.0.0.1/32, 172.18.0.2/32",
    );

    assert.deepEqual(
      editAdvanced(config, {
        trustCloudflareIps: true,
        realIpHeader: " CF-Connecting-IP ",
        trustedProxiesInput: "127.0.0.1/32, ::1/128, 172.18.0.0/16",
      }),
      {
        trust_cloudflare_ips: true,
        real_ip_header: "CF-Connecting-IP",
        trusted_proxies: ["127.0.0.1/32", "::1/128", "172.18.0.0/16"],
      },
    );
    for (const badHeader of ["Host", "X-Forwarded-Proto", "X-Silkgate-Sig", "bad header"]) {
      assert.equal(editAdvanced(config, { realIpHeader: badHeader }), null);
    }
    assert.equal(editAdvanced(config, { trustedProxiesInput: "0.0.0.0/0" }), null);

    // ACME requires at least one public domain when [[sites]] has none and manual TLS is unset:
    assert.equal(editAdvanced(config, { tlsAcmeEnabled: true }), null);
    assert.deepEqual(
      editAdvanced(config, {
        tlsAcmeEnabled: true,
        tlsAcmeDomainsInput: " App.Example.COM. , www.example.com ",
        tlsAcmeEmail: " ops@example.com ",
        tlsHttpRedirectBind: "0.0.0.0:80",
      }),
      {
        tls: {
          acme_enabled: true,
          acme_domains: ["app.example.com", "www.example.com"],
          acme_email: "ops@example.com",
          http_redirect_bind: "0.0.0.0:80",
        },
      },
    );
    for (const badAcmeDomain of ["*.example.com", "127.0.0.1", "localhost", "dev.local"]) {
      assert.equal(
        editAdvanced(config, { tlsAcmeEnabled: true, tlsAcmeDomainsInput: badAcmeDomain }),
        null,
      );
    }
    for (const badBind of ["80", "example.com:80", "0.0.0.0:70000"]) {
      assert.equal(editAdvanced(config, { tlsHttpRedirectBind: badBind }), null);
    }
    assert.equal(editAdvanced(config, { tlsCertFile: "/etc/ssl/fullchain.pem" }), null);

    // Multi-site configuration automatically deduces exact public domains and skips wildcards/custom-cert sites:
    const deduced = deduceEligibleSiteAcmeDomains([
      { host: "Chat.Example.com", target: "http://127.0.0.1:8000" },
      { host: "*.blog.example.com", target: "http://127.0.0.1:8001" },
      {
        host: "manual.example.com",
        target: "http://127.0.0.1:8002",
        cert_file: "/etc/ssl/m.crt",
        key_file: "/etc/ssl/m.key",
      },
    ]);
    assert.deepEqual(deduced, {
      eligible: ["chat.example.com"],
      skippedWildcards: ["*.blog.example.com"],
    });
    const multiSiteCfg = {
      ...config,
      sites: [{ host: "chat.example.com", target: "http://127.0.0.1:8000" }],
    };
    assert.deepEqual(editAdvanced(multiSiteCfg, { tlsAcmeEnabled: true }), {
      tls: { acme_enabled: true },
    });
  });
});
