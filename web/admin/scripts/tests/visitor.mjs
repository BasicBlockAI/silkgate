import { webcrypto } from "node:crypto";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { here, loadTsModule } from "./loader.mjs";

describe("Visitor challenge and SDK", () => {
  it("computes FNV-1a 64-bit request target hash identically to Rust silkgate-proto", () => {
    const { computeTargetHash64 } = loadTsModule("../../challenge/target-hash.ts");
    // "GET /api/v1/items?page=1" FNV-1a 64-bit vector
    const lowercaseHash = computeTargetHash64("get", "/api/v1/items?page=1");
    const uppercaseHash = computeTargetHash64("GET", "/api/v1/items?page=1");
    const otherPageHash = computeTargetHash64("GET", "/api/v1/items?page=2");
    assert.equal(lowercaseHash, uppercaseHash);
    assert.notEqual(lowercaseHash, otherPageHash);
    assert.equal(lowercaseHash, 18199308800586551931n);
  });

  it("executes sdk.ts + real silkgate_wasm.wasm: signs same-origin fetch/XHR, skips CORS, and auto-retries 403 once", async () => {
    const sdkModule = loadTsModule("../../challenge/sdk.ts");
    const wasmFileBytes = readFileSync(
      resolve(here, "../../../crates/silkgate/assets/silkgate_wasm.wasm"),
    );
    const wasmArrayBuffer = wasmFileBytes.buffer.slice(
      wasmFileBytes.byteOffset,
      wasmFileBytes.byteOffset + wasmFileBytes.byteLength,
    );

    const serverUnix = 1_765_200_050;
    const epochLsb = Math.floor(serverUnix / 3600) & 0xff;
    let sdkInitCalls = 0;
    let shouldFailFirstSignedApiCall = false;
    const capturedCalls = [];

    class MockXmlHttpRequest {
      constructor() {
        this.headers = {};
        this.sentBody = null;
      }
      open(method, url, asyncFlag = true) {
        this.rawMethod = method;
        this.rawUrl = String(url);
        this.rawAsync = asyncFlag;
      }
      setRequestHeader(name, value) {
        this.headers[name.toLowerCase()] = value;
      }
      send(body = null) {
        this.sentBody = body;
        capturedCalls.push({
          transport: "xhr",
          url: this.rawUrl,
          sig: this.headers["x-silkgate-sig"] ?? null,
        });
      }
    }

    const baseFetch = async (input, init) => {
      const urlStr = typeof input === "string" || input instanceof URL ? String(input) : input.url;
      if (urlStr === "/__silkgate/probe.wasm") {
        return new Response(wasmArrayBuffer, { status: 200 });
      }
      if (urlStr === "/__silkgate/sdk-init") {
        sdkInitCalls += 1;
        return new Response(
          JSON.stringify({
            epoch_lsb: epochLsb,
            server_unix: serverUnix,
            k0_hex: sdkInitCalls === 1 ? "0123456789abcdef" : "fedcba9876543210",
            k1_hex: "1122334455667788",
            map_hex: "0706050403020100",
            prog_lo_hex: "1032547698badcfe",
            prog_hi_hex: "efcdab8967452301",
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      const headers = new Headers(init?.headers);
      const sig = headers.get("X-Silkgate-Sig");
      capturedCalls.push({ transport: "fetch", url: urlStr, sig });

      if (shouldFailFirstSignedApiCall) {
        shouldFailFirstSignedApiCall = false;
        return new Response('{"error":"silkgate_signature_required"}', {
          status: 403,
          headers: {
            "x-silkgate-mitigated": "challenge",
            "x-silkgate-sig-error": "1",
          },
        });
      }
      return new Response('{"ok":true}', { status: 200 });
    };

    const mockWindow = {
      fetch: baseFetch,
      location: {
        href: "https://shop.example.com/products",
        origin: "https://shop.example.com",
      },
      navigator: {},
      crypto: webcrypto,
      XMLHttpRequest: MockXmlHttpRequest,
      addEventListener: () => {},
    };

    // Simulate a laptop whose local clock is 900s behind server_unix (verifying clockOffsetSecs alignment):
    const driftedLocalNowMs = () => (serverUnix - 900) * 1000;
    sdkModule.installDynamicApiShield(mockWindow, driftedLocalNowMs);

    // A second installation on the same document must not wrap fetch twice.
    const wrappedFetch = mockWindow.fetch;
    sdkModule.installDynamicApiShield(mockWindow, driftedLocalNowMs);
    assert.equal(mockWindow.fetch, wrappedFetch);

    // 1. Cross-origin CDN & internal /__silkgate/* calls NEVER receive X-Silkgate-Sig (0% CORS impact):
    await mockWindow.fetch("https://cdn.example.net/analytics.js");
    await mockWindow.fetch("/__silkgate/healthz");
    assert.equal(capturedCalls[0].sig, null);
    assert.equal(capturedCalls[1].sig, null);

    // 2. Same-origin API fetch receives a real 64-hex WASM-sealed X-Silkgate-Sig starting with epochLsb:
    const expectedEpochPrefix = epochLsb.toString(16).padStart(2, "0");
    const apiRes = await mockWindow.fetch("/api/v1/items?page=1");
    assert.equal(apiRes.status, 200);
    const firstSig = capturedCalls[2].sig;
    assert.match(firstSig, /^[0-9a-f]{64}$/);
    assert.equal(firstSig.slice(0, 2), expectedEpochPrefix);

    // 3. Simulated 403 + x-silkgate-sig-error: 1 triggers exactly 1 sdk-init refresh and retries cleanly:
    const initCountBeforeRetry = sdkInitCalls;
    shouldFailFirstSignedApiCall = true;
    const retriedRes = await mockWindow.fetch("/api/v1/items?page=2");
    assert.equal(retriedRes.status, 200);
    assert.equal(sdkInitCalls, initCountBeforeRetry + 1);
    assert.notEqual(capturedCalls[3].sig, capturedCalls[4].sig);

    // 4. Same-origin XHR stamps X-Silkgate-Sig synchronously from active context, while cross-origin XHR does not:
    const sameOriginXhr = new MockXmlHttpRequest();
    sameOriginXhr.open("POST", "/api/v1/checkout");
    sameOriginXhr.send('{"sku":1}');
    assert.match(capturedCalls[5].sig, /^[0-9a-f]{64}$/);

    const crossOriginXhr = new MockXmlHttpRequest();
    crossOriginXhr.open("GET", "https://s3.amazonaws.com/bucket/asset.png");
    crossOriginXhr.send();
    assert.equal(capturedCalls[6].sig, null);
  });

  it("preserves ordinary fetch inputs and response status when initialization is unavailable", async () => {
    const { installDynamicApiShield } = loadTsModule("../../challenge/sdk.ts");
    const events = new Map();
    const forwarded = [];
    const host = {
      crypto: webcrypto,
      location: { href: "https://example.test/", origin: "https://example.test" },
      addEventListener: (name, handler) => events.set(name, handler),
      async fetch(input, options) {
        if (String(input).startsWith("/__silkgate/")) return new Response(null, { status: 503 });
        forwarded.push({ input, options });
        return new Response(null, { status: 204 });
      },
    };
    installDynamicApiShield(host);
    events.get("keydown")();
    const request = new Request("https://example.test/status");
    const options = { method: "HEAD" };
    assert.equal((await host.fetch(request)).status, 204);
    const url = new URL("https://example.test/health");
    assert.equal((await host.fetch(url, options)).status, 204);
    assert.deepEqual(forwarded, [{ input: request, options: undefined }, { input: url, options }]);
  });

  it("sends each synchronous and asynchronous XHR exactly once during startup", async () => {
    const { installDynamicApiShield } = loadTsModule("../../challenge/sdk.ts");
    const sent = [];
    class TestRequest {
      open() {}
      send(body) { sent.push(body); }
    }
    const host = {
      crypto: webcrypto, XMLHttpRequest: TestRequest, addEventListener() {},
      location: { href: "https://example.test/", origin: "https://example.test" },
      fetch: async () => new Response(null, { status: 503 }),
    };
    installDynamicApiShield(host);
    const first = new TestRequest();
    first.open("POST", "/status", false);
    first.send("sync");
    const second = new TestRequest();
    second.open("POST", "/status");
    second.send("async");
    assert.deepEqual(sent, ["sync"]);
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(sent, ["sync", "async"]);
  });

  it("halts post-challenge reload loops when cookies are disabled or dropped by proxy", () => {
    const { navigateAfterChallengePass } = loadTsModule("../../challenge/redirect-guard.ts");
    const replacedUrls = [];
    const storageMap = new Map();
    let currentClockMs = 50_000;

    const createHost = (cookieEnabled) => ({
      location: {
        href: "https://shop.example.com/cart",
        replace: (url) => replacedUrls.push(url),
      },
      navigator: { cookieEnabled },
      sessionStorage: {
        getItem: (key) => storageMap.get(key) ?? null,
        setItem: (key, val) => storageMap.set(key, val),
      },
    });

    // 1. Disabled browser cookies halt immediately without infinite-refreshing:
    assert.equal(
      navigateAfterChallengePass("/cart", createHost(false), () => currentClockMs),
      false,
    );
    assert.equal(replacedUrls.length, 0);

    // 2. Normal browser allows up to 2 consecutive redirects within 8s, then trips circuit breaker on 3rd bounce:
    const activeHost = createHost(true);
    assert.equal(
      navigateAfterChallengePass("/cart", activeHost, () => currentClockMs),
      true,
    );
    currentClockMs += 500;
    assert.equal(
      navigateAfterChallengePass("/cart", activeHost, () => currentClockMs),
      true,
    );
    currentClockMs += 500;
    assert.equal(
      navigateAfterChallengePass("/cart", activeHost, () => currentClockMs),
      false,
    );
    assert.deepEqual(replacedUrls, ["/cart", "/cart"]);

    // 3. After >8s window expires, fresh verification redirects normally again:
    currentClockMs += 9_000;
    assert.equal(
      navigateAfterChallengePass("/cart", activeHost, () => currentClockMs),
      true,
    );
    assert.equal(replacedUrls.length, 3);
  });

  it("guards challenge Shadow-DOM markup against HTML5 unquoted self-closing attribute traps", () => {
    const probeSource = readFileSync(resolve(here, "../../challenge/probe.ts"), "utf8");
    // In HTML5 §13.2.5.38, `<tag id=p/>` parses `/` as part of the unquoted attribute (`id="p/"`),
    // causing `#p` queries to return `null` at runtime. Forbid any unquoted `attr=value/>` pattern.
    assert.doesNotMatch(probeSource, /\s[\w-]+=[^"'\s>]+\/>/);
    assert.ok(probeSource.includes("<span>") || probeSource.includes("<span aria-hidden=true><svg"));
    assert.ok(probeSource.includes("<path></path>"));
  });

  it("preserves tab lease and sequence continuity across reloads, isolates duplicated tabs, refreshes XHR epoch, and recovers from transient WASM failure", async () => {
    const { installDynamicApiShield } = loadTsModule("../../challenge/sdk.ts");
    const wasmFileBytes = readFileSync(
      resolve(here, "../../../crates/silkgate/assets/silkgate_wasm.wasm"),
    );
    const wasmArrayBuffer = wasmFileBytes.buffer.slice(
      wasmFileBytes.byteOffset,
      wasmFileBytes.byteOffset + wasmFileBytes.byteLength,
    );

    const makeStorageAdapter = (backingMap) => ({
      getItem: (key) => backingMap.get(key) ?? null,
      setItem: (key, value) => backingMap.set(key, String(value)),
      removeItem: (key) => backingMap.delete(key),
    });
    const tab1StorageMap = new Map();

    let currentUnixSecs = 490_335 * 3_600 - 10; // 10 seconds before hourly epoch boundary
    let failNextWasmFetch = true;
    let sdkInitCalls = 0;

    const makeHost = (storageMap) => {
      const sentXhrSigs = [];
      const sentFetchSigs = [];
      const listeners = new Map();

      class ReloadableXhr {
        constructor() {
          this.headers = {};
        }
        open(method, url, asyncFlag = true) {
          this.method = method;
          this.url = url;
          this.async = asyncFlag;
        }
        setRequestHeader(name, value) {
          this.headers[name.toLowerCase()] = value;
        }
        send() {
          sentXhrSigs.push(this.headers["x-silkgate-sig"] ?? null);
        }
      }

      const fetchImpl = async (input, init) => {
        const urlStr = String(input);
        if (urlStr === "/__silkgate/probe.wasm") {
          if (failNextWasmFetch) {
            failNextWasmFetch = false;
            throw new TypeError("transient_network_error");
          }
          return new Response(wasmArrayBuffer, { status: 200 });
        }
        if (urlStr === "/__silkgate/sdk-init") {
          sdkInitCalls += 1;
          const epochLsb = Math.floor(currentUnixSecs / 3600) & 0xff;
          return new Response(
            JSON.stringify({
              epoch_lsb: epochLsb,
              server_unix: currentUnixSecs,
              k0_hex: "0123456789abcdef",
              k1_hex: "1122334455667788",
              map_hex: "0706050403020100",
              prog_lo_hex: "1032547698badcfe",
              prog_hi_hex: "efcdab8967452301",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        sentFetchSigs.push(new Headers(init?.headers).get("X-Silkgate-Sig"));
        return new Response('{"ok":true}', { status: 200 });
      };

      return {
        host: {
          fetch: fetchImpl,
          location: { href: "https://shop.example.com/app", origin: "https://shop.example.com" },
          crypto: webcrypto,
          sessionStorage: makeStorageAdapter(storageMap),
          XMLHttpRequest: ReloadableXhr,
          addEventListener: (type, cb) => listeners.set(type, cb),
        },
        ReloadableXhr,
        sentXhrSigs,
        sentFetchSigs,
        fireEvent: (type) => listeners.get(type)?.(),
      };
    };

    // 1. L4: Initial pre-warm hits a transient network rejection on `/__silkgate/probe.wasm`,
    //    then recovers cleanly on the subsequent API calls (`seq = 1` fetch, `seq = 2` XHR):
    const firstLoad = makeHost(tab1StorageMap);
    installDynamicApiShield(firstLoad.host, () => currentUnixSecs * 1000);
    await new Promise((resolvePromise) => setImmediate(resolvePromise));
    // Active tab holds its lease in memory (cleared in `sessionStorage`):
    assert.ok(!tab1StorageMap.get("__sg_tab_lease"));

    const firstEpochPrefix = (Math.floor(currentUnixSecs / 3600) & 0xff).toString(16).padStart(2, "0");
    await firstLoad.host.fetch("/api/v1/order");
    assert.equal(firstLoad.sentFetchSigs.length, 1);
    assert.match(firstLoad.sentFetchSigs[0], /^[0-9a-f]{64}$/);
    assert.equal(firstLoad.sentFetchSigs[0].slice(0, 2), firstEpochPrefix);

    const xhr1 = new firstLoad.ReloadableXhr();
    xhr1.open("POST", "/api/v1/order");
    xhr1.send();
    assert.equal(firstLoad.sentXhrSigs.length, 1);
    assert.equal(firstLoad.sentXhrSigs[0].slice(0, 2), firstEpochPrefix);

    // 2. Duplicate Tab while Tab 1 is open: cloning `tab1StorageMap` sees NO checked-in lease,
    //    so Tab 2 mints a distinct `tabId` (zero sequence or tab collision with Tab 1):
    const duplicatedStorageMap = new Map(tab1StorageMap);
    const duplicatedTab = makeHost(duplicatedStorageMap);
    installDynamicApiShield(duplicatedTab.host, () => currentUnixSecs * 1000);
    await duplicatedTab.host.fetch("/api/v1/order");
    assert.notEqual(duplicatedTab.sentFetchSigs[0], firstLoad.sentFetchSigs[0]);

    // 3. H3 Reload Sequence Continuity: `pagehide` on Tab 1 checks in `<tabHex>:3` (`seq 1, 2` used).
    //    Reloading Tab 1 checks out and deletes `__sg_tab_lease`, continuing at `seq = 3` (NOT `seq = 1`!):
    firstLoad.fireEvent("pagehide");
    const leaseAfterFirstUnload = tab1StorageMap.get("__sg_tab_lease");
    assert.ok(leaseAfterFirstUnload && /^[0-9a-f]+:3$/.test(leaseAfterFirstUnload), leaseAfterFirstUnload);
    const [tab1Hex] = leaseAfterFirstUnload.split(":");
    duplicatedTab.fireEvent("pagehide");
    const [dupTabHex] = duplicatedStorageMap.get("__sg_tab_lease").split(":");
    assert.notEqual(dupTabHex, tab1Hex);

    const reloadedTab = makeHost(tab1StorageMap);
    installDynamicApiShield(reloadedTab.host, () => currentUnixSecs * 1000);
    assert.ok(!tab1StorageMap.get("__sg_tab_lease"));
    // Under the exact same timestamp, key schedule, method, and URL, `seq = 3` produces a distinct
    // signature from pre-reload `seq = 1` (`firstLoad.sentFetchSigs[0]`), and advances to `:4` on unload:
    await reloadedTab.host.fetch("/api/v1/order");
    assert.equal(reloadedTab.sentFetchSigs.length, 1);
    assert.notEqual(reloadedTab.sentFetchSigs[0], firstLoad.sentFetchSigs[0]);

    // 4. M9: Advance past the hourly epoch boundary on an XHR-only page -> `peekActiveContext()`
    //    invalidates the stale epoch and refreshes `sdk-init` before sending (`seq = 4`):
    const initsBeforeRollover = sdkInitCalls;
    currentUnixSecs += 30;
    const rolledEpochPrefix = (Math.floor(currentUnixSecs / 3600) & 0xff).toString(16).padStart(2, "0");
    assert.notEqual(rolledEpochPrefix, firstEpochPrefix);

    const xhr2 = new reloadedTab.ReloadableXhr();
    xhr2.open("POST", "/api/v1/order");
    xhr2.send();
    await new Promise((resolvePromise) => setTimeout(resolvePromise, 25));
    assert.equal(sdkInitCalls, initsBeforeRollover + 1);
    assert.equal(reloadedTab.sentXhrSigs.length, 1);
    assert.equal(reloadedTab.sentXhrSigs[0].slice(0, 2), rolledEpochPrefix);

    reloadedTab.fireEvent("pagehide");
    assert.equal(tab1StorageMap.get("__sg_tab_lease"), `${tab1Hex}:5`);
  });
});
