import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";

describe("Admin session and subpath contract", () => {
  const { adminApi, LoginRateLimitedError, UnauthorizedError } = loadTsModule("../src/api/client.ts");

  it("posts password changes and distinguishes a typo from an expired session", async (context) => {
    const result = { updated: true, username: "sgadmin" };
    const responses = [
      Response.json(result),
      Response.json({ error: "invalid_current_password" }, { status: 401 }),
      Response.json({ error: "admin_unauthorized" }, { status: 401 }),
      new Response(null, { status: 401 }),
      Response.json({ error: "password_too_long" }, { status: 400 }),
      Response.json({ retry_after_secs: 17 }, { status: 429 }),
    ];
    context.mock.method(globalThis, "fetch", async (url, init) => {
      assert.equal(url, "./api/auth/password");
      assert.equal(init.method, "POST");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.headers.get("x-silkgate-admin"), "1");
      assert.equal(init.headers.get("content-type"), "application/json");
      assert.deepEqual(JSON.parse(init.body), { current_password: " old ", new_password: "new password " });
      return responses.shift();
    });
    const change = () => adminApi.changePassword("", " old ", "new password ");
    assert.deepEqual(await change(), result);
    await assert.rejects(change(), (error) =>
      error.constructor === Error && error.message === "invalid_current_password");
    await assert.rejects(change(), UnauthorizedError);
    await assert.rejects(change(), UnauthorizedError);
    await assert.rejects(change(), { message: "password_too_long" });
    await assert.rejects(change(), (error) => error instanceof LoginRateLimitedError && error.retryAfterSecs === 17);
  });

  it("posts the GeoIP update under the console mount and returns the activated config", async (context) => {
    const config = { geoip: { asn_db_loaded: true, country_db_loaded: true } };
    context.mock.method(globalThis, "fetch", async (url, init) => {
      assert.equal(url, "./api/geoip/update");
      assert.equal(init.method, "POST");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.headers.get("x-silkgate-admin"), "1");
      assert.equal(init.body, undefined);
      return Response.json(config);
    });
    assert.deepEqual(await adminApi.updateGeoIp(""), config);
  });

  it("checks a signed-out session without a protected request at either mount", async (context) => {
    const calls = [];
    context.mock.method(globalThis, "fetch", async (url, init) => {
      calls.push(url);
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.headers.get("x-silkgate-admin"), "1");
      return Response.json({ authenticated: false, auth_required: true, auth_mode: "credentials" });
    });
    assert.equal((await adminApi.fetchSession()).authenticated, false);
    assert.deepEqual(calls, ["./api/auth/session"]);
    for (const mount of ["/", "/example-subpath/"]) {
      assert.equal(new URL(calls[0], "https://example.test" + mount).pathname, mount + "api/auth/session");
    }
  });

  it("keeps 401 responses on other endpoints unauthorized regardless of their body", async (context) => {
    context.mock.method(globalThis, "fetch", async () =>
      Response.json({ error: "invalid_current_password" }, { status: 401 }));
    await assert.rejects(adminApi.fetchConfig(""), UnauthorizedError);
  });

  it("distinguishes invalid credentials and server cooldowns", async (context) => {
    const responses = [
      new Response(null, { status: 401 }),
      Response.json({ retry_after_secs: 12 }, { status: 429 }),
      new Response(null, { status: 429, headers: { "retry-after": "20" } }),
    ];
    context.mock.method(globalThis, "fetch", async (url, init) => {
      assert.equal(url, "./api/auth/login");
      assert.equal(init.method, "POST");
      assert.equal(init.credentials, "same-origin");
      assert.equal(init.headers.get("x-silkgate-admin"), "1");
      return responses.shift();
    });
    await assert.rejects(adminApi.login("sgadmin", "test"), UnauthorizedError);
    for (const seconds of [12, 20]) {
      await assert.rejects(adminApi.login("sgadmin", "test"),
        (error) => error instanceof LoginRateLimitedError && error.retryAfterSecs === seconds);
    }
  });
});
