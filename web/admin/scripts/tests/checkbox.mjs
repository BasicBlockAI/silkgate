import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { describe, it } from "node:test";
import { setImmediate } from "node:timers/promises";
import { installDom, globals } from "./dom.mjs";
import { loadTsModule } from "./loader.mjs";

const require = createRequire(import.meta.url);
const probe = require.resolve("../../../challenge/probe.ts");
const bridge = require.resolve("../../../challenge/wasm-bridge.ts");
const copy = loadTsModule("../../challenge/locales.ts").VISITOR_LOCALES.en;

// Use the real template and state machine. Replace only the external proof and HTTP boundaries.
async function openGate(context, overrides = {}, responses = []) {
  const document = installDom(context);
  const boot = { level: 2, token: "test", return_to: "/welcome", copy, ...overrides };
  const host = document.createElement("div");
  host.id = "sg-host";
  const script = document.createElement("script");
  script.id = "sg-boot";
  script.textContent = JSON.stringify(boot);
  document.append(host, script);
  const shadow = document.createElement("shadow");
  host.attachShadow = ({ mode }) => {
    assert.equal(mode, "closed");
    return shadow;
  };
  Object.defineProperty(shadow, "innerHTML", {
    set(template) {
      assert.match(template, /role=status/);
      assert.match(template, /prefers-reduced-motion:reduce/);
      for (const tag of ["main", "button", "b", "span", "footer"]) {
        assert.ok(template.includes("<" + tag + ">") || template.includes("<" + tag + " "));
        shadow.append(document.createElement(tag));
      }
      shadow.find("span").append(document.createElement("path"));
      shadow.find("button").setAttribute("role", "checkbox");
    },
  });
  const location = { replace: context.mock.fn(), reload: context.mock.fn() };
  window.location = location;
  globals(context, { location });
  let now = 100;
  context.mock.method(performance, "now", () => now);
  const samples = [];
  const seal = Object.assign(async (challenge, sample) => {
    samples.push({ token: challenge.token, sample });
    return "test-result";
  }, { reset: context.mock.fn(), move: context.mock.fn() });
  const requests = [];
  context.mock.method(globalThis, "fetch", async (url, options) => {
    requests.push({ url, body: JSON.parse(options.body) });
    const response = responses.shift();
    if (response instanceof Error) throw response;
    return Response.json(response ?? { status: "rejected" });
  });

  const original = require.cache[bridge];
  require.cache[bridge] = { exports: { createWasmProbeSealer: async () => seal }, loaded: true };
  try {
    delete require.cache[probe];
    require(probe);
    await setImmediate();
  } finally {
    if (original) require.cache[bridge] = original;
    else delete require.cache[bridge];
    delete require.cache[probe];
  }
  return {
    host, shadow, samples, requests, location, seal,
    button: shadow.querySelector("button"), card: shadow.querySelector("main"),
    advance: (duration) => { now += duration; },
  };
}

describe("Visitor checkbox", () => {
  it("mounts an isolated card with a focused action and optional footer links", async (context) => {
    const { host, card, button, shadow, seal } = await openGate(context, {
      contact_email: "ops@example.org", legal_url: "/legal",
    });
    assert.equal(host.className, "v");
    assert.equal(card.className, "id");
    assert.equal(button.disabled, false);
    assert.equal(document.activeElement, button);
    assert.deepEqual(button.focusOptions, { preventScroll: true });
    assert.equal(shadow.find("b").textContent, copy.confirm);
    assert.equal(seal.reset.mock.callCount(), 1);
    const [contact, legal] = shadow.querySelectorAll("a");
    assert.equal(contact.href, "mailto:ops@example.org");
    assert.equal(legal.href, "/legal");
    assert.equal(legal.textContent, copy.legalDefault);
    assert.equal(legal.rel, "noopener");
  });

  it("leaves the delayed host hidden on a silent pass and redirects once", async (context) => {
    const gate = await openGate(context, { level: 1 }, [{ status: "passed" }]);
    assert.equal(gate.host.className, "");
    assert.equal(gate.button.disabled, true);
    assert.equal(document.activeElement, undefined);
    assert.deepEqual(gate.samples, [{ token: "test", sample: null }]);
    assert.equal(gate.requests[0].url, "/__silkgate/verify");
    assert.deepEqual(gate.location.replace.mock.calls[0].arguments, ["/welcome"]);
  });

  it("focuses an escalated checkbox and uses the replacement challenge for confirmation", async (context) => {
    const gate = await openGate(context, { level: 1 }, [
      { status: "escalate", challenge: { token: "next", level: 2 } }, { status: "passed" },
    ]);
    assert.equal(document.activeElement, gate.button);
    gate.button.emit("click", { detail: 0, isTrusted: true });
    assert.equal(gate.card.className, "ld");
    assert.equal(gate.button.disabled, true);
    await setImmediate();
    assert.equal(gate.card.className, "ok");
    assert.equal(gate.button.getAttribute("aria-checked"), "true");
    assert.equal(gate.requests[1].body.challenge_token, "next");
    await new Promise((resolve) => setTimeout(resolve, 160));
    assert.equal(gate.location.replace.mock.callCount(), 1);
  });

  for (const [pointerType, kind] of [["mouse", 1], ["touch", 2]]) {
    it("encodes a paired " + pointerType + " release once with button-relative geometry", async (context) => {
      const gate = await openGate(context);
      const pointer = { pointerType, clientX: 15, clientY: 30, isTrusted: true };
      gate.advance(300);
      gate.button.emit("pointerdown", pointer);
      gate.advance(50);
      gate.button.emit("pointerup", pointer);
      gate.button.emit("pointerup", pointer);
      gate.button.emit("click", { detail: 1 });
      await setImmediate();
      assert.deepEqual(gate.samples.map(({ sample }) => sample), [[350, 50, 160, 320, 4800, 800, (kind << 8) | 3]]);
    });
  }

  it("forwards trusted motion until submission and releases the listener afterward", async (context) => {
    const { button, seal } = await openGate(context);
    const point = { clientX: 13, clientY: 17 };
    window.emit("pointermove", point);
    window.emit("pointermove", { ...point, isTrusted: true });
    window.emit("pointermove", { isTrusted: true, getCoalescedEvents: () => [point, point] });
    assert.equal(seal.move.mock.callCount(), 3);
    button.emit("click", { detail: 0, isTrusted: true });
    await setImmediate();
    assert.equal(window.listeners.get("pointermove").size, 0);
  });

  for (const key of [" ", "Enter"]) {
    it("activates " + (key === " " ? "Space" : key) + " immediately without duplicate click submission", async (context) => {
      const { button, samples } = await openGate(context);
      button.emit("keydown", { key: "Tab", isTrusted: true });
      button.emit("keydown", { key, isTrusted: true });
      button.emit("click", { detail: 0, isTrusted: true });
      button.emit("keyup", { key, isTrusted: true });
      await setImmediate();
      assert.equal(samples.length, 1);
      assert.equal(samples[0].sample.at(-1), (3 << 8) | 3);
    });
  }

  it("marks an assistive click without a preceding press", async (context) => {
    const { button, samples } = await openGate(context);
    button.emit("click", { detail: 0, isTrusted: true });
    await setImmediate();
    assert.equal(samples[0].sample.at(-1), (3 << 8) | 7);
  });

  it("clears the trust bit after a synthetic press even on a trusted release", async (context) => {
    const { button, samples } = await openGate(context);
    button.emit("pointerdown", { isTrusted: false });
    button.emit("pointerup", { isTrusted: true, pointerType: "mouse", clientX: 10, clientY: 20 });
    await setImmediate();
    assert.equal(samples[0].sample.at(-1) & 2, 0);
  });

  it("announces a failed submission, focuses retry and reloads without resubmitting", async (context) => {
    const gate = await openGate(context, {}, [new Error("offline")]);
    gate.button.emit("click", { detail: 0, isTrusted: false });
    document.activeElement = null;
    await setImmediate();
    assert.equal(gate.samples[0].sample.at(-1) & 2, 0);
    assert.equal(gate.card.className, "er");
    assert.equal(gate.shadow.find("b").textContent, copy.failed);
    assert.equal(document.activeElement, gate.button);
    assert.equal(gate.button.getAttribute("role"), null);
    gate.button.click();
    assert.equal(gate.location.reload.mock.callCount(), 1);
    assert.equal(gate.requests.length, 1);
  });

  it("avoids rendering an action or sending a request for missing boot data", async (context) => {
    const gate = await openGate(context, { token: "" });
    assert.equal(gate.button, null);
    assert.equal(gate.requests.length, 0);
  });

  it("offers retry on a failed silent check without mounting the checkbox", async (context) => {
    const gate = await openGate(context, { level: 1 }, [{ status: "rejected" }]);
    assert.equal(gate.card.className, "er");
    assert.equal(document.activeElement, gate.button);
    assert.equal(gate.seal.reset.mock.callCount(), 0);
  });
});
