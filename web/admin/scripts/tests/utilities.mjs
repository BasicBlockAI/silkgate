import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { loadTsModule } from "./loader.mjs";
import { globals } from "./dom.mjs";
import { messages, metrics } from "./fixtures.mjs";

const { overviewCards, crawlerTraffic } = loadTsModule("../src/utils/overview.ts");
const { randomAlphanumeric } = loadTsModule("../src/utils/random.ts");
const { downloadFile } = loadTsModule("../src/utils/download.ts");

describe("Overview cards", () => {
  it("uses neutral badges when there is no traffic or verification data", () => {
    const [traffic, human, defense] = overviewCards(metrics, messages.overview);
    assert.equal(traffic.badge, messages.overview.pulsePassedLabel + " · —");
    assert.equal(human.badge, messages.overview.zeroClickRateLabel + " · —");
    assert.deepEqual([traffic.tone, human.tone, defense.tone], ["neutral", "neutral", "neutral"]);
  });

  it("distinguishes 60-second traffic from the solved challenge ratio", () => {
    const [traffic, human, defense] = overviewCards({
      ...metrics, recent_60s_passed: 2, recent_60s_intercepted: 1, silent_challenges_solved: 3,
      checkbox_challenges_solved: 1, human_passed_total: 18, exempt_passed_total: 7,
    }, messages.overview);
    assert.deepEqual([traffic.value, traffic.passed, traffic.gated], [3, 66.7, 33.3]);
    assert.equal(human.value, 25);
    assert.equal(human.badge, messages.overview.zeroClickRateLabel + " · 75%");
    assert.equal(defense.badge, messages.overview.originHealthyBadge);
    assert.equal(defense.tone, "ok");
  });

  it("changes the defense badge for origin failures without counting them as blocked traffic", () => {
    const defense = overviewCards({ ...metrics, upstream_errors_total: 7 }, messages.overview)[2];
    assert.equal(defense.badge, messages.overview.originErrorsLabel + " · 7");
    assert.equal(defense.tone, "err");
    assert.equal(defense.value, 0);
  });

  it("returns all six crawler categories with finite zero shares for empty buckets", () => {
    const rows = crawlerTraffic(metrics, messages.botCategories);
    assert.deepEqual(rows.map((row) => row.key), [
      "seo_engines", "social_previews", "ai_search", "ai_coding", "ai_training", "spoofed_bots",
    ]);
    assert.ok(rows.every((row) => row.total === 0 && row.share === 0));
  });

  it("includes allowed, challenged and denied requests in each share", () => {
    const rows = crawlerTraffic({
      ...metrics, ai_coding: { allowed: 2, challenged: 3, denied: 1 },
      social_preview: { allowed: 0, challenged: 1, denied: 1 },
    }, messages.botCategories);
    assert.deepEqual(rows.map((row) => row.share), [0, 25, 0, 75, 0, 0]);
  });
});

describe("Random strings and downloads", () => {
  it("uses the platform CSPRNG for the requested length and alphabet", (context) => {
    const random = context.mock.method(crypto, "getRandomValues");
    assert.equal(randomAlphanumeric(0), "");
    assert.match(randomAlphanumeric(256), /^[A-Za-z0-9]{256}$/);
    assert.ok(random.mock.callCount() > 0);
  });

  it("rejects bytes from the uneven final group and refills from the platform source", (context) => {
    const refill = context.mock.method(crypto, "getRandomValues", (bytes) => bytes.fill(26));
    assert.equal(randomAlphanumeric(4, Uint8Array.of(0, 248, 255, 247, 52)), "A90a");
    assert.equal(refill.mock.callCount(), 1);
  });

  for (const fails of [false, true]) {
    it("revokes the Blob URL after " + (fails ? "a failed click" : "the download starts"), async (context) => {
      let file;
      const order = [];
      const link = { click() {
        order.push("click");
        if (fails) throw new Error("click failed");
      } };
      globals(context, { document: { createElement(name) { assert.equal(name, "a"); return link; } } });
      context.mock.method(URL, "createObjectURL", (blob) => { file = blob; return "blob:local"; });
      context.mock.method(URL, "revokeObjectURL", (url) => order.push(url));
      const download = () => downloadFile("events.json", "[]", "application/json");
      if (fails) assert.throws(download, /click failed/);
      else download();
      assert.equal(link.download, "events.json");
      assert.equal(link.href, "blob:local");
      assert.deepEqual(order, ["click"]);
      assert.ok(file instanceof Blob);
      assert.equal(file.type, "application/json");
      assert.equal(await file.text(), "[]");
      await new Promise((resolve) => setTimeout(resolve, 0));
      assert.deepEqual(order, ["click", "blob:local"]);
    });
  }
});
