import { existsSync, readdirSync, readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { h, ref } from "vue";
import { parse, compileScript } from "vue/compiler-sfc";
import { renderToString } from "vue/server-renderer";

// Render the actual Vue components independently of the generated HTML.
const bundle = await build({
  stdin: {
    contents: `
      export { default as HomeLanding } from "./theme/components/HomeLanding.vue";
      export { default as PublicActivity } from "./theme/components/PublicActivity.vue";
      export { default as ArchitecturePage } from "./theme/components/ArchitecturePage.vue";
      export { default as PlaygroundPage } from "./theme/components/PlaygroundPage.vue";
      export { default as siteConfig } from "./config";
      export * from "./theme/data/landingCopy";
      export * from "./theme/data/architectureCopy";
      export * from "./theme/data/playgroundCopy";
      export * from "./theme/data/showcaseCopy";
      export * from "./theme/data/postureSimulator";
      export * from "./theme/data/forensics";
      export * from "./theme/data/labResult";
      export * from "../../web/admin/src/utils/overview";
      export * from "../../web/admin/src/utils/inspector-helpers";
    `,
    resolveDir: fileURLToPath(new URL("../", import.meta.url)),
  },
  plugins: [{
    name: "vue-pages",
    setup(plugin) {
      plugin.onLoad({ filter: /\.vue$/ }, ({ path }) => {
        const { descriptor } = parse(readFileSync(path, "utf8"), { filename: path });
        const { content } = compileScript(descriptor, { id: path, inlineTemplate: true });
        return { contents: content, loader: "ts" };
      });
    },
  }],
  platform: "node",
  external: ["vue", "vitepress"],
  bundle: true,
  write: false,
});
const localRequire = createRequire(import.meta.url);
const site = { ...localRequire("vitepress"), useData: () => ({ hash: ref(""), isDark: ref(true) }) };
const entry = { exports: {} };
new Function("module", "require", bundle.outputFiles[0].text)(
  entry,
  (id) => id === "vitepress" ? site : localRequire(id),
);
const {
  HomeLanding,
  PublicActivity,
  ArchitecturePage,
  PlaygroundPage,
  LANDING_COPY,
  NAVIGATION_COPY,
  ARCHITECTURE_COPY,
  siteLinks,
  siteConfig,
  resolveEffectiveInterceptAction,
  CHECKBOX_CHALLENGE_TTL_SECS,
  resolveInterceptBadgeTone,
  PLAYGROUND_COPY,
  SHOWCASE_COPY,
  buildSampleShowcasePayload,
  POSTURES,
  simulatePosture,
  postureToml,
  describeInterceptForensics,
  matchShowcaseProbe,
  retryDelay,
  response,
  overviewCards,
  summarizeOverviewFunnel,
} = entry.exports;


test("exempt and verified traffic cannot substitute for solved challenges", () => {
  const { metrics } = buildSampleShowcasePayload();
  metrics.silent_challenges_solved = 0;
  metrics.checkbox_challenges_solved = 0;
  assert.equal(summarizeOverviewFunnel(metrics).zeroClickRatePct, null);
  for (const { overview } of Object.values(SHOWCASE_COPY)) {
    const human = overviewCards(metrics, overview).find((card) => card.kind === "human");
    assert.ok(human.badge.endsWith("—"));
  }
  metrics.checkbox_challenges_solved = 10;
  assert.equal(summarizeOverviewFunnel(metrics).zeroClickRatePct, 0);
  metrics.silent_challenges_solved = 90;
  assert.equal(summarizeOverviewFunnel(metrics).zeroClickRatePct, 90);
});

test("idle windows have neither a pass bar nor an intercept bar", () => {
  const { metrics } = buildSampleShowcasePayload();
  metrics.recent_60s_passed = metrics.recent_60s_intercepted = 0;
  const summary = summarizeOverviewFunnel(metrics);
  assert.equal(summary.recent60sPassPct, 0);
  assert.equal(summary.recent60sInterceptPct, 0);
});

function assertTranslatedShape(original, translation, path) {
  if (typeof original === "string") {
    assert.ok(original.trim(), path);
    assert.ok(typeof translation === "string" && translation.trim(), path);
    return;
  }
  if (typeof original !== "object" || original === null) {
    assert.equal(translation, original, path);
    return;
  }
  assert.equal(Array.isArray(translation), Array.isArray(original), path);
  assert.deepEqual(Object.keys(translation).sort(), Object.keys(original).sort(), path);
  for (const key of Object.keys(original)) {
    assertTranslatedShape(original[key], translation[key], path + "." + key);
  }
}

const dictionaries = { LANDING_COPY, NAVIGATION_COPY, ARCHITECTURE_COPY, PLAYGROUND_COPY, SHOWCASE_COPY };
const chapters = [
  "engine", "wasm-vm", "kinematics", "pass-and-api", "api-shield", "crawlers-gearbox",
];

for (const [name, copy] of Object.entries(dictionaries)) {
  test(name + " has complete matching dictionaries", () => {
    assert.deepEqual(Object.keys(copy).sort(), ["en", "zh-CN"]);
    assertTranslatedShape(copy.en, copy["zh-CN"], name);
  });
}

test("the home hero renders each headline clause in its own span", async () => {
  for (const [locale, first, second] of [
    ["en", "Bot filtering", "for sites and APIs"],
    ["zh-CN", "给网站和 API", "加上防爬规则"],
  ]) {
    const html = await renderToString(h(HomeLanding, { locale }));
    const heading = html.match(/<h1>(.*?)<\/h1>/s)?.[1] ?? "";
    const clauses = Array.from(heading.matchAll(/<span[^>]*>(.*?)<\/span>/gs), (match) => match[1]);
    assert.deepEqual(clauses, [first, second]);
  }
});

test("the product menu and hero lead to localized experiences", () => {
  assert.equal(siteConfig.themeConfig.search, undefined);
  for (const [locale, labels] of [
    ["root", ["Product", "Architecture", "Live Lab", "Docs"]],
    ["zh", ["产品概览", "技术架构", "在线实测", "产品文档"]],
  ]) {
    const base = locale === "zh" ? "/zh" : "";
    const routes = ["/", "/architecture", "/playground", "/docs/"];
    const { nav, search } = siteConfig.locales[locale].themeConfig;
    assert.equal(search, undefined);
    assert.deepEqual(nav.map(({ text }) => text), labels);
    assert.deepEqual(nav.map(({ link }) => link), routes.map((route) => base + route));
    const links = siteLinks(base ? "zh-CN" : "en");
    assert.equal(links.architecture, nav[1].link);
    assert.equal(links.playground, nav[2].link);
    assert.equal(links.docs, nav[3].link);
  }
});

test("both manuals link eight local guides in task order", () => {
  const guides = ["", "modes", "onboarding", "configuration", "api-shield", "bots-and-geoip", "faq", "security-model"];
  for (const [locale, base, headings] of [
    ["root", "/docs/", ["Getting Started & Console", "Policy & Protection Guides", "Architecture & Troubleshooting"]],
    ["zh", "/zh/docs/", ["快速接入与控制台", "场景化防护方案", "兼容性与架构参考"]],
  ]) {
    const groups = siteConfig.locales[locale].themeConfig.sidebar[base];
    assert.deepEqual(groups.map(group => group.text), headings);
    assert.deepEqual(groups.map(group => group.items.length), [3, 3, 2]);
    const items = groups.flatMap(group => group.items);
    assert.deepEqual(items.map(item => item.link), guides.map(slug => base + slug));
    for (const { text, link } of items) {
      const path = link.slice(1) + (link === base ? "index" : "");
      const source = new URL("../../" + path + ".md", import.meta.url);
      const markdown = readFileSync(source, "utf8");
      assert.equal(markdown.split("\n")[0], "# " + text);
      assert.equal(/\p{Script=Han}/u.test(text), locale === "zh");
      const built = new URL("../dist/" + path + ".html", import.meta.url);
      assert.ok(existsSync(built), "Build the site before checking " + path);
      if (locale === "zh") {
        const english = readFileSync(new URL("../../" + path.slice(3) + ".md", import.meta.url), "utf8");
        assert.deepEqual(policyExamples(markdown), policyExamples(english), path);
      }
    }
  }
});

function policyExamples(markdown) {
  return [...markdown.matchAll(/`{3}toml\n([\s\S]*?)\n`{3}/g)].map(match => match[1]);
}

function assertBrief(locale, value, characters, words) {
  const length = locale === "en" ? value.trim().split(/\s+/).length : Array.from(value).length;
  assert.ok(length <= (locale === "en" ? words : characters), value);
}

test("each chapter pairs two outcomes with three specs and keeps the diagrams prominent", async () => {
  for (const [locale, copy] of Object.entries(ARCHITECTURE_COPY)) {
    const html = await renderToString(h(ArchitecturePage, { locale }));
    assert.doesNotMatch(html, /<d[ldt]\b/);
    assert.equal(html.match(/class="contrast"/g)?.length, chapters.length);
    assert.equal(html.match(/class="spec-pills"/g)?.length, chapters.length);
    for (const chapter of copy.sections) {
      assertBrief(locale, chapter.title, 18, 9);
      assertBrief(locale, chapter.summary, 38, 22);
      assert.deepEqual(Object.keys(chapter.contrast), ["old", "silk"]);
      for (const pair of Object.values(chapter.contrast)) {
        assert.equal(pair.length, 2);
        for (const text of pair) assertBrief(locale, text, 18, 12);
      }
      assert.equal(chapter.pills.length, 3);
      for (const pill of chapter.pills) assertBrief(locale, pill, 12, 4);
    }
    const posters = copy.sections.flatMap(({ title, summary, contrast, pills }) =>
      [title, summary, ...contrast.old, ...contrast.silk, ...pills]).join(" ");
    const size = locale === "en" ? posters.split(/\s+/).length : Array.from(posters.replace(/\s/g, "")).length;
    assert.ok(size <= (locale === "en" ? 706 : 1901) * 0.35, locale + " poster length " + size);
  }
});

test("pipeline, size notes and traffic captions stay short in both languages", () => {
  for (const [locale, home] of Object.entries(LANDING_COPY)) {
    for (const flow of home.flows) assertBrief(locale, flow.detail, 24, 14);
    for (const note of [home.gzipNote, home.engine.note]) assertBrief(locale, note, 28, 14);
    const lab = PLAYGROUND_COPY[locale];
    for (const key of ["officePass", "officeFree", "officeSlow", "mobilePass", "mobileBound",
      "copiedBlock", "copiedLog", "poolBound", "poolLimit", "poolPass"]) {
      assertBrief(locale, lab[key], 28, 16);
    }
    for (const key of ["modelNote", "timing", "gesture", "quota"]) assertBrief(locale, lab[key], 32, 16);
  }
});

test("the overview and inspector share localized headings and distinct method and path cells", async () => {
  for (const [locale, copy] of Object.entries(SHOWCASE_COPY)) {
    const { intercepts } = buildSampleShowcasePayload();
    const html = await renderToString(h("div", [false, true].map(searchable =>
      h(PublicActivity, { locale, t: copy, items: intercepts, sample: true, searchable }))));
    assert.deepEqual(copy.columns, locale === "en"
      ? ["Time", "Request", "Source Network", "Trigger Signal", "Outcome"]
      : ["时间", "请求路径", "来源网络", "触发原因", "处置结果"]);
    const headings = [...html.matchAll(/<div class="activity-head" aria-hidden="true">(.*?)<\/div>/gs)];
    assert.equal(headings.length, 2);
    for (const [, heading] of headings) {
      assert.deepEqual([...heading.matchAll(/<span>(.*?)<\/span>/g)].map(match => match[1]), [...copy.columns, ""]);
    }
    for (const { method, path } of intercepts) {
      const cells = '<span class="method">' + method + '</span><span class="path-text">' + path + '</span>';
      assert.equal(html.split(cells).length, 3, path);
    }
  }
});

test("short card copy, three magnitude charts and seven rows of compact verdicts", () => {
  for (const [locale, home] of Object.entries(LANDING_COPY)) {
    const architecture = ARCHITECTURE_COPY[locale];
    assert.deepEqual(architecture.sections.map(({ id }) => id), chapters);
    assert.equal(architecture.crawlers.length, 6);
    assert.equal(architecture.stack.length, 4);
    if (locale === "zh-CN") {
      for (const text of [home.heroSub, home.engine.summary, home.timing.summary, home.network.summary, home.kernel.summary]) {
        assert.ok(text.length <= 42, text);
      }
    }
    const { columns, rows, metrics } = home.comparison;
    assert.equal(columns.length, 5);
    assert.match(columns.at(-1), /SilkGate/);
    assert.deepEqual(metrics.map(metric => metric.bars.map(bar => bar[3])), [[1.5, 65, 100], [100, 3], [4, 100]]);
    assert.equal(rows.length, 7);
    for (const [dimension, ...cells] of rows) {
      assert.equal(cells.length, 4, dimension);
      for (const [tone, label] of cells) {
        assert.ok(["ok", "warn", "err"].includes(tone));
        assert.ok(locale === "en" ? label.split(/\s+/).length <= 8 : label.length <= 16, label);
      }
    }
    for (const metric of ["< 15 ms", "200 ms", "429", "403", "2,048", "FCrDNS", "~100 ns", "< 10 MiB", "< 20 MiB", "< 50 MiB"]) {
      assert.ok(JSON.stringify(home.comparison).includes(metric), metric);
    }
  }
});

test("both inspectors explain the seals and preserve the customer guarantees", async () => {
  for (const [locale, copy] of Object.entries(ARCHITECTURE_COPY)) {
    const html = (await renderToString(h(ArchitecturePage, { locale }))).replaceAll("&amp;", "&").replaceAll("&lt;", "<");
    const { pass, replay, figures } = copy;
    assert.equal(pass.layers.length, 4);
    assert.equal(new Set(pass.layers.map(layer => layer.name)).size, 4);
    for (const { name, detail } of pass.layers) {
      assert.ok(name && detail && html.includes(name), name);
    }
    assert.match(pass.clients[0], /Wi-Fi ↔ 5G/);
    assert.match(pass.clients[1], /curl/);
    assert.match(pass.results[1], /403/);
    assert.equal(figures.contexts.length, 2);
    for (const context of figures.contexts) assert.ok(html.includes(context));
    assert.equal(replay.path[1], locale === "en" ? "Target URL & Query Seal" : "请求目标与参数密封");
    assert.ok(html.includes('aria-label="' + replay.signing + '"'));
    for (const step of replay.path) assert.ok(html.includes(step), step);
    for (const verdict of [replay.duplicate, replay.mismatch, replay.stale]) assert.match(verdict, /403/);
    for (const term of ["ArcSwap", "SSE", "< 20 MiB", "< 16 KiB", "< 4 KiB", "200 ms", "95%", "WCAG", "AEAD", "AES-256-GCM",
      "ClientHello", "session_id", "session_rpm", "X-Silkgate-Sig", "2,048", "~150 ns", "Dual-EWMA", "FCrDNS", "CIDR"]) {
      assert.ok(html.includes(term), locale + " " + term);
    }
  }
});

test("pages own their respective visualizations in both languages", async () => {
  for (const locale of Object.keys(LANDING_COPY)) {
    const home = await renderToString(h(HomeLanding, { locale }));
    const tech = await renderToString(h(ArchitecturePage, { locale }));
    const labs = await renderToString(h(PlaygroundPage, { locale }));
    for (const marker of ['id="live-console"', 'id="comparison"', 'class="capacity"', 'class="sg-gateway"', 'class="sg-bento"']) {
      assert.ok(home.includes(marker), marker);
      assert.ok(!tech.includes(marker), marker);
    }
    for (const marker of ['class="kernel-stack"', 'class="technical memory"',
      'class="technical pass-map"', 'class="technical replay"', 'class="figure wasm-vm"']) {
      assert.ok(tech.includes(marker), marker);
      assert.ok(!home.includes(marker), marker);
    }
    assert.equal(home.match(/scope="col"/g)?.length, 5);
    assert.equal(home.match(/scope="row"/g)?.length, 7);
    assert.equal(labs.match(/class="sg-lab-title"/g)?.length, 3);
    assert.equal(labs.match(/data-lane=/g)?.length, 5);
    assert.doesNotMatch(labs, /<pre/);
    const links = siteLinks(locale);
    for (const link of [links.playground, links.architecture]) assert.ok(home.includes('href="' + link + '"'));
    assert.ok(labs.includes('href="' + links.console + '"'));
    assert.ok(labs.includes('href="' + links.docs + 'configuration"'));
  }
});

test("release sizes and stage timings agree across both locales", () => {
  for (const { stats, assets } of Object.values(LANDING_COPY)) {
    assert.deepEqual(stats.map(({ num }) => num), ["< 15 ms", "~100 ns", "< 10 MiB", "< 20 MiB"]);
    assert.match(stats[3].note, /< 50 MiB/);
    assert.deepEqual(assets.map(({ size }) => size), ["< 16 KiB", "< 4 KiB", "< 2 KiB", "< 100 KiB"]);
  }
});

test("pipeline covers four decisions and keeps stage timings separate from network time", () => {
  for (const { flows } of Object.values(LANDING_COPY)) {
    assert.deepEqual(flows.map(({ id }) => id), ["browser", "scraper", "cookie", "api"]);
    assert.deepEqual(flows.map(({ status }) => status), ["200", "403", "403", "200"]);
    for (const flow of flows) {
      assert.equal(flow.stages.length, 3);
      assert.ok(flow.detail && flow.cost && flow.measure);
    }
    assert.deepEqual(flows.map(({ cost }) => cost), ["< 15 ms", "0", "~100 ns", "~150 ns"]);
    assert.match(flows[1].name, /crawler|爬虫/i);
    assert.match(flows[2].name, /curl/);
    assert.match(flows[3].stages[1][1], /~100 ns/);
  }
});

test("locale choice follows page routes and preserves deep links without redirecting the API", () => {
  const { head, appearance } = siteConfig;
  assert.equal(appearance, "dark");
  const script = head.find(([tag, , code]) => tag === "script" && code?.includes("silkgate_site_locale"));
  const navigate = new Function("location", "localStorage", script[2]);
  const storage = new Map([["silkgate_site_locale", "en"]]);
  const localStorage = { getItem: (key) => storage.get(key), setItem: (key, value) => storage.set(key, value) };
  function visit(pathname) {
    let redirected;
    navigate({ pathname, search: "?ref=home", hash: "#wasm-vm", replace: (url) => { redirected = url; } }, localStorage);
    return redirected;
  }
  assert.equal(visit("/architecture"), undefined);
  assert.equal(visit("/zh/architecture"), undefined);
  assert.equal(storage.get("silkgate_site_locale"), "zh-CN");
  for (const path of ["/architecture", "/playground", "/docs/", "/docs/configuration"]) {
    assert.equal(visit(path), "/zh" + path + "?ref=home#wasm-vm");
    assert.equal(visit("/zh" + path), undefined);
  }
  assert.equal(visit("/"), "/zh/?ref=home#wasm-vm");
  assert.equal(visit("/zh/"), undefined);
  for (const path of ["/playground/api/whoami", "/playground/gate/checkbox", "/__silkgate/sdk.js"]) {
    assert.equal(visit(path), undefined);
  }
});

test("inspector distinguishes pending, passed, failed and abandoned checks in both locales", () => {
  const sample = buildSampleShowcasePayload();
  assert.ok(sample.intercepts.every((item) => item.client_ip === "*.*.*.*"));
  for (const [action, elapsed, tone] of [
    ["challenge_silent", 1, "warn"],
    ["passed_checkbox", 2, "ok"],
    ["failed_challenge", 3, "err"],
    ["challenge_checkbox", CHECKBOX_CHALLENGE_TTL_SECS + 1, "neutral"],
  ]) {
    const resolved = resolveEffectiveInterceptAction(action, 0, elapsed);
    assert.equal(resolveInterceptBadgeTone(resolved), tone);
    for (const { intercepts } of Object.values(SHOWCASE_COPY)) assert.ok(intercepts.actions[resolved]);
  }
});

test("posture presets preserve the expected entry, quota and safety trade-offs", () => {
  for (const [gear, entry, rpm, bound, office, abuse] of [
    ["observe", "observe", 120, false, 100, 0],
    ["balanced", "silent", 120, false, 100, 95],
    ["strict", "checkbox", 30, false, 100, 99],
    ["lockdown", "checkbox", 10, true, 56, 100],
  ]) {
    const policy = POSTURES[gear];
    assert.deepEqual(policy, { entry, sessionRpm: rpm, strictIp: bound, cloudStepUp: true, blockAiTraining: true });
    const result = simulatePosture(policy);
    assert.equal(result.scores.office, office);
    assert.equal(result.scores.abuse, abuse);
    assert.equal(result.clicks, Number(entry === "checkbox"));
    assert.equal(result.scores.saved, Math.round(100 * result.stopped / result.incoming));
    assert.equal(result.lanes.copied.blocked, gear === "observe" ? 0 : 1200);
    const toml = postureToml(policy);
    assert.ok(toml.includes('protection_mode = "' + (gear === "observe" ? "observe" : "enforce") + '"'));
    assert.ok(toml.includes('level = "' + (entry === "checkbox" ? entry : "silent") + '"'));
    assert.ok(toml.includes("session_rpm = " + rpm));
    assert.ok(toml.includes("strict_ip_binding = " + bound));
    assert.match(toml, /\[\[routes\]\]\npattern = "\/api\/checkout"/);
    assert.match(toml, /require_dynamic_sig = true/);
  }
});

test("all rate choices split a shared pass independently from 20 office quotas", () => {
  for (const [sessionRpm, allowed, gated, employees] of [
    [10, 10, 230, 200], [30, 30, 210, 360], [120, 120, 120, 360], [600, 240, 0, 360],
  ]) {
    const policy = { ...POSTURES.balanced, sessionRpm };
    const { lanes } = simulatePosture(policy);
    assert.deepEqual(lanes.pool, { total: 240, allowed, gated, blocked: 0 });
    assert.deepEqual(lanes.office, { total: 360, allowed: employees, gated: 360 - employees, blocked: 0 });
    assert.equal(lanes.mobile.gated, 0);
    const strict = simulatePosture({ ...policy, strictIp: true });
    assert.equal(strict.lanes.mobile.gated, 1);
    assert.equal(strict.lanes.pool.blocked, 240);
    assert.deepEqual(strict.lanes.office, lanes.office);
  }
});

test("all control combinations conserve traffic and match the policy preview", () => {
  for (const entry of ["observe", "silent", "checkbox"]) {
    for (const sessionRpm of [10, 30, 120, 600]) {
      for (const flags of Array.from({ length: 8 }, (_, index) => index)) {
        const strictIp = !!(flags & 1), cloudStepUp = !!(flags & 2), blockAiTraining = !!(flags & 4);
        const policy = Object.freeze({ entry, sessionRpm, strictIp, cloudStepUp, blockAiTraining });
        const model = simulatePosture(policy);
        assert.deepEqual(simulatePosture(policy), model);
        assert.equal(model.incoming, 2846);
        for (const lane of Object.values(model.lanes)) {
          assert.equal(lane.allowed + lane.gated + lane.blocked, lane.total);
          if (entry === "observe") assert.equal(lane.allowed, lane.total);
        }
        const { crawlers } = model.lanes;
        assert.ok(crawlers.allowed >= 60);
        assert.equal(crawlers.gated, entry === "checkbox" || (entry === "silent" && cloudStepUp) ? 20 : 0);
        assert.equal(crawlers.blocked, entry === "observe" ? 0 : blockAiTraining ? 960 : 800);
        const toml = postureToml(policy);
        assert.ok(toml.includes("escalate_datacenter_asn = " + cloudStepUp));
        assert.ok(toml.includes('ai_training = "' + (blockAiTraining ? "deny" : "allow") + '"'));
        assert.ok(toml.includes("session_rpm = " + sessionRpm));
        assert.ok(toml.includes("strict_ip_binding = " + strictIp));
      }
    }
  }
});

test("forensics explains the signal and actual outcome in a single localized sentence", () => {
  for (const [category, reason, action, english, chinese] of [
    ["spoofed_seo", "fcrdns_or_cidr_failed", "deny_403", /DNS.*403.*origin/, /反向域名（FCrDNS）与官方网段核验均未通过.*HTTP 403.*未触达源站/],
    ["ai_training", "bot_category_policy", "deny_403", /training.*403/, /AI 训练语料抓取管控策略.*HTTP 403.*未触达源站/],
    ["ai_coding", "bot_category_challenge", "challenge_checkbox", /reader.*one click/, /AI 阅读器或编程助手.*一键确认.*暂不回源/],
    ["api_shield", "missing_dynamic_sig", "sig_403_json", /signature.*403.*origin/, /未携带一次性请求签名.*HTTP 403.*未转发至后端源站/],
    ["api_shield", "invalid_dynamic_sig_mac", "sig_403_json", /signature.*403/, /动态签名.*目标路径或参数不匹配.*HTTP 403/],
    ["api_shield", "dynamic_sig_replay_blocked", "sig_403_json", /sequence.*403/, /签名序号已被使用.*防重放.*HTTP 403/],
    ["api_shield", "session_rate_limited", "rate_limit_429", /quota.*429.*other sessions/, /配额上限.*HTTP 429 限频.*其他人不受影响/],
    ["api_shield", "session_rpm_exceeded", "observe_rate_429", /quota.*Observe.*through/, /配额上限.*观察模式（Observe）.*照常通行回源/],
    ["cookie_integrity", "cookie_proto_mismatch", "api_403_json", /TLS.*403/, /TLS 握手特征.*通行凭证绑定信息不符.*HTTP 403/],
    ["cookie_integrity", "", "failed_challenge", /integrity.*failed.*origin/, /通行凭证.*AEAD 完整性校验.*校验失败.*边缘直接阻断.*零回源消耗/],
    ["visitor", "datacenter_asn_escalated", "passed_checkbox", /data center.*accepted.*click/, /云数据中心网段.*一次点击确认后即正常通过/],
    ["visitor", "datacenter_asn_escalated", "abandoned_challenge", /data center.*expired/, /云数据中心网段.*验证超时未完成.*阻断在源站之外/],
    ["visitor", "datacenter_asn_escalated", "abandoned_checkbox", /data center.*expired/, /云数据中心网段.*验证超时未完成.*阻断在源站之外/],
    ["visitor", "missing_cookie", "passed_silent", /without a pass.*verified/, /尚未持有通行凭证.*已在边缘完成无感环境核验并放行/],
    ["visitor", "missing_cookie", "challenge_silent", /checking the browser/, /尚未持有通行凭证.*正在执行浏览器无感环境核验.*通过后自动放行回源/],
  ]) {
    for (const [locale, pattern] of [["en", english], ["zh-CN", chinese]]) {
      const text = describeInterceptForensics({ category, reason }, action, locale);
      assert.match(text, pattern);
      assert.equal(text.match(/[.!?。！？]/g)?.length, 1);
      if (locale === "zh-CN") assert.match(text, /。$/);
    }
  }
});

test("the live highlight prefers the exact query and ignores old or unrelated events", () => {
  const path = "/playground/api/shield?showcase_probe=100000";
  const probe = { started: 100000, path, previous: new Set([1]) };
  const row = { ...buildSampleShowcasePayload().intercepts[0], timestamp_unix: 100, uid: 1 };
  const unrelated = [row, { ...row, uid: 2, timestamp_unix: 99 }, { ...row, uid: 3, path: "/other" },
    { ...row, uid: 4, timestamp_unix: 115 }, { ...row, uid: 5, action: "observe_sig_403" }];
  assert.equal(matchShowcaseProbe(unrelated, probe), undefined);
  const recent = [...unrelated, { ...row, uid: 6, timestamp_unix: 102 }, { ...row, uid: 7 }];
  assert.equal(matchShowcaseProbe(recent, probe).uid, 6);
  assert.equal(matchShowcaseProbe([...recent, { ...row, uid: 8, path }], probe).uid, 8);
});

test("lab readouts keep the real status and retry header without retaining private response data", () => {
  const limited = response(new Response("{}", { status: 429, headers: { "Retry-After": "13" } }), performance.now());
  assert.equal(retryDelay(limited), "13");
  assert.equal("body" in limited, false);
  assert.equal(retryDelay({ status: 200, burst: [limited, { status: 200, retry: null }] }), "13");
  assert.equal(retryDelay({ status: 429 }), undefined);
});

test("Vue display copy and accessible labels come from the dictionaries", () => {
  const components = new URL("../theme/components/", import.meta.url);
  function checkNode(node, name) {
    if (node.type === 2) assert.doesNotMatch(node.content, /[\p{L}\p{N}]/u, name);
    for (const attribute of node.props ?? []) {
      if (attribute.type === 6 && ["alt", "title", "placeholder", "aria-label"].includes(attribute.name)) {
        assert.ok(!attribute.value?.content, name);
      }
    }
    for (const child of node.children ?? []) checkNode(child, name);
  }
  for (const name of readdirSync(components).filter(name => name.endsWith(".vue"))) {
    const { descriptor } = parse(readFileSync(new URL(name, components), "utf8"));
    checkNode(descriptor.template.ast, name);
  }
});

test("agent discovery files and raw Markdown documentation mirrors resolve in dist", () => {
  const distUrl = (rel) => new URL("../dist/" + rel, import.meta.url);
  for (const rel of [
    "robots.txt",
    "sitemap.xml",
    "llms.txt",
    "llms-full.txt",
    "docs/architecture.md",
    "docs/index.md",
    "zh/docs/index.md",
  ]) {
    assert.ok(existsSync(distUrl(rel)), "Missing built agent asset: " + rel);
    const text = readFileSync(distUrl(rel), "utf8").trim();
    assert.ok(text.length > 100, "Unexpectedly short agent asset: " + rel);
    assert.ok(!/^<!doctype html/i.test(text), "Agent asset resolved to HTML shell: " + rel);
  }

  const llms = readFileSync(distUrl("llms.txt"), "utf8");
  const sitemap = readFileSync(distUrl("sitemap.xml"), "utf8");
  const urls = [
    ...Array.from(llms.matchAll(/https:\/\/silkgate\.io(\/[^\s)`]*)/g), (m) => m[1]),
    ...Array.from(sitemap.matchAll(/<loc>https:\/\/silkgate\.io(\/[^<]*)<\/loc>/g), (m) => m[1]),
  ];
  assert.ok(urls.length >= 40, "Expected comprehensive silkgate.io URLs in llms.txt & sitemap.xml");

  for (const urlPath of urls) {
    const clean = urlPath.replace(/^\//, "");
    const candidates = clean === ""
      ? ["index.html"]
      : clean.endsWith("/")
        ? [clean + "index.html"]
        : [clean, clean + ".html", clean + "/index.html"];
    assert.ok(
      candidates.some((rel) => existsSync(distUrl(rel))),
      "Unresolved silkgate.io URL in llms.txt/sitemap.xml: " + urlPath,
    );
  }
});
