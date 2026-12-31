import { existsSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import { gzipSync } from "node:zlib";
import { buildSync } from "esbuild";

const here = dirname(fileURLToPath(import.meta.url));
const probeTsPath = resolve(here, "../../challenge/probe.ts");
const sdkTsPath = resolve(here, "../../challenge/sdk.ts");
const localesTsPath = resolve(here, "../../challenge/locales.ts");
const outHtmlPath = resolve(here, "../../challenge/index.html");
const outSdkJsPath = resolve(here, "../../challenge/sdk.js");
const outLocalesJsonPath = resolve(here, "../../challenge/locales.json");

const bundled = buildSync({
  entryPoints: [probeTsPath],
  bundle: true,
  write: false,
  target: "es2022",
  format: "iife",
  charset: "utf8",
  minify: true,
  legalComments: "none",
});
const minifiedJs = bundled.outputFiles[0].text.trim();

const localesBundle = buildSync({
  entryPoints: [localesTsPath],
  bundle: true,
  write: false,
  target: "es2022",
  format: "cjs",
  charset: "utf8",
});
const cjsModule = { exports: {} };
runInNewContext(localesBundle.outputFiles[0].text, {
  module: cjsModule,
  exports: cjsModule.exports,
  require: createRequire(import.meta.url),
});
const visitorLocales = cjsModule.exports.VISITOR_LOCALES;
const defaultNoscript = visitorLocales.en.noscript;
writeFileSync(outLocalesJsonPath, `${JSON.stringify(visitorLocales, null, 2)}\n`, "utf8");

const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/><meta name="robots" content="noindex,nofollow"/><title>SilkGate</title><style>:root{color-scheme:light dark;--bg:#f8fafc;--fg:#0f172a;--mu:#64748b;--cd:#fff;--bd:#e2e8f0;--ac:#4f46e5}@media(prefers-color-scheme:dark){:root{--bg:#090a0f;--fg:#f1f5f9;--mu:#94a3b8;--cd:#11131a;--bd:#232736;--ac:#818cf8}}body{min-height:100vh;margin:0;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}#sg-host{opacity:0;animation:f .2s .2s forwards}#sg-host.v{opacity:1;animation:none}@media(prefers-reduced-motion:reduce){#sg-host{animation-duration:0s}}.ns{padding:16px}@keyframes f{to{opacity:1}}</style></head><body><noscript><div class="ns">${defaultNoscript}</div></noscript><div id="sg-host"></div><script id="sg-boot" type="application/json">/*__SILKGATE_BOOT__*/</script><script>${minifiedJs}</script></body></html>\n`;

const rawLen = Buffer.byteLength(html, "utf8");
const gzipLen = gzipSync(Buffer.from(html, "utf8")).length;
if (gzipLen > 4096) {
  throw new Error(`Challenge HTML gzipped payload exceeded 4096-byte budget: ${gzipLen} bytes`);
}
writeFileSync(outHtmlPath, html, "utf8");
console.log(
  `[challenge] Built web/challenge/index.html: ${gzipLen} bytes gzipped / ${rawLen} bytes raw (budget <= 4096 bytes gzipped)`,
);

const sdkBundled = buildSync({
  entryPoints: [sdkTsPath],
  bundle: true,
  write: false,
  target: "es2022",
  format: "iife",
  charset: "utf8",
  minify: true,
  legalComments: "none",
});
const sdkJs = `${sdkBundled.outputFiles[0].text.trim()}\n`;
const sdkRawLen = Buffer.byteLength(sdkJs, "utf8");
const sdkGzipLen = gzipSync(Buffer.from(sdkJs, "utf8")).length;
if (sdkGzipLen > 3072) {
  throw new Error(`Dynamic API SDK gzipped payload exceeded 3072-byte budget: ${sdkGzipLen} bytes`);
}
writeFileSync(outSdkJsPath, sdkJs, "utf8");
console.log(
  `[sdk] Built web/challenge/sdk.js: ${sdkGzipLen} bytes gzipped / ${sdkRawLen} bytes raw (budget <= 3072 bytes gzipped)`,
);

const adminAssetsDir = resolve(here, "../dist/assets");
if (existsSync(adminAssetsDir)) {
  for (const name of readdirSync(adminAssetsDir)) {
    if (!name.endsWith(".js") && !name.endsWith(".css")) continue;
    const rawPath = resolve(adminAssetsDir, name);
    const compressed = gzipSync(readFileSync(rawPath), { level: 9 });
    writeFileSync(`${rawPath}.gz`, compressed);
    unlinkSync(rawPath);
  }
}
