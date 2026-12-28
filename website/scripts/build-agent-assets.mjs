// Post-build generator emitting raw Markdown documentation mirrors (`/docs/*.md`, `/zh/docs/*.md`)
// and the single-file `/llms-full.txt` reference into `website/.vitepress/dist/` so AI agents and
// CLI tools always read exact, zero-drift documentation alongside VitePress HTML pages.

import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const websiteDir = resolve(scriptDir, "..");
const repoRoot = resolve(websiteDir, "..");
const distDir = resolve(websiteDir, ".vitepress/dist");

const docSlugs = [
  "index",
  "modes",
  "onboarding",
  "configuration",
  "api-shield",
  "bots-and-geoip",
  "faq",
  "security-model",
];

mkdirSync(resolve(distDir, "docs"), { recursive: true });
mkdirSync(resolve(distDir, "zh/docs"), { recursive: true });

const sections = [
  "# SilkGate — Complete Documentation & Configuration Reference (`llms-full.txt`)",
  "",
  "Source repository: https://github.com/BasicBlockAI/silkgate",
  "Concise index:     https://silkgate.io/llms.txt",
  "",
  "========================================================================",
  "SECTION 1: OVERVIEW (`README.md`)",
  "========================================================================",
  "",
  readFileSync(resolve(repoRoot, "README.md"), "utf8").trim(),
];

for (const slug of docSlugs) {
  const srcEn = resolve(websiteDir, "docs", `${slug}.md`);
  const dstEn = resolve(distDir, "docs", `${slug}.md`);
  copyFileSync(srcEn, dstEn);
  sections.push(
    "",
    "========================================================================",
    `SECTION 2 (EN): /docs/${slug}.md`,
    "========================================================================",
    "",
    readFileSync(srcEn, "utf8").trim(),
  );
}

const archSrc = resolve(repoRoot, "docs/architecture.md");
copyFileSync(archSrc, resolve(distDir, "docs/architecture.md"));
sections.push(
  "",
  "========================================================================",
  "SECTION 3: STARTER CONFIGURATION (`deploy/silkgate.example.toml`)",
  "========================================================================",
  "",
  "```toml",
  readFileSync(resolve(repoRoot, "deploy/silkgate.example.toml"), "utf8").trim(),
  "```",
  "",
  "========================================================================",
  "SECTION 4: ARCHITECTURE & WIRE FORMAT (`docs/architecture.md`)",
  "========================================================================",
  "",
  readFileSync(archSrc, "utf8").trim(),
);

for (const slug of docSlugs) {
  const srcZh = resolve(websiteDir, "zh/docs", `${slug}.md`);
  const dstZh = resolve(distDir, "zh/docs", `${slug}.md`);
  copyFileSync(srcZh, dstZh);
  sections.push(
    "",
    "========================================================================",
    `SECTION 5 (ZH-CN): /zh/docs/${slug}.md`,
    "========================================================================",
    "",
    readFileSync(srcZh, "utf8").trim(),
  );
}

writeFileSync(resolve(distDir, "llms-full.txt"), sections.join("\n") + "\n", "utf8");
