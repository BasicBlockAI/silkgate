import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { here } from "./loader.mjs";

describe("Console accessibility", () => {
  const css = readFileSync(resolve(here, "../src/styles.css"), "utf8");
  const luminance = (color) => {
    const [red, green, blue] = color.match(/[a-f\d]{2}/gi).map((hex) => {
      const channel = parseInt(hex, 16) / 255;
      return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
  };

  for (const [theme, selector] of [["light", ":root {"], ["dark", ':root[data-theme="dark"] {']]) {
    it(`keeps ${theme} text and badges above 4.5:1 on their backgrounds`, () => {
      const block = css.split(selector)[1].split("}")[0];
      const palette = Object.fromEntries(
        [...block.matchAll(/--([\w-]+):\s*(#[\da-f]{6});/gi)].map(([, name, color]) => [name, luminance(color)]),
      );
      const check = (ink, background) => {
        const low = Math.min(palette[ink], palette[background]);
        const high = Math.max(palette[ink], palette[background]);
        const ratio = (high + 0.05) / (low + 0.05);
        assert.ok(ratio >= 4.5, `${ink} on ${background} has contrast ${ratio.toFixed(2)}:1`);
      };
      for (const ink of ["fg", "fg-secondary", "muted", "accent", "ok", "warn", "err"]) {
        for (const background of ["bg", "surface", "surface-alt", "surface-hover"]) check(ink, background);
      }
      for (const tone of ["accent", "ok", "warn", "err"]) {
        for (const ink of [tone, "fg", "fg-secondary", "muted"]) check(ink, tone + "-bg");
      }
      check("primary-fg", "primary");
    });
  }
});
