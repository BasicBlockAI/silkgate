import { existsSync, readFileSync } from "node:fs";
import { createRequire, registerHooks } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { transformSync } from "esbuild";

export const here = resolve(import.meta.dirname, "..");
const require = createRequire(import.meta.url);

// Keep real module URLs so V8 reports per-source coverage and all components share Preact.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith(".") && context.parentURL?.match(/\.tsx?$/)) {
      for (const suffix of [".ts", ".tsx", "/index.ts"]) {
        const candidate = new URL(specifier + suffix, context.parentURL);
        if (existsSync(candidate)) return { shortCircuit: true, url: candidate.href };
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (!url.match(/\.tsx?$/)) return nextLoad(url, context);
    const path = fileURLToPath(url);
    const { code } = transformSync(readFileSync(path, "utf8"), {
      sourcefile: path,
      loader: path.endsWith(".tsx") ? "tsx" : "ts",
      format: "cjs",
      target: "es2022",
      jsx: "automatic",
      jsxImportSource: "preact",
      sourcemap: "inline",
    });
    return { shortCircuit: true, format: "commonjs", source: code };
  },
});

export function loadTsModule(relativePath) {
  return require(resolve(here, relativePath));
}
