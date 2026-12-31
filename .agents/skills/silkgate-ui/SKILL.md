---
name: silkgate-ui
description: "SilkGate visitor challenge widget and embedded Web Admin UI development, strict bundle budgets, and mandatory multi-language (i18n) architecture. Load whenever editing web/ or admin UI endpoints."
---

# SilkGate Frontend & i18n Development Guide

Apply this guide whenever editing `web/` or Admin UI endpoints. SilkGate ships two **physically isolated** web frontends compiled into the single Rust binary. Never share runtime dependencies that could leak admin bundle weight into the visitor challenge page.

## 1. Two Isolated Targets & Strict Size Budgets

1. **`web/challenge/` (Visitor Gate, One-Click Checkbox & `/__silkgate/sdk.js`)**
   - **Zero UI framework**: Pure vanilla HTML, CSS, TypeScript/JS, and inline/same-origin WASM.
   - **Size & UX budgets**:
     - Initial Challenge HTML + inline JS/CSS template: **`<= 4 KiB`** (`4,096 B`) gzipped (excluding the `<= 16 KiB` WASM probe).
     - Dynamic API SDK (`/__silkgate/sdk.js`): **`<= 3 KiB`** (`3,072 B`) gzipped.
   - **Zero-Flash Rule**: Apply a `200ms` CSS opacity delay before rendering loading indicators so `95%+` of silent verifications (`< 120ms`) complete with zero visual flicker.
   - **Accessibility & Isolation**: Render the Level 2 interactive checkbox inside a closed Shadow Root with full mouse, touch, and keyboard (`Tab` + `Space`/`Enter`) support. Never introduce reflex mini-games.
   - **Enterprise Aesthetics**: Clean, neutral, dark/light adaptive minimal UI. No mascots or novelty art.

2. **`web/admin/` (Embedded Zero-DB Configuration & AI Analytics Panel)**
   - **Size budget**: Total gzipped production output **`<= 120 KiB`** (`122,880 B`) embedded via `rust-embed`, mounted by default under a random secret sub-path on the main listener with mandatory `sgadmin` auth.
   - **Config-as-Source-of-Truth**: Visual toggles map 1:1 to `silkgate.toml` and trigger `0ms` `ArcSwap` hot reload without destroying manual comments/structure.

## 2. Mandatory Multi-Language (i18n) Architecture

Both UIs MUST support internationalization cleanly without heavy runtime i18n libraries:

- **No Hardcoded Display Strings**: Never place raw English or Chinese UI copy directly inside templates or components.
- **Typed Locale Dictionaries**:
  - `web/admin/src/i18n/`: Maintain typed key-identical dictionaries (`en.ts`, `zh-CN.ts`), validated at TypeScript compile time (`satisfies LocaleMessages`) and in `web/admin/scripts/tests/locales.mjs` so missing translations fail `cargo xtask verify` immediately.
  - Auto-detect initial locale from `localStorage` -> `admin.default_locale` -> `navigator.language` (falling back to `en`), and expose a persistent language switcher (`English` / `简体中文`) in the header.
  - `web/challenge/locales.ts`: Server-negotiated 10-language visitor prompt table (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `es`, `fr`, `de`, `pt`, `ru`) injected per request from `Accept-Language` with zero client bundle bloat.

## 3. Modularity, Naming & Component Size Rules

- Split components and visitor-gate modules along natural responsibilities (`api/`, `i18n/`, `components/`, and focused `web/challenge/*.ts` modules); avoid letting any single source file balloon past `~300-350` lines.
- **Bundle-Time Minification Over Manual Abbreviation**: Bundle `web/challenge/*.ts` via `esbuild --bundle --minify` (`web/admin/scripts/build-challenge.mjs`) and `web/admin/` via Vite. Always write full, self-documenting TypeScript identifiers in source files—never hand-minify TypeScript variables into cryptic 1-2 letter names.
- Keep state/formatting helpers focused and unit-testable without DOM mounting where practical.

## 4. Runtime Verification

After modifying interactive UI or challenge flows, run `cargo xtask verify` and, when browser automation (`$agent-browser`) is available, verify real browser rendering, console cleanliness, and dark/light + `en`/`zh-CN` switching.
