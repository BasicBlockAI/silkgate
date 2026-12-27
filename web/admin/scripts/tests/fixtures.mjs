import { loadTsModule } from "./loader.mjs";

export const { LOCALES } = loadTsModule("../src/i18n/index.ts");
export const messages = LOCALES.en;

const counts = { allowed: 0, challenged: 0, denied: 0 };
export const metrics = {
  human_passed_total: 0, exempt_passed_total: 0, silent_challenges_solved: 0, checkbox_challenges_solved: 0,
  challenges_rejected: 0, datacenter_escalations_total: 0, cookie_exports_blocked: 0, replays_or_pools_blocked: 0,
  dynamic_sigs_blocked: 0, session_rate_limited_total: 0, upstream_errors_total: 0,
  recent_60s_passed: 0, recent_60s_intercepted: 0, verified_seo: counts, social_preview: counts,
  ai_search: counts, ai_coding: counts, ai_training: counts, spoofed_seo: counts,
};

export const config = {
  upstream_target: "http://example.org", default_locale: "en",
  security: { protection_mode: "enforce", cookie_ttl_secs: 300, allow_ips: [], deny_ips: [], verify_rate_limit_per_min: 0 },
  geoip: { escalate_asns: [], deny_asns: [], escalate_datacenter_asn: true },
  challenge: {}, bots: { ai_coding_rpm: 10, social_preview_rpm: 12 }, bot_feeds_status: {},
  routes: [{ pattern: "/api/*", level: "silent", require_dynamic_sig: true, session_rpm: 42 }],
  gearbox: { enabled: false, sensitivity: "balanced" },
};

export const studio = {
  config, messages, active: true, busy: false, token: "", crawlerJump: 0, tomlJump: 0,
  expired() {}, setDirty() {}, write: (operation) => operation(),
};

export function record(id, address, extra = {}) {
  return {
    id, client_ip: address, path: "/product/" + id, timestamp_unix: 1770000000, user_agent: "Browser",
    method: "GET", asn: null, action: "deny_403", category: "unknown", reason: "example", ...extra,
  };
}
