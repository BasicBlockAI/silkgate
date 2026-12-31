import type { SiteLocale } from "./landingCopy";
import { SHOWCASE_COPY, type PublicInterceptItem, type ShowcaseLocaleCopy } from "./showcaseCopy";

const reasons: Record<string, keyof ShowcaseLocaleCopy["signals"]> = {
  invalid_dynamic_sig_mac: "mismatch", invalid_dynamic_sig_claims: "mismatch", malformed_dynamic_sig: "malformed",
  dynamic_sig_replay_blocked: "repeated", cookie_expired: "expired",
  cookie_expired_refresh: "expired", missing_dynamic_sig: "missing", session_rate_limited: "quota", session_rpm_exceeded: "quota",
  cookie_proto_mismatch: "profile", cookie_integrity: "cookie", datacenter_asn_escalated: "cloud",
  country_escalated: "country", non_target_country_escalated: "country", country_step_up_checkbox_required: "country",
  country_denied: "country", non_target_country_denied: "country",
  missing_cookie: "first", step_up_checkbox_required: "route", fcrdns_or_cidr_failed: "spoofed",
};
const categories: Record<string, keyof ShowcaseLocaleCopy["signals"]> = {
  spoofed_seo: "spoofed", ai_training: "training", ai_coding: "reader",
  cookie_integrity: "cookie", api_shield: "api", geoip_policy: "country",
};
const actions: Record<string, keyof ShowcaseLocaleCopy["decisions"]> = {
  passed_silent: "silent", passed_checkbox: "clicked", failed_challenge: "failed",
  challenge_silent: "pending", challenge_checkbox: "waiting", deny_403: "blocked",
  api_403_json: "rejected", sig_403_json: "rejected", rate_limit_429: "limited", session_rate_limited: "limited",
};

export function describeInterceptForensics(
  row: Pick<PublicInterceptItem, "category" | "reason">,
  effectiveAction: string,
  locale: SiteLocale,
): string {
  const t = SHOWCASE_COPY[locale];
  const signal = reasons[row.reason] ?? categories[row.category] ?? "other";
  const decision = effectiveAction.startsWith("observe_") ? "observe"
    : effectiveAction.startsWith("abandoned_") ? "expired" : actions[effectiveAction] ?? "other";
  return t.sentence.replace("{signal}", t.signals[signal]).replace("{decision}", t.decisions[decision]);
}

export interface ShowcaseProbe {
  path: string;
  started: number;
  previous: Set<number>;
}

export function matchShowcaseProbe(rows: PublicInterceptItem[], probe: ShowcaseProbe) {
  const exact = rows.find(row => row.path === probe.path && !probe.previous.has(row.uid));
  if (exact) return exact;
  // Some public feeds omit the query string. Only consider new blocks on this route.
  return rows.filter(row => row.category === "api_shield" && row.path === probe.path.split("?")[0]
    && !probe.previous.has(row.uid) && row.timestamp_unix >= Math.floor(probe.started / 1000)
    && row.timestamp_unix <= Math.floor(probe.started / 1000) + 10
    && ["sig_403_json", "api_403_json", "rate_limit_429"].includes(row.action))
    .sort((a, b) => b.timestamp_unix - a.timestamp_unix)[0];
}
