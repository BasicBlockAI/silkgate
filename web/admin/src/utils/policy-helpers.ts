/**
 * Pure, DOM-independent parsing, preset, and route-ordering helpers for the SilkGate Web Admin UI.
 */

import type {
  AdminConfigResponse,
  AlertLocaleChoice,
  BotPolicyAction,
  BotPolicyConflict,
  BotsConfig,
  CustomAlertRuleConfig,
  GearboxConfig,
  LoggingPolicyPatch,
  NonTargetCountryAction,
  RouteRule,
  SmtpTlsMode,
  WebhookFormat,
} from "../api/client";
import { DEFAULT_ALERTS, DEFAULT_EMAIL_ALERTS, DEFAULT_LOGGING } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { normalizeCustomAlertRule } from "./alerts-helpers";
import { canonicalizeCountryList } from "./country-helpers";
import { randomAlphanumeric } from "./random";
import { isEligibleAcmePublicDomain, splitIpCsvInput } from "./field-validators";
import {
  canonicalizeIpv6Literal,
  canonicalizeRouteHostScope,
  ruleHostCoversScope,
} from "./vhost-helpers";

export { parseAsnCsvInput, splitIpCsvInput } from "./field-validators";
export * from "./alerts-helpers";
export * from "./vhost-helpers";

export function generateBypassToken(randomBytes?: Uint8Array): string {
  return "sg_byp_" + randomAlphanumeric(36, randomBytes);
}

export function isValidBypassToken(value: string): boolean {
  return /^[\x21-\x7e]{24,256}$/.test(value);
}

export function isValidLogSize(size: number): boolean {
  return Number.isInteger(size) && size >= 0 && size <= 1024;
}

export function isValidLogMaxFiles(count: number): boolean {
  return Number.isInteger(count) && count >= 1 && count <= 30;
}

export function isValidAlertThresholds(draft: {
  readonly alertsCooldownSecs: number;
  readonly alertsOrigin5xxPerMin: number;
  readonly alertsBlocked403PerMin?: number;
  readonly alertsApiAbusePerMin?: number;
  readonly alertsAdminLoginFailedPerMin?: number;
  readonly alertsBlockSpikePerMin: number;
  readonly alertsCertExpiryDays: number;
}): boolean {
  const blocked403 = draft.alertsBlocked403PerMin ?? DEFAULT_ALERTS.blocked_403_per_min;
  const apiAbuse = draft.alertsApiAbusePerMin ?? DEFAULT_ALERTS.api_abuse_per_min;
  const adminFailed =
    draft.alertsAdminLoginFailedPerMin ?? DEFAULT_ALERTS.admin_login_failed_per_min;
  return (
    Number.isInteger(draft.alertsCooldownSecs) &&
    draft.alertsCooldownSecs >= 60 &&
    draft.alertsCooldownSecs <= 86_400 &&
    Number.isInteger(draft.alertsOrigin5xxPerMin) &&
    draft.alertsOrigin5xxPerMin >= 0 &&
    draft.alertsOrigin5xxPerMin <= 100_000 &&
    Number.isInteger(blocked403) &&
    blocked403 >= 0 &&
    blocked403 <= 1_000_000 &&
    Number.isInteger(apiAbuse) &&
    apiAbuse >= 0 &&
    apiAbuse <= 1_000_000 &&
    Number.isInteger(adminFailed) &&
    adminFailed >= 0 &&
    adminFailed <= 10_000 &&
    Number.isInteger(draft.alertsBlockSpikePerMin) &&
    draft.alertsBlockSpikePerMin >= 0 &&
    draft.alertsBlockSpikePerMin <= 1_000_000 &&
    Number.isInteger(draft.alertsCertExpiryDays) &&
    draft.alertsCertExpiryDays >= 0 &&
    draft.alertsCertExpiryDays <= 60
  );
}

const UTF8_ENCODER = new TextEncoder();

export function parseLogExcludePathsInput(raw: string): string[] | null {
  const parts = raw
    .split(/\r?\n/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
  if (parts.length > 64) {
    return null;
  }
  const unique: string[] = [];
  for (const entry of parts) {
    const byteLength = UTF8_ENCODER.encode(entry).length;
    if (!entry.startsWith("/") || byteLength > 1024 || /\s|\p{Cc}/u.test(entry)) {
      return null;
    }
    const starIndex = entry.indexOf("*");
    if (starIndex !== -1 && starIndex !== entry.length - 1) {
      return null;
    }
    if (!unique.includes(entry)) {
      unique.push(entry);
    }
  }
  return unique;
}

export function normalizeLoggingPatch(source?: Partial<LoggingPolicyPatch>): Required<LoggingPolicyPatch> {
  return {
    event_log: source?.event_log ?? DEFAULT_LOGGING.event_log,
    scope: source?.scope ?? DEFAULT_LOGGING.scope,
    detail: source?.detail ?? DEFAULT_LOGGING.detail,
    max_file_size_mb: source?.max_file_size_mb ?? DEFAULT_LOGGING.max_file_size_mb,
    max_files: source?.max_files ?? DEFAULT_LOGGING.max_files,
    compress_rotated: source?.compress_rotated ?? DEFAULT_LOGGING.compress_rotated,
    exclude_health_checks: source?.exclude_health_checks ?? DEFAULT_LOGGING.exclude_health_checks,
    exclude_static_assets: source?.exclude_static_assets ?? DEFAULT_LOGGING.exclude_static_assets,
    redact_sensitive_query: source?.redact_sensitive_query ?? DEFAULT_LOGGING.redact_sensitive_query,
    propagate_request_id: source?.propagate_request_id ?? DEFAULT_LOGGING.propagate_request_id,
    exclude_paths: [...(source?.exclude_paths ?? DEFAULT_LOGGING.exclude_paths)],
  };
}

export function formatDurationHint(seconds: number, labels: AdminLocaleMessages["help"]["duration"]): string {
  if (!Number.isSafeInteger(seconds) || seconds <= 0) return "";
  const units = [
    [86400, labels.day],
    [3600, labels.hour],
    [60, labels.minute],
    [1, labels.second],
  ] as const;
  const parts: string[] = [];
  let remaining = seconds;
  for (const [size, template] of units) {
    const count = Math.floor(remaining / size);
    if (count) parts.push(template.replace("{n}", String(count)));
    remaining %= size;
  }
  return `= ${parts.join(" ")}`;
}

export function evaluateVerifyRpmNotice(verifyRpm: number) {
  if (verifyRpm === 0) return { tone: "ok", key: "unlimitedRecommended" } as const;
  if (verifyRpm > 0 && verifyRpm < 30) return { tone: "warn", key: "lowThresholdWarning" } as const;
  return null;
}

export const DEFAULT_TRUSTED_PROXIES = ["127.0.0.1/32", "::1/128"] as const;

export interface AdvancedPolicyDraft {
  readonly bypassTokenMode: "unchanged" | "set" | "clear";
  readonly bypassTokenInput: string;
  readonly logging: Required<LoggingPolicyPatch>;
  readonly loggingExcludePathsInput: string;
  readonly alertsEnabled: boolean;
  readonly alertsWebhookEnabled: boolean;
  readonly alertsWebhookUrl: string;
  readonly alertsSecretMode: "unchanged" | "set" | "clear";
  readonly alertsSecretInput: string;
  readonly alertsFormat: WebhookFormat;
  readonly alertsLocale: AlertLocaleChoice;
  readonly alertsCooldownSecs: number;
  readonly alertsOrigin5xxPerMin: number;
  readonly alertsBlocked403PerMin: number;
  readonly alertsApiAbusePerMin: number;
  readonly alertsAdminLoginFailedPerMin: number;
  readonly alertsBlockSpikePerMin: number;
  readonly alertsCertExpiryDays: number;
  readonly alertsNotifyResolved: boolean;
  readonly alertsEmailEnabled: boolean;
  readonly alertsSmtpHost: string;
  readonly alertsSmtpPort: number;
  readonly alertsSmtpTls: SmtpTlsMode;
  readonly alertsSmtpUsername: string;
  readonly alertsSmtpPasswordMode: "unchanged" | "set" | "clear";
  readonly alertsSmtpPasswordInput: string;
  readonly alertsEmailFrom: string;
  readonly alertsEmailFromName: string;
  readonly alertsEmailToInput: string;
  readonly alertsRules: readonly CustomAlertRuleConfig[];
  readonly exposeIdentityHeaders: boolean;
  readonly trustedProxiesInput: string;
  readonly trustCloudflareIps: boolean;
  readonly realIpHeader: string;
  readonly tlsAcmeEnabled: boolean;
  readonly tlsAcmeDomainsInput: string;
  readonly tlsAcmeEmail: string;
  readonly tlsHttpRedirectBind: string;
  readonly tlsCertFile: string;
  readonly tlsKeyFile: string;
  readonly cookieTtl: number;
  readonly cookieDomain: string;
  readonly autoInjectSdk: boolean;
  readonly apiSigDomainsInput: string;
  readonly verifyRpm: number;
  readonly allowIpsInput: string;
  readonly denyIpsInput: string;
  readonly strictIp: boolean;
  readonly exemptStaticAssets: boolean;
  readonly contactEmail: string;
  readonly legalUrl: string;
  readonly legalLabel: string;
  readonly escalateDatacenterAsn: boolean;
  readonly escalateAsnsInput: string;
  readonly denyAsnsInput: string;
  readonly targetCountries: readonly string[];
  readonly nonTargetAction: NonTargetCountryAction;
  readonly escalateCountries: readonly string[];
  readonly denyCountries: readonly string[];
  readonly gearbox: GearboxConfig;
}

export function createAdvancedPolicyDraft(config: AdminConfigResponse): AdvancedPolicyDraft {
  const normalizedLogging = normalizeLoggingPatch(config.logging);
  const trustedProxies = config.diagnostics?.trusted_proxies ?? DEFAULT_TRUSTED_PROXIES;
  const alerts = config.alerts;
  return {
    bypassTokenMode: "unchanged",
    bypassTokenInput: "",
    logging: normalizedLogging,
    loggingExcludePathsInput: normalizedLogging.exclude_paths.join("\n"),
    alertsEnabled: alerts?.enabled ?? DEFAULT_ALERTS.enabled,
    alertsWebhookEnabled: alerts?.webhook_enabled ?? DEFAULT_ALERTS.webhook_enabled,
    alertsWebhookUrl: alerts?.webhook_url ?? DEFAULT_ALERTS.webhook_url,
    alertsSecretMode: "unchanged",
    alertsSecretInput: "",
    alertsFormat: alerts?.format ?? DEFAULT_ALERTS.format,
    alertsLocale: alerts?.locale ?? DEFAULT_ALERTS.locale,
    alertsCooldownSecs: alerts?.cooldown_secs ?? DEFAULT_ALERTS.cooldown_secs,
    alertsOrigin5xxPerMin: alerts?.origin_5xx_per_min ?? DEFAULT_ALERTS.origin_5xx_per_min,
    alertsBlocked403PerMin: alerts?.blocked_403_per_min ?? DEFAULT_ALERTS.blocked_403_per_min,
    alertsApiAbusePerMin: alerts?.api_abuse_per_min ?? DEFAULT_ALERTS.api_abuse_per_min,
    alertsAdminLoginFailedPerMin:
      alerts?.admin_login_failed_per_min ?? DEFAULT_ALERTS.admin_login_failed_per_min,
    alertsBlockSpikePerMin: alerts?.block_spike_per_min ?? DEFAULT_ALERTS.block_spike_per_min,
    alertsCertExpiryDays: alerts?.cert_expiry_days ?? DEFAULT_ALERTS.cert_expiry_days,
    alertsNotifyResolved: alerts?.notify_resolved ?? DEFAULT_ALERTS.notify_resolved,
    alertsEmailEnabled: alerts?.email?.enabled ?? DEFAULT_EMAIL_ALERTS.enabled,
    alertsSmtpHost: alerts?.email?.smtp_host ?? DEFAULT_EMAIL_ALERTS.smtp_host,
    alertsSmtpPort: alerts?.email?.smtp_port ?? DEFAULT_EMAIL_ALERTS.smtp_port,
    alertsSmtpTls: alerts?.email?.tls ?? DEFAULT_EMAIL_ALERTS.tls,
    alertsSmtpUsername: alerts?.email?.username ?? DEFAULT_EMAIL_ALERTS.username,
    alertsSmtpPasswordMode: "unchanged",
    alertsSmtpPasswordInput: "",
    alertsEmailFrom: alerts?.email?.from ?? DEFAULT_EMAIL_ALERTS.from,
    alertsEmailFromName: alerts?.email?.from_name ?? DEFAULT_EMAIL_ALERTS.from_name,
    alertsEmailToInput: (alerts?.email?.to ?? DEFAULT_EMAIL_ALERTS.to).join(", "),
    alertsRules: (alerts?.rules ?? []).map(normalizeCustomAlertRule),
    exposeIdentityHeaders: config.expose_identity_headers,
    trustedProxiesInput: trustedProxies.join(", "),
    trustCloudflareIps: Boolean(config.diagnostics?.trust_cloudflare_ips),
    realIpHeader: config.diagnostics?.real_ip_header ?? "",
    tlsAcmeEnabled: Boolean(config.tls?.acme_enabled),
    tlsAcmeDomainsInput: (config.tls?.acme_domains ?? []).join(", "),
    tlsAcmeEmail: config.tls?.acme_email ?? "",
    tlsHttpRedirectBind: config.tls?.http_redirect_bind ?? "",
    tlsCertFile: config.tls?.cert_file ?? "",
    tlsKeyFile: config.tls?.key_file ?? "",
    cookieTtl: config.security.cookie_ttl_secs,
    cookieDomain: config.security.cookie_domain ?? "",
    autoInjectSdk: Boolean(config.security.auto_inject_sdk),
    apiSigDomainsInput: (config.security.api_sig_domains ?? []).join(", "),
    verifyRpm: config.security.verify_rate_limit_per_min,
    allowIpsInput: config.security.allow_ips.join(", "),
    denyIpsInput: config.security.deny_ips.join(", "),
    strictIp: config.security.strict_ip_binding,
    exemptStaticAssets: config.security.exempt_static_assets ?? true,
    contactEmail: config.challenge.contact_email ?? "",
    legalUrl: config.challenge.legal_url ?? "",
    legalLabel: config.challenge.legal_label ?? "",
    escalateDatacenterAsn: config.geoip.escalate_datacenter_asn,
    escalateAsnsInput: config.geoip.escalate_asns.join(", "),
    denyAsnsInput: config.geoip.deny_asns.join(", "),
    targetCountries: canonicalizeCountryList(config.geoip.target_countries),
    nonTargetAction: config.geoip.non_target_action ?? "none",
    escalateCountries: canonicalizeCountryList(config.geoip.escalate_countries),
    denyCountries: canonicalizeCountryList(config.geoip.deny_countries),
    gearbox: config.gearbox,
  };
}

export type CdnPresetId = "cloudflare" | "aliyun_cdn" | "tencent_eo" | "standard_xff";

export function applyCdnPreset(preset: CdnPresetId): Partial<AdvancedPolicyDraft> {
  switch (preset) {
    case "cloudflare":
      return { trustCloudflareIps: true, realIpHeader: "CF-Connecting-IP" };
    case "aliyun_cdn":
      return { realIpHeader: "Ali-CDN-Real-IP" };
    case "tencent_eo":
      return { realIpHeader: "EO-Connecting-IP" };
    case "standard_xff":
      return { trustCloudflareIps: false, realIpHeader: "" };
  }
}

export function detectActiveCdnPreset(
  trustCloudflareIps: boolean,
  realIpHeader: string,
): CdnPresetId | "custom" {
  const lower = realIpHeader.trim().toLowerCase();
  if (trustCloudflareIps && (lower === "cf-connecting-ip" || lower === "")) {
    return "cloudflare";
  }
  if (!trustCloudflareIps && lower === "ali-cdn-real-ip") {
    return "aliyun_cdn";
  }
  if (!trustCloudflareIps && lower === "eo-connecting-ip") {
    return "tencent_eo";
  }
  if (!trustCloudflareIps && lower === "") {
    return "standard_xff";
  }
  return "custom";
}

export function appendTrustedProxyEntry(rawInput: string, candidateIpOrCidr: string): string {
  const trimmedCandidate = candidateIpOrCidr.trim();
  if (!trimmedCandidate) return rawInput;
  const existing = splitIpCsvInput(rawInput);
  if (
    existing.includes(trimmedCandidate) ||
    existing.includes(`${trimmedCandidate}/32`) ||
    existing.includes(`${trimmedCandidate}/128`)
  ) {
    return rawInput;
  }
  return [...existing, trimmedCandidate].join(", ");
}

export function deduceEligibleSiteAcmeDomains(
  sites:
    | readonly {
        readonly host: string;
        readonly cert_file?: string | null;
        readonly key_file?: string | null;
      }[]
    | undefined,
): { readonly eligible: string[]; readonly skippedWildcards: string[] } {
  const eligible: string[] = [];
  const skippedWildcards: string[] = [];
  for (const site of sites ?? []) {
    if (site.cert_file?.trim() && site.key_file?.trim()) {
      continue;
    }
    const cleaned = site.host.trim().replace(/\.+$/, "").toLowerCase();
    if (!cleaned) continue;
    if (cleaned.startsWith("*.")) {
      if (!skippedWildcards.includes(cleaned)) {
        skippedWildcards.push(cleaned);
      }
      continue;
    }
    if (isEligibleAcmePublicDomain(cleaned) && !eligible.includes(cleaned)) {
      eligible.push(cleaned);
    }
  }
  return { eligible, skippedWildcards };
}

export interface NetworkTagFields {
  readonly country?: string | null;
  readonly asn?: number | null;
  readonly as_org?: string | null;
}

export type BotPresetId = "ai_referral" | "seo_only" | "human_only";
export type QuickRouteTemplateId =
  "api_shield" | "webhook_exempt" | "app_exempt" | "feed_exempt" | "auth_checkbox";

type BotDispositionFields = Pick<
  BotsConfig,
  "seo_engines" | "social_previews" | "ai_search" | "ai_coding" | "ai_training" | "spoofed_bots"
>;

export const BOT_PRESET_DISPOSITIONS: Record<BotPresetId, BotDispositionFields> = {
  ai_referral: {
    seo_engines: "allow",
    social_previews: "allow",
    ai_search: "allow",
    ai_coding: "challenge",
    ai_training: "deny",
    spoofed_bots: "deny",
  },
  seo_only: {
    seo_engines: "allow",
    social_previews: "allow",
    ai_search: "deny",
    ai_coding: "deny",
    ai_training: "deny",
    spoofed_bots: "deny",
  },
  human_only: {
    seo_engines: "deny",
    social_previews: "deny",
    ai_search: "deny",
    ai_coding: "deny",
    ai_training: "deny",
    spoofed_bots: "deny",
  },
};

const QUICK_ROUTE_TEMPLATES: Record<QuickRouteTemplateId, RouteRule> = {
  api_shield: {
    pattern: "/api/*",
    level: "silent",
    session_rpm: 30,
    require_dynamic_sig: true,
  },
  webhook_exempt: {
    pattern: "/api/webhook/*",
    level: "exempt",
  },
  app_exempt: {
    pattern: "/api/mobile/*",
    level: "exempt",
  },
  feed_exempt: {
    pattern: "/rss.xml",
    level: "exempt",
  },
  auth_checkbox: {
    pattern: "/login*",
    level: "checkbox",
  },
};

export const SDK_SCRIPT_SNIPPET = '<script src="/__silkgate/sdk.js"></script>';

/**
 * Applies a 1-click crawler & AI attitude preset while preserving rate caps and remote feed settings.
 */
export function applyBotPreset(current: BotsConfig, presetId: BotPresetId): BotsConfig {
  return {
    ...current,
    ...BOT_PRESET_DISPOSITIONS[presetId],
  };
}

/**
 * Detects which 1-click crawler preset matches the current 6 disposition fields, or `"custom"`.
 */
export function detectActiveBotPreset(bots: BotDispositionFields): BotPresetId | "custom" {
  const presetIds: readonly BotPresetId[] = ["ai_referral", "seo_only", "human_only"];
  for (const presetId of presetIds) {
    const target = BOT_PRESET_DISPOSITIONS[presetId];
    const matchesAll =
      bots.seo_engines === target.seo_engines &&
      bots.social_previews === target.social_previews &&
      bots.ai_search === target.ai_search &&
      bots.ai_coding === target.ai_coding &&
      bots.ai_training === target.ai_training &&
      bots.spoofed_bots === target.spoofed_bots;
    if (matchesAll) {
      return presetId;
    }
  }
  return "custom";
}

/**
 * Inserts or updates a 1-click route template while preserving first-match-wins specificity and
 * domain-scoped rules:
 * - Deduplicates only rules sharing the exact same `(normalizedHost, pattern)` scope.
 * - Specific `exempt` routes (like `/api/webhook/*`) are placed at the top so `/api/*` or `/*` never shadow them.
 * - Domain-scoped protected templates are placed immediately after leading `exempt` rules, while all-domains
 *   protected templates are placed after leading `exempt` and domain-scoped non-catch-all rules (and before `/*`).
 */
export function upsertQuickRouteTemplate(
  routes: readonly RouteRule[],
  templateId: QuickRouteTemplateId,
  targetHost?: string | null,
): RouteRule[] {
  const scopeHost = canonicalizeRouteHostScope(targetHost);
  const baseTemplate = QUICK_ROUTE_TEMPLATES[templateId];
  const templateRule: RouteRule = scopeHost
    ? { host: scopeHost, ...baseTemplate }
    : { ...baseTemplate };
  const withoutExisting = routes.filter(
    (rule) =>
      !(
        rule.pattern === templateRule.pattern &&
        canonicalizeRouteHostScope(rule.host) === scopeHost
      ),
  );

  if (templateRule.level === "exempt") {
    return [templateRule, ...withoutExisting];
  }

  let insertIndex = 0;
  while (insertIndex < withoutExisting.length) {
    const candidate = withoutExisting[insertIndex];
    if (!candidate || candidate.pattern === "/*") {
      break;
    }
    const isLeadingExempt = candidate.level === "exempt";
    const isDomainSpecificBeforeGlobal =
      scopeHost === null && Boolean(canonicalizeRouteHostScope(candidate.host));
    if (!isLeadingExempt && !isDomainSpecificBeforeGlobal) {
      break;
    }
    insertIndex += 1;
  }

  return [
    ...withoutExisting.slice(0, insertIndex),
    templateRule,
    ...withoutExisting.slice(insertIndex),
  ];
}

/**
 * Returns `true` when at least one non-exempt route enables per-request `X-Silkgate-Sig` verification.
 */
export function hasAnyDynamicSigRoute(routes: readonly RouteRule[]): boolean {
  return routes.some((rule) => rule.level !== "exempt" && Boolean(rule.require_dynamic_sig));
}

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "ac.cn",
  "com.hk",
  "com.tw",
  "co.uk",
  "org.uk",
  "co.jp",
  "ne.jp",
  "or.jp",
  "com.au",
  "net.au",
  "org.au",
  "com.sg",
  "co.nz",
  "org.nz",
  "net.nz",
  "com.br",
  "org.br",
  "co.in",
  "net.in",
  "org.in",
  "co.kr",
  "or.kr",
  "co.za",
  "com.mx",
  "com.tr",
  "com.ar",
  "co.il",
  "co.th",
  "com.vn",
  "com.my",
  "com.ph",
  "co.id",
]);

const SHARED_HOSTING_PUBLIC_SUFFIXES = new Set([
  "github.io",
  "pages.dev",
  "workers.dev",
  "vercel.app",
  "netlify.app",
  "onrender.com",
  "fly.dev",
  "railway.app",
  "web.app",
  "firebaseapp.com",
  "herokuapp.com",
  "azurewebsites.net",
  "cloudfront.net",
]);

export function extractRegistrableBaseDomain(rawHost: string): string | null {
  const cleaned = rawHost
    .trim()
    .replace(/^\*\./, "")
    .replace(/^\.+|\.+$/g, "")
    .toLowerCase();
  if (!cleaned || cleaned.includes(":") || /^\d+(?:\.\d+){3}$/.test(cleaned)) {
    return null;
  }
  const labels = cleaned.split(".");
  if (
    labels.length < 2 ||
    !/[a-z]/i.test(labels.at(-1) ?? "") ||
    !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
  ) {
    return null;
  }
  const tailTwo = labels.slice(-2).join(".");
  if (SHARED_HOSTING_PUBLIC_SUFFIXES.has(tailTwo)) {
    // Shared multi-tenant hosting suffixes (`github.io`, `pages.dev`, `vercel.app`) are PSL public suffixes;
    // only suggest a tenant-owned 3-label base when a deeper subdomain (`api.tenant.github.io`) exists.
    return labels.length >= 4 ? labels.slice(-3).join(".") : null;
  }
  if (MULTI_LABEL_PUBLIC_SUFFIXES.has(tailTwo)) {
    return labels.length >= 3 ? labels.slice(-3).join(".") : null;
  }
  return tailTwo;
}

export function activeCrossSubdomainScopes(
  cookieDomain: string,
  apiSigDomainsInput: string,
): string[] {
  const out = new Set<string>();
  const cleanCookie = cookieDomain.trim().replace(/^\./, "").toLowerCase();
  if (cleanCookie) {
    out.add(cleanCookie);
  }
  for (const part of apiSigDomainsInput.split(/[,\r\n]/)) {
    const cleaned = part.trim().replace(/^\./, "").toLowerCase();
    if (cleaned) {
      out.add(cleaned);
    }
  }
  return Array.from(out);
}

/**
 * Suggests a shared parent domain (such as `"example.com"` or `"company.com.cn"`) when dynamic API
 * signing is active on a multi-subdomain configuration without `cookie_domain` or `api_sig_domains` covering it.
 */
export function suggestCrossSubdomainScope(
  sites: readonly { readonly host: string }[] | undefined,
  routes: readonly RouteRule[],
  cookieDomain: string,
  apiSigDomainsInput: string,
): string | null {
  if (!hasAnyDynamicSigRoute(routes)) {
    return null;
  }
  const covered = activeCrossSubdomainScopes(cookieDomain, apiSigDomainsInput);
  const coveredMatches = (candidate: string): boolean =>
    covered.some(
      (dom) => candidate === dom || (candidate.length > dom.length && candidate.endsWith(`.${dom}`)),
    );

  const hostsByBase = new Map<string, Set<string>>();
  const recordHost = (rawHost?: string | null): string | null => {
    const canon = canonicalizeRouteHostScope(rawHost);
    if (!canon) {
      return null;
    }
    const bare = canon.replace(/^\*\./, "");
    const base = extractRegistrableBaseDomain(bare);
    if (!base) {
      return null;
    }
    const bucket = hostsByBase.get(base) ?? new Set<string>();
    bucket.add(canon);
    hostsByBase.set(base, bucket);
    return base;
  };

  for (const site of sites ?? []) {
    recordHost(site.host);
  }
  let sigSubdomainBase: string | null = null;
  for (const rule of routes) {
    const base = recordHost(rule.host);
    if (
      rule.level !== "exempt" &&
      rule.require_dynamic_sig &&
      base &&
      rule.host &&
      rule.host.trim().toLowerCase() !== base
    ) {
      sigSubdomainBase = sigSubdomainBase ?? base;
    }
  }

  if (sigSubdomainBase && !coveredMatches(sigSubdomainBase)) {
    return sigSubdomainBase;
  }
  for (const [base, distinctHosts] of hostsByBase) {
    if (
      (distinctHosts.size >= 2 || Array.from(distinctHosts).some((h) => h.startsWith("*."))) &&
      !coveredMatches(base)
    ) {
      return base;
    }
  }
  return null;
}

/**
 * Mirrors Rust `RouteRule::matches_path` segment-safe wildcard matching without regex backtracking.
 */
function decodePrintableAsciiPercent(input: string): string {
  if (!input.includes("%")) {
    return input;
  }
  return input.replace(/%([0-9A-Fa-f]{2})/g, (whole, hex: string) => {
    const code = Number.parseInt(hex, 16);
    return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : whole;
  });
}

/**
 * Mirrors `crates/silkgate/src/core/exemptions.rs::canonicalize_policy_path`.
 */
export function canonicalizePolicyPath(rawPath: string): string {
  let decoded = decodePrintableAsciiPercent(rawPath);
  for (let pass = 0; pass < 2; pass += 1) {
    if (!decoded.includes("%")) {
      break;
    }
    const next = decodePrintableAsciiPercent(decoded);
    if (next === decoded) {
      break;
    }
    decoded = next;
  }
  const slashNorm = decoded.replaceAll("\\", "/");
  const preserveTrailing =
    slashNorm.length > 1 && slashNorm.endsWith("/") && !rawPath.endsWith(";");

  const segments: string[] = [];
  for (const rawSeg of slashNorm.split("/")) {
    const seg = rawSeg.split(";")[0] ?? "";
    if (!seg || seg === ".") {
      continue;
    }
    if (seg === "..") {
      segments.pop();
    } else {
      segments.push(seg);
    }
  }
  if (segments.length === 0) {
    return "/";
  }
  return `/${segments.join("/")}${preserveTrailing ? "/" : ""}`;
}

export const DYNAMIC_SCRIPT_EXTENSIONS = new Set([
  "php",
  "phtml",
  "php3",
  "php4",
  "php5",
  "php7",
  "php8",
  "phar",
  "jsp",
  "jspx",
  "jsw",
  "jsv",
  "jspf",
  "do",
  "action",
  "asp",
  "aspx",
  "ashx",
  "asmx",
  "axd",
  "cgi",
  "fcgi",
  "pl",
  "cfm",
  "cfml",
]);

export function segmentContainsDynamicScriptExt(segment: string): boolean {
  const firstDot = segment.indexOf(".");
  if (firstDot < 0) {
    return false;
  }
  const extChain = segment.slice(firstDot + 1);
  return extChain
    .split(".")
    .some((part) => DYNAMIC_SCRIPT_EXTENSIONS.has(part.toLowerCase()));
}

function pathTargetsDynamicScript(cleanPath: string): boolean {
  const trimmed = cleanPath.replace(/^\/+|\/+$/g, "");
  if (!trimmed) {
    return false;
  }
  const parts = trimmed.split("/");
  const hasCgiParent = parts.slice(0, -1).some((p) => p.toLowerCase() === "cgi-bin");
  const finalSeg = parts[parts.length - 1] ?? "";
  return (hasCgiParent && finalSeg.length > 0) || segmentContainsDynamicScriptExt(finalSeg);
}

export function routePatternMatches(pattern: string, requestPath: string): boolean {
  const canonical = canonicalizePolicyPath(requestPath);
  if (pattern === "/*") {
    return canonical.startsWith("/");
  }
  if (pattern.endsWith("/*")) {
    const stem = pattern.slice(0, -2);
    if (canonical === stem) {
      return true;
    }
    return canonical.startsWith(stem) && canonical[stem.length] === "/";
  }
  if (pattern.endsWith("*")) {
    return canonical.startsWith(pattern.slice(0, -1));
  }
  const cleanPattern = pattern.length > 1 && pattern.endsWith("/") ? pattern.slice(0, -1) : pattern;
  const cleanReq =
    canonical.length > 1 && canonical.endsWith("/") ? canonical.slice(0, -1) : canonical;
  if (cleanReq === cleanPattern) {
    return true;
  }
  return (
    pathTargetsDynamicScript(cleanPattern) &&
    cleanReq.startsWith(cleanPattern) &&
    cleanReq[cleanPattern.length] === "/"
  );
}

export function normalizeSimulatedHost(rawHost: string): string | null {
  const trimmed = rawHost.trim();
  if (!trimmed || trimmed.length > 255 || /[\s@/\\?#\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx < 2) return null;
    const rest = trimmed.slice(closeIdx + 1);
    if (rest) {
      if (!/^:\d+$/.test(rest)) return null;
      const port = Number(rest.slice(1));
      if (port < 1 || port > 65535) return null;
    }
    return canonicalizeIpv6Literal(trimmed.slice(1, closeIdx));
  }
  const colonCount = (trimmed.match(/:/g) ?? []).length;
  if (colonCount >= 2) {
    return canonicalizeIpv6Literal(trimmed);
  }
  let hostPart = trimmed;
  if (colonCount === 1) {
    const [head, portStr] = trimmed.split(":");
    const port = Number(portStr);
    if (!head || !portStr || !/^\d+$/.test(portStr) || port < 1 || port > 65535) {
      return null;
    }
    hostPart = head;
  }
  const withoutDot = hostPart.endsWith(".") ? hostPart.slice(0, -1) : hostPart;
  if (!withoutDot || withoutDot.length > 253 || withoutDot.endsWith(".")) {
    return null;
  }
  const lower = withoutDot.toLowerCase();
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(lower)) {
    const validIpv4 = lower
      .split(".")
      .every((octet) => /^(?:0|[1-9]\d{0,2})$/.test(octet) && Number(octet) <= 255);
    return validIpv4 ? lower : null;
  }
  const labels = lower.split(".");
  if (
    !labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
    !/[a-z]/.test(labels.at(-1) ?? "")
  ) {
    return null;
  }
  return lower;
}

export function isValidRouteHostPattern(rawPattern: string): boolean {
  const trimmed = rawPattern.trim();
  if (!trimmed) {
    return true;
  }
  if (trimmed.includes("://") || /[\s@/\\?#\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }
  if (trimmed.startsWith("[")) {
    if (!trimmed.endsWith("]") || trimmed.length <= 2) return false;
    return canonicalizeIpv6Literal(trimmed.slice(1, -1)) !== null;
  }
  if (trimmed.includes(":")) {
    return (
      (trimmed.match(/:/g) ?? []).length >= 2 &&
      canonicalizeIpv6Literal(trimmed) !== null
    );
  }
  const withoutDot = trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
  if (!withoutDot || withoutDot.length > 253 || withoutDot.endsWith(".")) {
    return false;
  }
  const lower = withoutDot.toLowerCase();
  if (lower.startsWith("*.")) {
    const suffix = lower.slice(2);
    if (suffix.includes("*") || suffix.startsWith(".")) return false;
    const labels = suffix.split(".");
    return (
      labels.length >= 2 &&
      !/^(?:\d{1,3}\.){3}\d{1,3}$/.test(suffix) &&
      /[a-z]/.test(labels.at(-1) ?? "") &&
      labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    );
  }
  if (lower.includes("*")) {
    return false;
  }
  return normalizeSimulatedHost(lower) !== null;
}

export function hostPatternMatches(pattern: string, normalizedHost: string): boolean {
  const clean = (pattern.trim().endsWith(".") ? pattern.trim().slice(0, -1) : pattern.trim()).toLowerCase();
  if (!clean || !normalizedHost) {
    return false;
  }
  if (clean.startsWith("*.")) {
    const suffix = clean.slice(2);
    return (
      suffix.length > 0 &&
      normalizedHost.length >= suffix.length + 2 &&
      normalizedHost.endsWith(`.${suffix}`)
    );
  }
  const unbracketed = clean.startsWith("[") && clean.endsWith("]") ? clean.slice(1, -1) : clean;
  if (normalizedHost === unbracketed) {
    return true;
  }
  if (unbracketed.includes(":") && normalizedHost.includes(":")) {
    const canonPat = canonicalizeIpv6Literal(unbracketed);
    const canonHost = canonicalizeIpv6Literal(normalizedHost);
    return canonPat !== null && canonPat === canonHost;
  }
  return false;
}

export function routeMatchesHost(
  ruleHost: string | null | undefined,
  normalizedHost: string | null,
): boolean {
  const trimmed = ruleHost?.trim();
  if (!trimmed) {
    return true;
  }
  return normalizedHost !== null && hostPatternMatches(trimmed, normalizedHost);
}

/**
 * Evaluates whether `requestPath` (and optional `requestHost` or wildcard `scannedHost`) resolves to
 * `exempt` under first-match-wins `[[routes]]` ordering.
 */
export function isPathExemptByFirstMatch(
  requestPath: string,
  routes: readonly RouteRule[],
  requestHost?: string | null,
): boolean {
  const rawHost = requestHost?.trim() ?? "";
  const targetScope = rawHost
    ? (normalizeSimulatedHost(rawHost) ?? canonicalizeRouteHostScope(rawHost))
    : null;
  for (const rule of routes) {
    if (
      ruleHostCoversScope(rule.host, targetScope) &&
      routePatternMatches(rule.pattern, requestPath)
    ) {
      return rule.level === "exempt";
    }
  }
  return false;
}

/**
 * Returns `true` when multi-domain virtual hosting (`[[sites]]` or `[[routes]].host`) is active.
 */
export function hasMultiDomainPolicy(
  sites: readonly { readonly host: string }[] | undefined,
  routes: readonly RouteRule[],
): boolean {
  return Boolean(sites && sites.length > 0) || routes.some((rule) => Boolean(rule.host?.trim()));
}

/**
 * Returns `true` when an intercept row can safely expose 1-click "Exempt path" in Live Inspector.
 * In multi-domain setups, hostless records (`host` omitted after malformed authority normalization)
 * never expose 1-click allowlisting so an operator click cannot widen an exemption across all domains.
 */
export function canQuickAllowlistIntercept(
  requestPath: string,
  requestHost: string | null | undefined,
  multiDomainActive: boolean,
): boolean {
  if (!isQuickAllowlistablePath(requestPath)) {
    return false;
  }
  if (!multiDomainActive) {
    return true;
  }
  const trimmedHost = requestHost?.trim() ?? "";
  return trimmedHost.length > 0 && isValidRouteHostPattern(trimmedHost);
}

/**
 * Returns `true` when `requestPath` can safely expose a 1-click "Allowlist Path" shortcut in Live Logs.
 * Rejects bare site root `/` and catch-all `/*` so a single misclick never silently disables homepage cookie issuance.
 */
export function isQuickAllowlistablePath(requestPath: string): boolean {
  const trimmed = requestPath.trim();
  if (!trimmed.startsWith("/") || trimmed.includes("*")) {
    return false;
  }
  const canonical = canonicalizePolicyPath(trimmed);
  return canonical !== "/" && !canonical.includes("*");
}

/**
 * Detects when an exact root `/` exemption precedes a protected (`silent` / `checkbox`) API or catch-all rule,
 * which prevents single-page apps (Vue / React) from minting a pass cookie on initial homepage load.
 */
export function hasRootExemptSpaConflict(routes: readonly RouteRule[]): boolean {
  for (let idx = 0; idx < routes.length; idx += 1) {
    const rule = routes[idx];
    if (!rule || rule.level !== "exempt" || rule.pattern.trim() === "/*" || !routePatternMatches(rule.pattern, "/")) {
      continue;
    }
    const ruleHost = rule.host?.trim().toLowerCase() || "";
    const shadowedByEarlierRoot = routes.slice(0, idx).some((earlier) => {
      const earlierHost = earlier.host?.trim().toLowerCase() || "";
      return (!earlierHost || earlierHost === ruleHost) && routePatternMatches(earlier.pattern, "/");
    });
    if (shadowedByEarlierRoot) {
      continue;
    }
    const hasLaterProtectedInScope = routes.slice(idx + 1).some((later) => {
      if (later.level === "exempt") return false;
      const laterHost = later.host?.trim().toLowerCase() || "";
      return !ruleHost || !laterHost || laterHost === ruleHost;
    });
    if (hasLaterProtectedInScope) {
      return true;
    }
  }
  return false;
}

export interface AdvancedCustomizationSummaryInput {
  readonly bypassTokenConfigured?: boolean;
  readonly bypassTokenMode?: AdvancedPolicyDraft["bypassTokenMode"];
  readonly logging?: LoggingPolicyPatch;
  readonly alertsEnabled?: boolean;
  readonly alertsWebhookUrl?: string;
  readonly alertsSecretConfigured?: boolean;
  readonly alertsSecretMode?: AdvancedPolicyDraft["alertsSecretMode"];
  readonly alertsEmailEnabled?: boolean;
  readonly alertsSmtpHost?: string;
  readonly alertsSmtpPasswordConfigured?: boolean;
  readonly alertsSmtpPasswordMode?: AdvancedPolicyDraft["alertsSmtpPasswordMode"];
  readonly alertsRules?: readonly CustomAlertRuleConfig[];
  readonly trustedProxiesInput?: string;
  readonly trustCloudflareIps?: boolean;
  readonly realIpHeader?: string;
  readonly tlsAcmeEnabled?: boolean;
  readonly tlsCertFile?: string;
  readonly tlsKeyFile?: string;
  readonly allowIpsInput: string;
  readonly denyIpsInput: string;
  readonly verifyRpm?: number;
  readonly escalateDatacenterAsn: boolean;
  readonly escalateAsnsInput: string;
  readonly denyAsnsInput: string;
  readonly targetCountries?: readonly string[];
  readonly nonTargetAction?: NonTargetCountryAction;
  readonly escalateCountries?: readonly string[];
  readonly denyCountries?: readonly string[];
  readonly cookieDomain: string;
  readonly autoInjectSdk?: boolean;
  readonly apiSigDomainsInput?: string;
  readonly strictIp: boolean;
  readonly exemptStaticAssets?: boolean;
  readonly exposeIdentityHeaders: boolean;
  readonly contactEmail: string;
  readonly legalUrl: string;
  readonly gearbox: GearboxConfig;
}

/**
 * Counts active non-default advanced overrides so operators can see custom settings even while
 * the Advanced Options drawer is collapsed.
 */
export function countAdvancedCustomizations(input: AdvancedCustomizationSummaryInput): number {
  let count = 0;
  const keepingToken = input.bypassTokenConfigured && input.bypassTokenMode !== "clear";
  if (keepingToken || input.bypassTokenMode === "set") count += 1;
  if (input.logging?.event_log && input.logging.event_log !== "off") count += 1;
  const keepingAlertSecret = input.alertsSecretConfigured && input.alertsSecretMode !== "clear";
  const keepingSmtpPassword =
    input.alertsSmtpPasswordConfigured && input.alertsSmtpPasswordMode !== "clear";
  if (
    input.alertsEnabled ||
    Boolean(input.alertsWebhookUrl?.trim()) ||
    keepingAlertSecret ||
    input.alertsSecretMode === "set" ||
    input.alertsEmailEnabled ||
    Boolean(input.alertsSmtpHost?.trim()) ||
    keepingSmtpPassword ||
    input.alertsSmtpPasswordMode === "set" ||
    (input.alertsRules?.length ?? 0) > 0
  ) {
    count += 1;
  }
  if (
    input.trustCloudflareIps ||
    Boolean(input.realIpHeader?.trim()) ||
    (input.trustedProxiesInput !== undefined &&
      JSON.stringify(splitIpCsvInput(input.trustedProxiesInput)) !==
        JSON.stringify([...DEFAULT_TRUSTED_PROXIES]))
  ) {
    count += 1;
  }
  if (input.tlsAcmeEnabled || Boolean(input.tlsCertFile?.trim() && input.tlsKeyFile?.trim())) {
    count += 1;
  }
  if (splitIpCsvInput(input.allowIpsInput).length > 0) count += 1;
  if (splitIpCsvInput(input.denyIpsInput).length > 0) count += 1;
  if (input.verifyRpm !== undefined && input.verifyRpm > 0) count += 1;
  if (!input.escalateDatacenterAsn) count += 1;
  if (input.escalateAsnsInput.trim().length > 0) count += 1;
  if (input.denyAsnsInput.trim().length > 0) count += 1;
  if ((input.nonTargetAction && input.nonTargetAction !== "none") || (input.targetCountries?.length ?? 0) > 0) {
    count += 1;
  }
  if ((input.escalateCountries?.length ?? 0) > 0) count += 1;
  if ((input.denyCountries?.length ?? 0) > 0) count += 1;
  if (input.cookieDomain.trim().length > 0) count += 1;
  if (input.autoInjectSdk) count += 1;
  if ((input.apiSigDomainsInput?.trim().length ?? 0) > 0) count += 1;
  if (input.strictIp) count += 1;
  if (input.exemptStaticAssets === false) count += 1;
  if (input.exposeIdentityHeaders) count += 1;
  if (input.contactEmail.trim().length > 0 || input.legalUrl.trim().length > 0) count += 1;
  if (input.gearbox?.enabled) count += 1;
  return count;
}

/**
 * Returns `true` when `ip` is an IPv4 (`127.0.0.0/8`) or IPv6 (`::1`) loopback address
 * that must never expose a 1-click self-lockout block button.
 */
export function isLoopbackIp(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  return normalized === "127.0.0.1" || normalized === "::1" || normalized.startsWith("127.");
}

/**
 * Checks whether a single host `ip` matches an entry in `denyIps` (exact host or normalized `/32` / `/128`).
 */
export function isIpInDenyList(ip: string, denyIps: readonly string[]): boolean {
  return denyIps.includes(`${ip}/32`) || denyIps.includes(`${ip}/128`) || denyIps.includes(ip);
}

/**
 * Formats an intercept record's offline `.mmdb` Country + ASN/Organization summary label.
 */
export function formatInterceptNetworkTag(record: NetworkTagFields): string {
  const parts: string[] = [];
  if (record.country) {
    parts.push(record.country);
  }
  if (record.asn !== null && record.asn !== undefined) {
    parts.push(record.as_org ? `AS${record.asn} ${record.as_org}` : `AS${record.asn}`);
  }
  return parts.length > 0 ? parts.join(" · ") : "-";
}

export function formatContentSignalHeader(
  bots: Pick<BotsConfig, "seo_engines" | "ai_search" | "ai_training">,
): string {
  const search = bots.seo_engines === "allow" ? "yes" : "no";
  const aiInput = bots.ai_search === "allow" ? "yes" : "no";
  const aiTrain = bots.ai_training === "allow" ? "yes" : "no";
  return `search=${search}, ai-input=${aiInput}, ai-train=${aiTrain}`;
}

export function prependDiscoveredExemptRoutes(
  routes: readonly RouteRule[],
  patterns: readonly string[],
  scannedHost?: string | null,
): RouteRule[] {
  const scopeHost = canonicalizeRouteHostScope(scannedHost);
  const uniquePatterns: string[] = [];
  for (const raw of patterns) {
    const trimmed = raw.trim();
    if (trimmed && !uniquePatterns.includes(trimmed)) {
      uniquePatterns.push(trimmed);
    }
  }
  if (uniquePatterns.length === 0) {
    return [...routes];
  }
  const insertedSet = new Set(uniquePatterns);
  const remaining = routes.filter(
    (rule) =>
      !(
        insertedSet.has(rule.pattern) &&
        canonicalizeRouteHostScope(rule.host) === scopeHost
      ),
  );
  const prepended: RouteRule[] = uniquePatterns.map((pattern) =>
    scopeHost ? { host: scopeHost, pattern, level: "exempt" } : { pattern, level: "exempt" },
  );
  return [...prepended, ...remaining];
}

export function filterUnexemptedDiscoveryPaths(
  candidates: readonly string[],
  routes: readonly RouteRule[],
  scannedHost?: string | null,
): string[] {
  return candidates.filter(
    (path) =>
      path !== "/robots.txt" &&
      path !== "/.well-known/security.txt" &&
      !isPathExemptByFirstMatch(path, routes, scannedHost),
  );
}

export function filterActiveBotConflicts(
  conflicts: readonly BotPolicyConflict[],
  bots: BotsConfig,
): BotPolicyConflict[] {
  return conflicts.filter((conflict) => {
    const active = bots[conflict.field];
    if (conflict.robots_action === "allow") {
      return active === "deny" || active === "challenge";
    }
    if (conflict.robots_action === "deny") {
      return active === "allow";
    }
    return false;
  });
}

export function alignBotsWithConflicts(
  bots: BotsConfig,
  conflicts: readonly BotPolicyConflict[],
): BotsConfig {
  const updated: BotsConfig = { ...bots };
  let next = updated;
  for (const conflict of conflicts) {
    next = { ...next, [conflict.field]: conflict.robots_action };
  }
  return next;
}

export type { BotPolicyAction };
