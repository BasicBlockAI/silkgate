/**
 * Pure, DOM-independent parsing, preset, and route-ordering helpers for the SilkGate Web Admin UI.
 */

import type {
  AdminConfigResponse,
  BotPolicyAction,
  BotPolicyConflict,
  BotsConfig,
  GearboxConfig,
  LoggingPolicyPatch,
  RouteRule,
} from "../api/client";
import { DEFAULT_LOGGING } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { randomAlphanumeric } from "./random";
import { splitIpCsvInput } from "./field-validators";

export { parseAsnCsvInput, splitIpCsvInput } from "./field-validators";

export function generateBypassToken(randomBytes?: Uint8Array): string {
  return "sg_byp_" + randomAlphanumeric(36, randomBytes);
}

export function isValidBypassToken(value: string): boolean {
  return /^[\x21-\x7e]{24,256}$/.test(value);
}

export function isValidLogSize(size: number): boolean {
  return Number.isInteger(size) && size >= 1 && size <= 100;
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

export interface AdvancedPolicyDraft {
  readonly bypassTokenMode: "unchanged" | "set" | "clear";
  readonly bypassTokenInput: string;
  readonly logging: LoggingPolicyPatch;
  readonly exposeIdentityHeaders: boolean;
  readonly cookieTtl: number;
  readonly cookieDomain: string;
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
  readonly gearbox: GearboxConfig;
}

export function createAdvancedPolicyDraft(config: AdminConfigResponse): AdvancedPolicyDraft {
  const { event_log, max_file_size_mb } = config.logging ?? DEFAULT_LOGGING;
  return {
    bypassTokenMode: "unchanged",
    bypassTokenInput: "",
    logging: { event_log, max_file_size_mb },
    exposeIdentityHeaders: config.expose_identity_headers,
    cookieTtl: config.security.cookie_ttl_secs,
    cookieDomain: config.security.cookie_domain ?? "",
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
    gearbox: config.gearbox,
  };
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
 * Inserts or updates a 1-click route template while preserving first-match-wins specificity:
 * - Specific `exempt` routes (like `/api/webhook/*`) are always placed at the top so broader `/api/*`
 *   or `/*` rules never shadow them.
 * - Protected route templates (`/api/*`, `/login*`) are placed immediately after leading `exempt` rules
 *   and always before the catch-all `/*` fallback.
 */
export function upsertQuickRouteTemplate(
  routes: readonly RouteRule[],
  templateId: QuickRouteTemplateId,
): RouteRule[] {
  const templateRule: RouteRule = { ...QUICK_ROUTE_TEMPLATES[templateId] };
  const withoutExisting = routes.filter((rule) => rule.pattern !== templateRule.pattern);

  if (templateRule.level === "exempt") {
    return [templateRule, ...withoutExisting];
  }

  let insertIndex = 0;
  while (
    insertIndex < withoutExisting.length &&
    withoutExisting[insertIndex]?.level === "exempt" &&
    withoutExisting[insertIndex]?.pattern !== "/*"
  ) {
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

/**
 * Evaluates whether `requestPath` resolves to `exempt` under first-match-wins `[[routes]]` ordering.
 */
export function isPathExemptByFirstMatch(
  requestPath: string,
  routes: readonly RouteRule[],
): boolean {
  for (const rule of routes) {
    if (routePatternMatches(rule.pattern, requestPath)) {
      return rule.level === "exempt";
    }
  }
  return false;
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
  const rootIndex = routes.findIndex((rule) => routePatternMatches(rule.pattern, "/"));
  if (rootIndex < 0) {
    return false;
  }
  const firstMatchingRoot = routes[rootIndex];
  if (firstMatchingRoot?.level !== "exempt" || firstMatchingRoot.pattern.trim() === "/*") {
    return false;
  }
  return routes.slice(rootIndex + 1).some((rule) => rule.level !== "exempt");
}

export interface AdvancedCustomizationSummaryInput {
  readonly bypassTokenConfigured?: boolean;
  readonly bypassTokenMode?: AdvancedPolicyDraft["bypassTokenMode"];
  readonly logging?: LoggingPolicyPatch;
  readonly allowIpsInput: string;
  readonly denyIpsInput: string;
  readonly verifyRpm?: number;
  readonly escalateDatacenterAsn: boolean;
  readonly escalateAsnsInput: string;
  readonly denyAsnsInput: string;
  readonly cookieDomain: string;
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
  if (splitIpCsvInput(input.allowIpsInput).length > 0) count += 1;
  if (splitIpCsvInput(input.denyIpsInput).length > 0) count += 1;
  if (input.verifyRpm !== undefined && input.verifyRpm > 0) count += 1;
  if (!input.escalateDatacenterAsn) count += 1;
  if (input.escalateAsnsInput.trim().length > 0) count += 1;
  if (input.denyAsnsInput.trim().length > 0) count += 1;
  if (input.cookieDomain.trim().length > 0) count += 1;
  if (input.strictIp) count += 1;
  if (input.exemptStaticAssets === false) count += 1;
  if (input.exposeIdentityHeaders) count += 1;
  if (input.contactEmail.trim().length > 0 || input.legalUrl.trim().length > 0) count += 1;
  if (input.gearbox.enabled) count += 1;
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
): RouteRule[] {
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
  const remaining = routes.filter((rule) => !insertedSet.has(rule.pattern));
  const prepended: RouteRule[] = uniquePatterns.map((pattern) => ({
    pattern,
    level: "exempt",
  }));
  return [...prepended, ...remaining];
}

export function filterUnexemptedDiscoveryPaths(
  candidates: readonly string[],
  routes: readonly RouteRule[],
): string[] {
  return candidates.filter(
    (path) =>
      path !== "/robots.txt" &&
      path !== "/.well-known/security.txt" &&
      !isPathExemptByFirstMatch(path, routes),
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
