/**
 * Pure, DOM-independent funnel telemetry, live path-hit simulation, and intercept
 * filtering helpers for the SilkGate Web Admin Console.
 */

import {
  type InterceptRecord,
  type MetricsSnapshot,
  type RouteGateLevel,
  type RouteRule,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  canonicalizePolicyPath,
  normalizeSimulatedHost,
  routeMatchesHost,
  routePatternMatches,
  segmentContainsDynamicScriptExt,
} from "./policy-helpers";
import { resolveEffectiveInterceptAction } from "./intercept-outcome";

export * from "./intercept-outcome";
export { buildDiagnosticExportPayload } from "./diagnostic-export";
export {
  collectInterceptDomains,
  resolveSimulatedBackend,
  type SimulatedBackendMatch,
} from "./vhost-helpers";

const EXEMPT_STATIC_EXTENSIONS = new Set([
  "css",
  "js",
  "mjs",
  "wasm",
  "webmanifest",
  "png",
  "jpg",
  "jpeg",
  "gif",
  "webp",
  "avif",
  "svg",
  "ico",
  "woff",
  "woff2",
  "ttf",
  "otf",
]);

export type PathResolutionKind =
  "internal" | "rfc_protocol" | "static_asset" | "route" | "default_silent";

export interface PathSimulationResult {
  readonly simulatedHost: string | null;
  readonly normalizedPath: string;
  readonly query: string;
  readonly kind: PathResolutionKind;
  readonly level: RouteGateLevel;
  readonly routeIndex: number | null;
  readonly matchedRule: RouteRule | null;
}

function parseSimulatedInput(rawInput: string): {
  readonly host: string | null;
  readonly path: string;
  readonly query: string;
} {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { host: null, path: "/", query: "" };
  }
  let working = trimmed;
  if (/^https?:\/\//i.test(working)) {
    try {
      const parsedUrl = new URL(working);
      return {
        host: normalizeSimulatedHost(parsedUrl.hostname),
        path: parsedUrl.pathname || "/",
        query: parsedUrl.search.startsWith("?") ? parsedUrl.search.slice(1) : "",
      };
    } catch {
      // Fall through to path-splitting normalization if URL constructor rejects incomplete typing.
    }
  }
  const hashIndex = working.indexOf("#");
  if (hashIndex >= 0) {
    working = working.slice(0, hashIndex);
  }
  const queryIndex = working.indexOf("?");
  let rawTarget = working;
  let query = "";
  if (queryIndex >= 0) {
    rawTarget = working.slice(0, queryIndex);
    query = working.slice(queryIndex + 1);
  }
  if (!rawTarget.startsWith("/")) {
    const slashIdx = rawTarget.indexOf("/");
    const firstSegment = slashIdx >= 0 ? rawTarget.slice(0, slashIdx) : rawTarget;
    if (
      firstSegment.includes(".") ||
      firstSegment.includes(":") ||
      firstSegment.startsWith("[") ||
      (slashIdx >= 0 && firstSegment.toLowerCase() === "localhost")
    ) {
      const candidateHost = normalizeSimulatedHost(firstSegment);
      if (candidateHost) {
        const remainderPath = slashIdx >= 0 ? rawTarget.slice(slashIdx) : "/";
        return { host: candidateHost, path: remainderPath || "/", query };
      }
    }
  }
  const normalizedPath = rawTarget.startsWith("/") ? rawTarget : `/${rawTarget}`;
  return { host: null, path: normalizedPath || "/", query };
}

function isRfc8555AcmeHttp01Path(path: string): boolean {
  const prefix = "/.well-known/acme-challenge/";
  if (!path.startsWith(prefix)) {
    return false;
  }
  const token = path.slice(prefix.length);
  return token.length >= 1 && token.length <= 256 && /^[A-Za-z0-9_-]+$/.test(token);
}

function isGitSmartHttpRead(path: string, query: string): boolean {
  if (!query || hasControlOrEncodedControlByte(path)) {
    return false;
  }
  const canonical = canonicalizePolicyPath(path);
  if (!canonical.endsWith("/info/refs")) {
    return false;
  }
  const parts = canonical.replace(/^\/+/, "").split("/");
  for (let idx = 0; idx < parts.length - 1; idx += 1) {
    const ancestor = parts[idx] ?? "";
    if (ancestor.toLowerCase() === "cgi-bin" || segmentContainsDynamicScriptExt(ancestor)) {
      return false;
    }
  }
  return query
    .split("&")
    .some((pair) => pair === "service=git-upload-pack" || pair === "service=git-receive-pack");
}

function hasControlOrEncodedControlByte(raw: string): boolean {
  for (let idx = 0; idx < raw.length; idx += 1) {
    const code = raw.charCodeAt(idx);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return /%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(raw);
}

/**
 * Mirrors `crates/silkgate/src/core/exemptions.rs::has_exempt_static_extension`.
 */
export function hasExemptStaticExtension(rawPath: string): boolean {
  if (hasControlOrEncodedControlByte(rawPath)) {
    return false;
  }
  const canonical = canonicalizePolicyPath(rawPath);
  if (canonical.endsWith("/")) {
    return false;
  }
  const trimmed = canonical.replace(/^\/+/, "");
  if (!trimmed) {
    return false;
  }
  const parts = trimmed.split("/");
  for (let idx = 0; idx < parts.length - 1; idx += 1) {
    const ancestor = parts[idx] ?? "";
    if (ancestor.toLowerCase() === "cgi-bin" || segmentContainsDynamicScriptExt(ancestor)) {
      return false;
    }
  }
  const finalSeg = parts[parts.length - 1] ?? "";
  if (!finalSeg || segmentContainsDynamicScriptExt(finalSeg)) {
    return false;
  }
  const dotIdx = finalSeg.lastIndexOf(".");
  if (dotIdx < 0) {
    return false;
  }
  const ext = finalSeg.slice(dotIdx + 1).toLowerCase();
  return EXEMPT_STATIC_EXTENSIONS.has(ext);
}

/**
 * Simulates SilkGate's exact `GET` request evaluation order (`/__silkgate/*` -> RFC protocol
 * handshakes -> `[[routes]]` first-match-wins with catch-all static subresource exemption -> implicit `silent`).
 */
export function simulatePathResolution(
  rawInput: string,
  routes: readonly RouteRule[],
  exemptStaticAssets = true,
): PathSimulationResult {
  const parsed = parseSimulatedInput(rawInput);
  const simulatedHost = parsed.host;
  const rawPath = parsed.path;
  const query = parsed.query;
  const canonicalPath = canonicalizePolicyPath(rawPath);

  if (rawPath.startsWith("/__silkgate/")) {
    return {
      simulatedHost,
      normalizedPath: canonicalPath,
      query,
      kind: "internal",
      level: "exempt",
      routeIndex: null,
      matchedRule: null,
    };
  }

  if (
    rawPath === "/robots.txt" ||
    rawPath === "/.well-known/security.txt" ||
    isRfc8555AcmeHttp01Path(rawPath) ||
    isGitSmartHttpRead(rawPath, query)
  ) {
    return {
      simulatedHost,
      normalizedPath: canonicalPath,
      query,
      kind: "rfc_protocol",
      level: "exempt",
      routeIndex: null,
      matchedRule: null,
    };
  }

  for (let idx = 0; idx < routes.length; idx += 1) {
    const rule = routes[idx];
    if (
      rule &&
      routeMatchesHost(rule.host, simulatedHost) &&
      routePatternMatches(rule.pattern, canonicalPath)
    ) {
      if (
        exemptStaticAssets &&
        rule.pattern === "/*" &&
        rule.level !== "exempt" &&
        rule.session_rpm == null &&
        !rule.require_dynamic_sig &&
        hasExemptStaticExtension(rawPath)
      ) {
        return {
          simulatedHost,
          normalizedPath: canonicalPath,
          query,
          kind: "static_asset",
          level: "exempt",
          routeIndex: idx,
          matchedRule: rule,
        };
      }
      return {
        simulatedHost,
        normalizedPath: canonicalPath,
        query,
        kind: "route",
        level: rule.level,
        routeIndex: idx,
        matchedRule: rule,
      };
    }
  }

  if (exemptStaticAssets && hasExemptStaticExtension(rawPath)) {
    return {
      simulatedHost,
      normalizedPath: canonicalPath,
      query,
      kind: "static_asset",
      level: "exempt",
      routeIndex: null,
      matchedRule: null,
    };
  }

  return {
    simulatedHost,
    normalizedPath: canonicalPath,
    query,
    kind: "default_silent",
    level: "silent",
    routeIndex: null,
    matchedRule: null,
  };
}

export interface OverviewFunnelSummary {
  readonly recent60sTotal: number;
  readonly recent60sPassPct: number;
  readonly recent60sInterceptPct: number;
  readonly humanAndExemptTotal: number;
  readonly zeroClickRatePct: number | null;
  readonly botDeniedTotal: number;
  readonly apiShieldTotal: number;
  readonly sessionIntegrityTotal: number;
  readonly threatsMitigatedTotal: number;
}

/**
 * Aggregates raw `MetricsSnapshot` counters into operator-centric posture funnel KPIs.
 */
export function summarizeOverviewFunnel(
  metrics: Omit<MetricsSnapshot, "gearbox" | "top_routes">,
): OverviewFunnelSummary {
  const recent60sTotal = metrics.recent_60s_passed + metrics.recent_60s_intercepted;
  const recent60sPassPct =
    recent60sTotal > 0 ? Math.round((metrics.recent_60s_passed / recent60sTotal) * 1000) / 10 : 0;
  const recent60sInterceptPct =
    recent60sTotal > 0 ? Math.round(1000 - recent60sPassPct * 10) / 10 : 0;

  const humanAndExemptTotal = metrics.human_passed_total + metrics.exempt_passed_total;
  const solvedTotal = metrics.silent_challenges_solved + metrics.checkbox_challenges_solved;
  const zeroClickRatePct =
    solvedTotal > 0
      ? Math.round((metrics.silent_challenges_solved / solvedTotal) * 1000) / 10
      : null;

  const botDeniedTotal =
    metrics.verified_seo.denied +
    metrics.social_preview.denied +
    metrics.ai_search.denied +
    metrics.ai_coding.denied +
    metrics.ai_training.denied +
    metrics.spoofed_seo.denied;
  const apiShieldTotal = metrics.dynamic_sigs_blocked + metrics.session_rate_limited_total;
  const sessionIntegrityTotal =
    metrics.cookie_exports_blocked + metrics.replays_or_pools_blocked + metrics.challenges_rejected;
  const threatsMitigatedTotal = botDeniedTotal + apiShieldTotal + sessionIntegrityTotal;

  return {
    recent60sTotal,
    recent60sPassPct,
    recent60sInterceptPct,
    humanAndExemptTotal,
    zeroClickRatePct,
    botDeniedTotal,
    apiShieldTotal,
    sessionIntegrityTotal,
    threatsMitigatedTotal,
  };
}

export type InterceptFilterKind = "all" | "blocked" | "challenged" | "api_shield" | "observed";

export interface InterceptFilterCounts {
  readonly all: number;
  readonly blocked: number;
  readonly challenged: number;
  readonly api_shield: number;
  readonly observed: number;
}

export function classifyInterceptFilterGroup(action: string): Exclude<InterceptFilterKind, "all"> {
  if (action.startsWith("observe_")) {
    return "observed";
  }
  if (action === "sig_403_json" || action === "rate_limit_429") {
    return "api_shield";
  }
  if (action === "deny_403") {
    return "blocked";
  }
  return "challenged";
}

export function countInterceptFilterGroups(
  items: readonly Pick<InterceptRecord, "action">[],
): InterceptFilterCounts {
  let blocked = 0;
  let challenged = 0;
  let apiShield = 0;
  let observed = 0;
  for (const item of items) {
    const group = classifyInterceptFilterGroup(item.action);
    if (group === "blocked") blocked += 1;
    else if (group === "api_shield") apiShield += 1;
    else if (group === "observed") observed += 1;
    else challenged += 1;
  }
  return {
    all: items.length,
    blocked,
    challenged,
    api_shield: apiShield,
    observed,
  };
}

export function interceptSearchText(row: InterceptRecord, messages: AdminLocaleMessages, nowUnix: number) {
  const copy = messages.intercepts;
  const effectiveAction = resolveEffectiveInterceptAction(row.action, row.timestamp_unix, nowUnix);
  return [
    copy.categories[row.category],
    copy.reasons[row.reason],
    row.verify_detail ?? "",
    row.verify_detail ? copy.verifyDetails[row.verify_detail] : "",
    effectiveAction,
    copy.actions[effectiveAction],
    row.is_datacenter ? messages.topAsns.datacenterBadge : "",
  ].join(" ");
}

export function filterInterceptRecords<Row extends Omit<InterceptRecord, "id">>(
  items: readonly Row[],
  filterKind: InterceptFilterKind,
  searchQuery: string,
  localize?: (row: Row) => string,
): Row[] {
  const normalizedQuery = searchQuery.trim().toLowerCase();
  const strippedUrlQuery = normalizedQuery.replace(/^https?:\/\//, "");
  return items.filter((item) => {
    if (filterKind !== "all" && classifyInterceptFilterGroup(item.action) !== filterKind) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    const asnTag = item.asn !== null ? `as${item.asn}` : "";
    const hostAndPath = item.host ? `${item.host}${item.path}` : item.path;
    const haystack = [
      item.host ?? "",
      hostAndPath,
      `${item.method} ${hostAndPath}`,
      item.path,
      item.method,
      item.client_ip,
      item.country,
      item.as_org,
      asnTag,
      item.user_agent,
      item.category,
      item.reason,
      item.action,
      localize?.(item),
    ]
      .join(" ")
      .toLowerCase();
    return (
      haystack.includes(normalizedQuery) ||
      (strippedUrlQuery.length > 0 && haystack.includes(strippedUrlQuery))
    );
  });
}
