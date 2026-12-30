/**
 * Pure virtual-host domain scope, route shadowing, and upstream backend simulation helpers
 * for multi-domain Web Admin workflows.
 */

import type { InterceptRecord, RouteRule, SiteRule, SiteView } from "../api/client";
import {
  canonicalizePolicyPath,
  hostPatternMatches,
  isValidRouteHostPattern,
  normalizeSimulatedHost,
} from "./policy-helpers";

export interface ShadowedRouteWarning {
  readonly ruleIndex: number;
  readonly blockerIndex: number;
  readonly rule: RouteRule;
  readonly blocker: RouteRule;
}

export interface SimulatedBackendMatch {
  readonly target: string;
  readonly matchedSiteHost: string | null;
  readonly hasCustomTls: boolean;
  readonly isDefaultFallback: boolean;
}

/**
 * Parses and compresses an IPv6 literal into RFC 5952 lowercase canonical form
 * (matching Rust `Ipv6Addr::to_string()`), returning `null` if malformed.
 */
export function canonicalizeIpv6Literal(raw: string): string | null {
  const clean = raw.trim();
  if (!clean || !clean.includes(":") || /[^0-9a-fA-F:.]/.test(clean)) {
    return null;
  }
  const doubleColonParts = clean.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }
  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const groups: number[] = [];
    for (let idx = 0; idx < tokens.length; idx += 1) {
      const tok = tokens[idx] ?? "";
      if (!tok) return null;
      if (allowIpv4Tail && idx === tokens.length - 1 && tok.includes(".")) {
        const octets = tok.split(".");
        if (
          octets.length !== 4 ||
          !octets.every((o) => /^(?:0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255)
        ) {
          return null;
        }
        groups.push((Number(octets[0]) << 8) | Number(octets[1]));
        groups.push((Number(octets[2]) << 8) | Number(octets[3]));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        groups.push(Number.parseInt(tok, 16));
      }
    }
    return groups;
  };
  let hextets: number[];
  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0] ?? "", false);
    const right = parseSide(doubleColonParts[1] ?? "", true);
    if (!left || !right || left.length + right.length >= 8) return null;
    const zeros = Array.from({ length: 8 - left.length - right.length }, () => 0);
    hextets = [...left, ...zeros, ...right];
  } else {
    const full = parseSide(clean, true);
    if (!full || full.length !== 8) return null;
    hextets = full;
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (hextets[i] === 0) {
      if (curStart < 0) curStart = i;
      curLen += 1;
      if (curLen >= 2 && curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestStart < 0) {
    return hextets.map((h) => h.toString(16)).join(":");
  }
  const head = hextets.slice(0, bestStart).map((h) => h.toString(16)).join(":");
  const tail = hextets.slice(bestStart + bestLen).map((h) => h.toString(16)).join(":");
  return `${head}::${tail}`;
}

/**
 * Normalizes an optional route or site `host` pattern (`"Blog.Example.com."` -> `"blog.example.com"`,
 * `"*.Example.com"` -> `"*.example.com"`, `"[2001:DB8:0:0::1]"` -> `"2001:db8::1"`).
 */
export function canonicalizeRouteHostScope(rawHost?: string | null): string | null {
  if (!rawHost) {
    return null;
  }
  const trimmed = rawHost.trim();
  if (!trimmed || !isValidRouteHostPattern(trimmed)) {
    return null;
  }
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    return canonicalizeIpv6Literal(trimmed.slice(1, -1));
  }
  if (trimmed.includes(":")) {
    return canonicalizeIpv6Literal(trimmed);
  }
  const withoutTrailingDot = trimmed.endsWith(".") ? trimmed.slice(0, -1) : trimmed;
  return withoutTrailingDot.toLowerCase();
}

/**
 * Collects unique normalized host patterns from `[[sites]]` and `[[routes]]` in declaration order.
 */
export function collectKnownRouteHosts(
  sites?: readonly Pick<SiteView, "host">[],
  routes?: readonly Pick<RouteRule, "host">[],
): string[] {
  const hosts: string[] = [];
  const pushHost = (candidate?: string | null) => {
    const normalized = canonicalizeRouteHostScope(candidate);
    if (normalized && !hosts.includes(normalized)) {
      hosts.push(normalized);
    }
  };
  for (const site of sites ?? []) {
    pushHost(site.host);
  }
  for (const rule of routes ?? []) {
    pushHost(rule.host);
  }
  return hosts;
}

/**
 * Returns `true` when `ruleHost` matches every domain covered by `targetScope`
 * (`null` = all domains, `"chat.example.com"` = exact domain, `"*.example.com"` = subdomain wildcard).
 */
export function ruleHostCoversScope(
  ruleHost: string | null | undefined,
  targetScope: string | null | undefined,
): boolean {
  const rawRule = ruleHost?.trim() ?? "";
  if (!rawRule) {
    return true;
  }
  const cleanRule = canonicalizeRouteHostScope(rawRule);
  if (!cleanRule) {
    return false;
  }
  const rawTarget = targetScope?.trim() ?? "";
  if (!rawTarget) {
    return false;
  }
  const cleanTarget =
    normalizeSimulatedHost(rawTarget) ?? canonicalizeRouteHostScope(rawTarget);
  if (!cleanTarget) {
    return false;
  }
  if (cleanTarget.startsWith("*.")) {
    return (
      cleanRule === cleanTarget ||
      (cleanRule.startsWith("*.") && hostPatternMatches(cleanRule, cleanTarget.slice(2)))
    );
  }
  return hostPatternMatches(cleanRule, cleanTarget);
}

function normalizeNonRootStem(rawPath: string): string {
  const canonical = canonicalizePolicyPath(rawPath || "/");
  return canonical.length > 1 && canonical.endsWith("/") ? canonical.slice(0, -1) : canonical;
}

function isValidDraftPathPattern(rawPattern: string): boolean {
  return /^\/[^*]*\*?$/.test(rawPattern);
}

/**
 * Returns `true` when `earlierPattern` provably matches every URL path matched by `laterPattern`.
 */
export function routePatternCovers(earlierPattern: string, laterPattern: string): boolean {
  const earlier = earlierPattern.trim();
  const later = laterPattern.trim();
  if (!isValidDraftPathPattern(earlier) || !isValidDraftPathPattern(later)) {
    return false;
  }
  if (earlier === "/*") {
    return true;
  }
  if (earlier.endsWith("/*")) {
    const stem1 = normalizeNonRootStem(earlier.slice(0, -2) || "/");
    if (stem1 === "/") {
      return true;
    }
    if (later === "/*") {
      return false;
    }
    if (later.endsWith("/*")) {
      const stem2 = normalizeNonRootStem(later.slice(0, -2) || "/");
      return stem2 === stem1 || (stem2.startsWith(stem1) && stem2[stem1.length] === "/");
    }
    if (later.endsWith("*")) {
      const rawPrefix2 = later.slice(0, -1);
      const prefix2 = rawPrefix2.endsWith("/")
        ? `${normalizeNonRootStem(rawPrefix2)}/`
        : normalizeNonRootStem(rawPrefix2);
      return prefix2.startsWith(`${stem1}/`);
    }
    const clean2 = normalizeNonRootStem(later);
    return clean2 === stem1 || (clean2.startsWith(stem1) && clean2[stem1.length] === "/");
  }
  if (earlier.endsWith("*")) {
    const rawPrefix1 = earlier.slice(0, -1);
    const prefix1 = rawPrefix1.endsWith("/")
      ? `${normalizeNonRootStem(rawPrefix1)}/`
      : normalizeNonRootStem(rawPrefix1);
    if (later === "/*") {
      return prefix1 === "/";
    }
    if (later.endsWith("/*")) {
      const stem2 = normalizeNonRootStem(later.slice(0, -2) || "/");
      return stem2.startsWith(prefix1);
    }
    if (later.endsWith("*")) {
      const rawPrefix2 = later.slice(0, -1);
      const prefix2 = rawPrefix2.endsWith("/")
        ? `${normalizeNonRootStem(rawPrefix2)}/`
        : normalizeNonRootStem(rawPrefix2);
      return prefix2.startsWith(prefix1);
    }
    return normalizeNonRootStem(later).startsWith(prefix1);
  }
  if (later.endsWith("*")) {
    return false;
  }
  return normalizeNonRootStem(earlier) === normalizeNonRootStem(later);
}

/**
 * Finds the first route rule that can never match because an earlier rule covers both its domain and path.
 */
export function findFirstShadowedRoute(
  routes: readonly RouteRule[],
): ShadowedRouteWarning | null {
  for (let idx = 1; idx < routes.length; idx += 1) {
    const rule = routes[idx];
    if (
      !rule ||
      !isValidDraftPathPattern(rule.pattern.trim()) ||
      !isValidRouteHostPattern(rule.host ?? "")
    ) {
      continue;
    }
    for (let blockerIdx = 0; blockerIdx < idx; blockerIdx += 1) {
      const blocker = routes[blockerIdx];
      if (
        !blocker ||
        !isValidDraftPathPattern(blocker.pattern.trim()) ||
        !isValidRouteHostPattern(blocker.host ?? "")
      ) {
        continue;
      }
      if (
        ruleHostCoversScope(blocker.host, rule.host) &&
        routePatternCovers(blocker.pattern, rule.pattern)
      ) {
        return {
          ruleIndex: idx,
          blockerIndex: blockerIdx,
          rule,
          blocker,
        };
      }
    }
  }
  return null;
}

/**
 * Mirrors Rust `SilkGateConfig::find_site_for_host` (exact match -> longest `*.` wildcard -> `defaultTarget`).
 */
export function resolveSimulatedBackend(
  simulatedHost: string | null,
  sites: readonly SiteView[] | undefined,
  defaultTarget?: string,
): SimulatedBackendMatch | null {
  if (!sites || sites.length === 0 || !simulatedHost) {
    return null;
  }
  for (const site of sites) {
    const pattern = site.host.trim();
    if (!pattern.startsWith("*.") && hostPatternMatches(pattern, simulatedHost)) {
      return {
        target: site.target,
        matchedSiteHost: site.host,
        hasCustomTls: Boolean(
          site.has_custom_tls || (site.cert_file?.trim() && site.key_file?.trim()),
        ),
        isDefaultFallback: false,
      };
    }
  }
  let bestWildcard: SiteView | null = null;
  let bestLength = 0;
  for (const site of sites) {
    const pattern = site.host.trim();
    if (
      pattern.startsWith("*.") &&
      hostPatternMatches(pattern, simulatedHost) &&
      pattern.length > bestLength
    ) {
      bestLength = pattern.length;
      bestWildcard = site;
    }
  }
  if (bestWildcard) {
    return {
      target: bestWildcard.target,
      matchedSiteHost: bestWildcard.host,
      hasCustomTls: Boolean(
        bestWildcard.has_custom_tls ||
          (bestWildcard.cert_file?.trim() && bestWildcard.key_file?.trim()),
      ),
      isDefaultFallback: false,
    };
  }
  if (!defaultTarget) {
    return null;
  }
  return {
    target: defaultTarget,
    matchedSiteHost: null,
    hasCustomTls: false,
    isDefaultFallback: true,
  };
}

/**
 * Replaces or prepends a concrete domain on the Route Simulator input while preserving any typed path/query.
 */
export function applyHostToSimulatorInput(currentInput: string, siteHostPattern: string): string {
  const cleanPattern = canonicalizeRouteHostScope(siteHostPattern) ?? siteHostPattern.trim().toLowerCase();
  const rawSample = cleanPattern.startsWith("*.") ? `app.${cleanPattern.slice(2)}` : cleanPattern;
  const sampleHost = rawSample.includes(":") && !rawSample.startsWith("[") ? `[${rawSample}]` : rawSample;
  const trimmed = currentInput.trim();
  if (!trimmed) {
    return `${sampleHost}/`;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      return `${sampleHost}${parsed.pathname || "/"}${parsed.search}`;
    } catch {
      // Fall through when URL typing is incomplete.
    }
  }
  if (trimmed.startsWith("/")) {
    return `${sampleHost}${trimmed}`;
  }
  const slashIdx = trimmed.indexOf("/");
  if (slashIdx < 0) {
    return normalizeSimulatedHost(trimmed) ? `${sampleHost}/` : `${sampleHost}/${trimmed}`;
  }
  const firstSeg = trimmed.slice(0, slashIdx);
  if (normalizeSimulatedHost(firstSeg)) {
    return `${sampleHost}${trimmed.slice(slashIdx)}`;
  }
  return `${sampleHost}/${trimmed}`;
}

/**
 * Collects unique selectable domains (including wildcard scopes) for Live Inspector's domain dropdown.
 */
export function collectInterceptDomains(
  items: readonly Pick<InterceptRecord, "host">[],
  sites?: readonly Pick<SiteView, "host">[],
  activeDomain?: string,
  routes?: readonly Pick<RouteRule, "host">[],
): string[] {
  const domains: string[] = [];
  const pushHost = (raw?: string | null) => {
    const clean = raw?.trim().toLowerCase() ?? "";
    if (clean && !domains.includes(clean)) {
      domains.push(clean);
    }
  };
  for (const site of sites ?? []) {
    pushHost(site.host);
  }
  for (const route of routes ?? []) {
    pushHost(route.host);
  }
  for (const item of items) {
    pushHost(item.host);
  }
  pushHost(activeDomain);
  return domains;
}

/**
 * Validates a `[[sites]].host` domain or `*.domain.tld` wildcard (must be non-empty).
 */
export function isValidSiteHost(rawHost: string): boolean {
  const trimmed = rawHost.trim();
  return trimmed.length > 0 && isValidRouteHostPattern(trimmed);
}

/**
 * Validates an upstream target URL (`http://...`, `https://...`, or `unix:///abs/path.sock`).
 */
export function isValidUpstreamTarget(rawTarget: string): boolean {
  const trimmed = rawTarget.trim();
  if (!trimmed || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }
  if (trimmed.startsWith("unix://")) {
    const socketPath = trimmed.slice(7);
    return socketPath.startsWith("/") && socketPath.length > 1 && !/[?#]/.test(socketPath);
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.hostname.length > 0 &&
      !parsed.hash
    );
  } catch {
    return false;
  }
}

/**
 * Normalizes a `SiteView` or draft `SiteRule` into a canonical `SiteRule` payload for diffing and saving.
 */
export function normalizeSiteRule(site: SiteView | SiteRule): SiteRule {
  const canonicalHost = canonicalizeRouteHostScope(site.host) ?? site.host.trim();
  const targetHost = site.target_host?.trim();
  const targetSni = site.target_sni?.trim();
  const certFile = site.cert_file?.trim();
  const keyFile = site.key_file?.trim();
  return {
    host: canonicalHost,
    target: site.target.trim(),
    ...(typeof site.preserve_host === "boolean" ? { preserve_host: site.preserve_host } : {}),
    ...(targetHost ? { target_host: targetHost } : {}),
    ...(targetSni ? { target_sni: targetSni } : {}),
    ...(certFile ? { cert_file: certFile } : {}),
    ...(keyFile ? { key_file: keyFile } : {}),
  };
}

