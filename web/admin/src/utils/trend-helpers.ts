/**
 * Pure, DOM-independent time-series aggregation and gap-filling helpers for the
 * Overview `24h` (`1m`) and `7d` (`1h`) traffic trend chart.
 */

import type { AuditLogRow, RouteRule, SiteView, TrendBucketPoint, TrendsSnapshot } from "../api/types";

export type TrendRangeKey = "1h" | "6h" | "24h" | "7d";

export interface DisplayTrendBar {
  readonly fromUnix: number;
  readonly toUnix: number;
  readonly passed: number;
  readonly challenged: number;
  readonly blocked: number;
  readonly upstreamErrors: number;
  readonly total: number;
  readonly topTarget: string | null;
  readonly topSource: string | null;
}

export interface TrendSeriesSummary {
  readonly range: TrendRangeKey;
  readonly stepSecs: number;
  readonly bars: readonly DisplayTrendBar[];
  readonly maxBarTotal: number;
  readonly passedTotal: number;
  readonly challengedTotal: number;
  readonly blockedTotal: number;
  readonly upstreamErrorsTotal: number;
  readonly totalRequests: number;
}

interface RangeSpec {
  readonly source: "minutes_24h" | "hours_7d";
  readonly rawStepSecs: number;
  readonly stepSecs: number;
  readonly barCount: number;
}

const RANGE_SPECS: Readonly<Record<TrendRangeKey, RangeSpec>> = {
  "1h": { source: "minutes_24h", rawStepSecs: 60, stepSecs: 60, barCount: 60 },
  "6h": { source: "minutes_24h", rawStepSecs: 60, stepSecs: 300, barCount: 72 },
  "24h": { source: "minutes_24h", rawStepSecs: 60, stepSecs: 900, barCount: 96 },
  "7d": { source: "hours_7d", rawStepSecs: 3600, stepSecs: 7200, barCount: 84 },
};

/**
 * Collects sorted selectable site domains from active trend rings, configured `[[sites]]`,
 * and host-scoped `[[routes]]`.
 */
export function collectTrendDomains(
  trends: TrendsSnapshot | undefined,
  configuredSites: readonly SiteView[] | undefined,
  selectedDomain = "",
  configuredRoutes: readonly RouteRule[] | undefined = undefined,
): string[] {
  const seen = new Set<string>();
  for (const site of configuredSites ?? []) {
    const clean = site.host.trim().toLowerCase();
    if (clean) seen.add(clean);
  }
  for (const route of configuredRoutes ?? []) {
    const clean = route.host?.trim().toLowerCase() ?? "";
    if (clean) seen.add(clean);
  }
  if (trends?.sites) {
    for (const host of Object.keys(trends.sites)) {
      const clean = host.trim().toLowerCase();
      if (clean) seen.add(clean);
    }
  }
  const active = selectedDomain.trim().toLowerCase();
  if (active) seen.add(active);
  return [...seen].sort((left, right) => left.localeCompare(right));
}

/**
 * Builds a uniform, gap-filled bar array for `range` and optional `domain` (`""` = global),
 * aggregating adjacent raw buckets and preserving dominant spike target attribution.
 */
export function buildTrendSeries(
  trends: TrendsSnapshot | undefined,
  range: TrendRangeKey,
  domain = "",
  fallbackNowUnix = Math.floor(Date.now() / 1000),
): TrendSeriesSummary {
  const spec = RANGE_SPECS[range];
  const rawNow = trends?.now_unix && trends.now_unix > 0 ? trends.now_unix : fallbackNowUnix;
  const alignedEnd = Math.floor(rawNow / spec.stepSecs) * spec.stepSecs;
  const startUnix = Math.max(0, alignedEnd - (spec.barCount - 1) * spec.stepSecs);

  const normalizedDomain = domain.trim().toLowerCase();
  const siteSeries = normalizedDomain ? trends?.sites?.[normalizedDomain] : undefined;
  const rawPoints: readonly TrendBucketPoint[] = normalizedDomain
    ? (spec.source === "minutes_24h" ? siteSeries?.minutes_24h : siteSeries?.hours_7d) ?? []
    : (spec.source === "minutes_24h" ? trends?.minutes_24h : trends?.hours_7d) ?? [];

  interface MutableBar {
    fromUnix: number;
    toUnix: number;
    passed: number;
    challenged: number;
    blocked: number;
    upstreamErrors: number;
    bestSpikeWeight: number;
    topTarget: string | null;
    topSource: string | null;
  }

  const slots: MutableBar[] = Array.from({ length: spec.barCount }, (_, idx) => {
    const fromUnix = startUnix + idx * spec.stepSecs;
    return {
      fromUnix,
      toUnix: fromUnix + spec.stepSecs - 1,
      passed: 0,
      challenged: 0,
      blocked: 0,
      upstreamErrors: 0,
      bestSpikeWeight: 0,
      topTarget: null,
      topSource: null,
    };
  });

  for (const point of rawPoints) {
    if (!point || typeof point.ts !== "number" || point.ts < startUnix) continue;
    const index = Math.floor((point.ts - startUnix) / spec.stepSecs);
    if (index < 0 || index >= slots.length) continue;
    const slot = slots[index];
    if (!slot) continue;

    const passed = point.passed ?? 0;
    const challenged = point.challenged ?? 0;
    const blocked = point.blocked ?? 0;
    const errors = point.upstream_errors ?? 0;
    slot.passed += passed;
    slot.challenged += challenged;
    slot.blocked += blocked;
    slot.upstreamErrors += errors;

    const spikeWeight = challenged + blocked;
    if (point.top_target && spikeWeight >= slot.bestSpikeWeight) {
      slot.bestSpikeWeight = spikeWeight;
      slot.topTarget = point.top_target;
      slot.topSource = point.top_source ?? null;
    }
  }

  let maxBarTotal = 0;
  let passedTotal = 0;
  let challengedTotal = 0;
  let blockedTotal = 0;
  let upstreamErrorsTotal = 0;

  const bars: DisplayTrendBar[] = slots.map((slot) => {
    const total = slot.passed + slot.challenged + slot.blocked;
    if (total > maxBarTotal) maxBarTotal = total;
    passedTotal += slot.passed;
    challengedTotal += slot.challenged;
    blockedTotal += slot.blocked;
    upstreamErrorsTotal += slot.upstreamErrors;
    return {
      fromUnix: slot.fromUnix,
      toUnix: slot.toUnix,
      passed: slot.passed,
      challenged: slot.challenged,
      blocked: slot.blocked,
      upstreamErrors: slot.upstreamErrors,
      total,
      topTarget: slot.topTarget,
      topSource: slot.topSource,
    };
  });

  return {
    range,
    stepSecs: spec.stepSecs,
    bars,
    maxBarTotal,
    passedTotal,
    challengedTotal,
    blockedTotal,
    upstreamErrorsTotal,
    totalRequests: passedTotal + challengedTotal + blockedTotal,
  };
}

/**
 * Builds stable, pairwise-distinct Preact/expansion row identities for an audit log list.
 *
 * Includes `kind`, `id`, `request_id`, `action`, and `status` alongside an occurrence ordinal
 * so companion Observe-mode `intercept` + `access` rows (or same-second requests when
 * `propagate_request_id` is disabled) never collide or expand together.
 */
export function buildAuditRowKeys(items: readonly AuditLogRow[]): string[] {
  const seenCounts = new Map<string, number>();
  return items.map((row) => {
    const base = `${row.kind}-${row.ts}-${row.id ?? ""}-${row.request_id ?? ""}-${row.action}-${row.status ?? ""}-${row.method ?? ""}-${row.host ?? ""}-${row.path ?? ""}`;
    const count = seenCounts.get(base) ?? 0;
    seenCounts.set(base, count + 1);
    return `${base}#${count}`;
  });
}

/**
 * Formats byte counts (`total_disk_bytes` / `bytes_out`) into human-readable `B / KB / MB / GB`.
 */
export function formatByteSize(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes) || bytes < 0) return "—";
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}
