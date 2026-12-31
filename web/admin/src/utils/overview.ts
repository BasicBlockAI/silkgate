import type { MetricsSnapshot } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { summarizeOverviewFunnel } from "./inspector-helpers";

type Metrics = Omit<MetricsSnapshot, "gearbox" | "top_routes">;

export const crawlerGroups = [
  ["seo_engines", "verified_seo", "seoEngines"],
  ["social_previews", "social_preview", "socialPreviews"],
  ["ai_search", "ai_search", "aiSearch"],
  ["ai_coding", "ai_coding", "aiCoding"],
  ["ai_training", "ai_training", "aiTraining"],
  ["spoofed_bots", "spoofed_seo", "spoofedBots"],
] as const;

export function crawlerTraffic(metrics: Metrics, labels: AdminLocaleMessages["botCategories"]) {
  const rows = crawlerGroups.map(([key, bucket, name]) => {
    const counts = metrics[bucket];
    const total = counts.allowed + counts.challenged + counts.denied;
    return { key, counts, label: labels[name], total };
  });
  const sum = rows.reduce((count, row) => count + row.total, 0);
  return rows.map((row) => ({ ...row, share: sum ? (row.total / sum) * 100 : 0 }));
}

interface MetricCard {
  kind: "traffic" | "human" | "defense";
  label: string;
  value: number;
  badge: string;
  tone: "ok" | "warn" | "err" | "neutral";
  fields: [label: string, value: number, help?: keyof AdminLocaleMessages["help"]["overview"]][];
  passed?: number;
  gated?: number;
}

export function overviewCards(
  metrics: Metrics,
  labels: AdminLocaleMessages["overview"],
): MetricCard[] {
  const summary = summarizeOverviewFunnel(metrics);
  const { recent60sTotal, recent60sPassPct, zeroClickRatePct } = summary;
  const errors = metrics.upstream_errors_total;
  return [
    {
      kind: "traffic",
      label: labels.pulseTitle,
      value: recent60sTotal,
      tone: recent60sTotal ? "ok" : "neutral",
      badge: `${labels.pulsePassedLabel} · ${recent60sTotal ? recent60sPassPct + "%" : "—"}`,
      passed: recent60sPassPct,
      gated: summary.recent60sInterceptPct,
      fields: [
        [labels.pulsePassedLabel, metrics.recent_60s_passed],
        [labels.pulseInterceptedLabel, metrics.recent_60s_intercepted],
      ],
    },
    {
      kind: "human",
      label: labels.humanTitle,
      value: summary.humanAndExemptTotal,
      tone: zeroClickRatePct === null ? "neutral" : "ok",
      badge: `${labels.zeroClickRateLabel} · ${zeroClickRatePct === null ? "—" : zeroClickRatePct + "%"}`,
      fields: [
        [labels.humanVerifiedLabel, metrics.human_passed_total],
        [labels.exemptStaticLabel, metrics.exempt_passed_total, "exemptAssets"],
        [labels.silentWasmLabel, metrics.silent_challenges_solved],
        [labels.checkboxConfirmedLabel, metrics.checkbox_challenges_solved],
      ],
    },
    {
      kind: "defense",
      label: labels.defenseTitle,
      value: summary.threatsMitigatedTotal,
      tone: errors ? "err" : recent60sTotal ? "ok" : "neutral",
      badge: errors ? `${labels.originErrorsLabel} · ${errors}` : labels.originHealthyBadge,
      fields: [
        [labels.botsBlockedLabel, summary.botDeniedTotal],
        [labels.apiShieldBlockedLabel, summary.apiShieldTotal],
        [labels.sessionIntegrityLabel, summary.sessionIntegrityTotal, "sessionIntegrity"],
        [
          labels.cloudEscalatedLabel,
          metrics.datacenter_escalations_total + (metrics.country_escalations_total ?? 0),
          "cloudEscalated",
        ],
      ],
    },
  ];
}
