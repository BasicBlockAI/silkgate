import { useState } from "preact/hooks";
import type { AdminConfigResponse, MetricsSnapshot } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { hasMultiDomainPolicy } from "../utils/policy-helpers";
import {
  type DisplayTrendBar,
  type TrendRangeKey,
  buildTrendSeries,
  collectTrendDomains,
} from "../utils/trend-helpers";
import { Icon } from "./Controls";

export interface TrendWindowSelection {
  readonly from: number;
  readonly to: number;
  readonly host?: string;
}

interface TrafficTrendsCardProps {
  readonly metrics: MetricsSnapshot;
  readonly config: AdminConfigResponse;
  readonly messages: AdminLocaleMessages;
  readonly onInspectWindow?: (selection: TrendWindowSelection) => void;
}

const CHART_WIDTH = 760;
const CHART_HEIGHT = 152;
const PLOT_LEFT = 40;
const PLOT_RIGHT = 748;
const PLOT_TOP = 14;
const PLOT_BOTTOM = 126;
const PLOT_WIDTH = PLOT_RIGHT - PLOT_LEFT;
const PLOT_HEIGHT = PLOT_BOTTOM - PLOT_TOP;

function formatAxisStamp(unixSec: number, range: TrendRangeKey): string {
  try {
    const locale = typeof document !== "undefined" ? document.documentElement.lang || undefined : undefined;
    const date = new Date(unixSec * 1000);
    if (range === "7d") {
      return new Intl.DateTimeFormat(locale, {
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      }).format(date);
    }
    return new Intl.DateTimeFormat(locale, {
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(date);
  } catch {
    return String(unixSec);
  }
}

function formatWindowRange(bar: DisplayTrendBar, range: TrendRangeKey): string {
  const start = formatAxisStamp(bar.fromUnix, range);
  const end = formatAxisStamp(bar.toUnix + 1, range === "7d" ? "24h" : range);
  return `${start} – ${end}`;
}

function formatCompactScale(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (value >= 10_000) return `${Math.round(value / 1_000)}k`;
  if (value >= 1_000) return `${(value / 1_000).toFixed(1)}k`;
  return String(value);
}

export function TrafficTrendsCard({
  metrics,
  config,
  messages,
  onInspectWindow,
}: TrafficTrendsCardProps) {
  const { trends: copy } = messages;
  const [range, setRange] = useState<TrendRangeKey>("24h");
  const [domain, setDomain] = useState("");
  const [activeIndex, setActiveIndex] = useState<number | null>(null);

  const domainOptions = collectTrendDomains(metrics.trends, config.sites, domain);
  const showDomainSelect =
    hasMultiDomainPolicy(config.sites, config.routes) || domainOptions.length > 0;
  const summary = buildTrendSeries(metrics.trends, range, domain);
  const { bars, maxBarTotal } = summary;
  const scaleMax = Math.max(4, maxBarTotal);

  const defaultIdx = (() => {
    for (let idx = bars.length - 1; idx >= 0; idx -= 1) {
      const candidate = bars[idx];
      if (candidate && (candidate.total > 0 || candidate.upstreamErrors > 0)) return idx;
    }
    return bars.length - 1;
  })();
  const resolvedIndex =
    activeIndex !== null && activeIndex >= 0 && activeIndex < bars.length ? activeIndex : defaultIdx;
  const activeBar = bars[resolvedIndex] ?? null;

  const ranges: readonly [TrendRangeKey, string][] = [
    ["1h", copy.range1h],
    ["6h", copy.range6h],
    ["24h", copy.range24h],
    ["7d", copy.range7d],
  ];

  const slotWidth = PLOT_WIDTH / Math.max(1, bars.length);
  const barWidth = Math.max(2, slotWidth * 0.72);
  const tickIndices = [
    0,
    Math.floor((bars.length - 1) * 0.25),
    Math.floor((bars.length - 1) * 0.5),
    Math.floor((bars.length - 1) * 0.75),
    Math.max(0, bars.length - 1),
  ];

  function inspectBar(bar: DisplayTrendBar) {
    if (!onInspectWindow) return;
    onInspectWindow({
      from: bar.fromUnix,
      to: bar.toUnix,
      ...(domain ? { host: domain } : {}),
    });
  }

  return (
    <section class="panel trends-card">
      <div class="panel-head trends-head">
        <div class="trends-title-wrap">
          <h2>
            <Icon name="pulse" size={18} />
            {copy.title}
          </h2>
          <span class="badge">{copy.persistedBadge}</span>
        </div>
        <div class="tools trends-controls">
          {showDomainSelect && (
            <select
              class="domain-filter"
              aria-label={copy.domainLabel}
              value={domain}
              onChange={(event) => {
                setDomain(event.currentTarget.value);
                setActiveIndex(null);
              }}
            >
              <option value="">{copy.domainAll}</option>
              {domainOptions.map((host) => (
                <option key={host} value={host}>
                  {host}
                </option>
              ))}
            </select>
          )}
          <div class="seg-group" role="group" aria-label={copy.title}>
            {ranges.map(([key, label]) => (
              <button
                key={key}
                type="button"
                class="seg-btn"
                aria-pressed={range === key}
                onClick={() => {
                  setRange(key);
                  setActiveIndex(null);
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div class="trends-legend">
        <div class="trends-kpis">
          <span>
            <i class="dot pass" />
            {copy.legendPassed} <strong>{summary.passedTotal.toLocaleString()}</strong>
          </span>
          <span>
            <i class="dot check" />
            {copy.legendChallenged} <strong>{summary.challengedTotal.toLocaleString()}</strong>
          </span>
          <span>
            <i class="dot deny" />
            {copy.legendBlocked} <strong>{summary.blockedTotal.toLocaleString()}</strong>
          </span>
          {summary.upstreamErrorsTotal > 0 && (
            <span class="err">
              <i class="dot err-ring" />
              {copy.legendOrigin5xx} <strong>{summary.upstreamErrorsTotal.toLocaleString()}</strong>
            </span>
          )}
        </div>
        {onInspectWindow && <small class="trends-hint">{copy.clickHint}</small>}
      </div>

      <div class="trends-chart-wrap">
        <svg
          class="trends-svg"
          viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
          role="img"
          aria-label={copy.title}
          tabIndex={0}
          onKeyDown={(event) => {
            if (event.key === "ArrowLeft") {
              event.preventDefault();
              setActiveIndex(Math.max(0, resolvedIndex - 1));
            } else if (event.key === "ArrowRight") {
              event.preventDefault();
              setActiveIndex(Math.min(bars.length - 1, resolvedIndex + 1));
            } else if ((event.key === "Enter" || event.key === " ") && activeBar) {
              event.preventDefault();
              inspectBar(activeBar);
            }
          }}
        >
          {[0, 0.5, 1].map((ratio) => {
            const y = PLOT_BOTTOM - ratio * PLOT_HEIGHT;
            const val = Math.round(ratio * scaleMax);
            return (
              <g key={ratio}>
                <line
                  x1={PLOT_LEFT}
                  y1={y}
                  x2={PLOT_RIGHT}
                  y2={y}
                  class="trends-grid-line"
                />
                <text x={PLOT_LEFT - 6} y={y + 4} text-anchor="end" class="trends-axis-text">
                  {formatCompactScale(val)}
                </text>
              </g>
            );
          })}

          {bars.map((bar, idx) => {
            const xCenter = PLOT_LEFT + idx * slotWidth + slotWidth / 2;
            const x = xCenter - barWidth / 2;
            const passH = (bar.passed / scaleMax) * PLOT_HEIGHT;
            const chalH = (bar.challenged / scaleMax) * PLOT_HEIGHT;
            const blkH = (bar.blocked / scaleMax) * PLOT_HEIGHT;
            const passY = PLOT_BOTTOM - passH;
            const chalY = passY - chalH;
            const blkY = chalY - blkH;
            const isSelected = idx === resolvedIndex;

            return (
              <g
                key={bar.fromUnix}
                class={`trends-bar-group ${isSelected ? "active" : ""}`}
                onPointerEnter={() => setActiveIndex(idx)}
                onClick={() => {
                  setActiveIndex(idx);
                  inspectBar(bar);
                }}
              >
                <rect
                  x={PLOT_LEFT + idx * slotWidth}
                  y={PLOT_TOP}
                  width={slotWidth}
                  height={PLOT_HEIGHT}
                  class="trends-hit-zone"
                />
                {bar.passed > 0 && (
                  <rect
                    x={x}
                    y={passY}
                    width={barWidth}
                    height={Math.max(1.5, passH)}
                    rx={1.2}
                    class="trends-bar-pass"
                  />
                )}
                {bar.challenged > 0 && (
                  <rect
                    x={x}
                    y={chalY}
                    width={barWidth}
                    height={Math.max(1.5, chalH)}
                    rx={1.2}
                    class="trends-bar-check"
                  />
                )}
                {bar.blocked > 0 && (
                  <rect
                    x={x}
                    y={blkY}
                    width={barWidth}
                    height={Math.max(1.5, blkH)}
                    rx={1.2}
                    class="trends-bar-deny"
                  />
                )}
                {bar.upstreamErrors > 0 && (
                  <circle
                    cx={xCenter}
                    cy={Math.max(PLOT_TOP + 3, blkY - 4)}
                    r={2.4}
                    class="trends-err-dot"
                  />
                )}
              </g>
            );
          })}

          {tickIndices.map((idx, pos) => {
            const bar = bars[idx];
            if (!bar) return null;
            const x = PLOT_LEFT + idx * slotWidth + slotWidth / 2;
            const anchor = pos === 0 ? "start" : pos === tickIndices.length - 1 ? "end" : "middle";
            return (
              <text
                key={`tick-${bar.fromUnix}`}
                x={x}
                y={CHART_HEIGHT - 6}
                text-anchor={anchor}
                class="trends-axis-text"
              >
                {formatAxisStamp(bar.fromUnix, range)}
              </text>
            );
          })}
        </svg>
      </div>

      {summary.totalRequests === 0 && summary.upstreamErrorsTotal === 0 ? (
        <div class="trends-readout muted">{copy.empty}</div>
      ) : (
        activeBar && (
          <div class="trends-readout">
            <div class="trends-readout-main">
              <code>{formatWindowRange(activeBar, range)}</code>
              <span class="ok">
                {copy.legendPassed}: <strong>{activeBar.passed.toLocaleString()}</strong>
              </span>
              <span class="warn">
                {copy.legendChallenged}: <strong>{activeBar.challenged.toLocaleString()}</strong>
              </span>
              <span class="err">
                {copy.legendBlocked}: <strong>{activeBar.blocked.toLocaleString()}</strong>
              </span>
              {activeBar.upstreamErrors > 0 && (
                <span class="badge badge-err">
                  {copy.legendOrigin5xx}: {activeBar.upstreamErrors.toLocaleString()}
                </span>
              )}
              {activeBar.topTarget && (
                <span class="trends-spike">
                  {copy.topSpikeLabel}: <code>{activeBar.topTarget}</code>
                  {activeBar.topSource && <small> ({activeBar.topSource})</small>}
                </span>
              )}
            </div>
            {onInspectWindow && (
              <button
                type="button"
                class="btn small"
                onClick={() => inspectBar(activeBar)}
              >
                <Icon name="search" size={13} />
                {copy.inspectWindowButton}
              </button>
            )}
          </div>
        )
      )}
    </section>
  );
}
