import type {
  AdminConfigResponse,
  AsnRuleMode,
  CountryRuleMode,
  InterceptRecord,
  MetricsSnapshot,
} from "../api/client";
import type { Sample } from "../api/useGateway";
import type { AdminLocaleMessages } from "../i18n/types";
import { overviewCards, crawlerTraffic } from "../utils/overview";
import { ActivityList } from "./ActivityList";
import { HelpTip, Icon, type IconName } from "./Controls";
import type { GeoIpDownloadProps } from "./GeoIpDownloadButton";
import { Intelligence } from "./Intelligence";
import { TrafficTrendsCard, type TrendWindowSelection } from "./TrafficTrendsCard";

export interface OverviewProps extends GeoIpDownloadProps {
  metrics: MetricsSnapshot;
  config: AdminConfigResponse;
  events: readonly InterceptRecord[];
  history: readonly Sample[];
  onSetAsnRule: (asn: number, mode: AsnRuleMode) => Promise<boolean>;
  onSetCountryRule?: (country: string, mode: CountryRuleMode) => Promise<boolean>;
  onOpenPolicies: () => void;
  onOpenIntercepts: () => void;
  onInspectTrendWindow?: (selection: TrendWindowSelection) => void;
}

const categoryIcons = ["globe", "link", "sparkle", "code", "layers", "ban"] as const;
const icons: Record<keyof Sample, IconName> = { traffic: "pulse", human: "users", defense: "shield" };
const tones = { allow: "ok", challenge: "warn", deny: "err" };

function Trend({ samples, label }: { samples: number[]; label: string }) {
  if (samples.length < 3) return null;
  const low = Math.min(...samples);
  const high = Math.max(...samples);
  if (high === low) return null;
  const points = samples.map((value, index) => ({
    x: 108 - (samples.length - index - 1) * 7.5,
    y: 32 - (26 * (value - low)) / Math.max(high - low, 1),
  }));
  const line = points.map(({ x, y }) => `${x},${y}`).join(" ");
  return (
    <svg class="trend" viewBox="0 0 114 40" role="img" aria-label={label}>
      <title>
        {label} · {samples.join(" → ")}
      </title>
      <polygon points={`${points[0].x},39 ${line} 108,39`} fill="currentColor" opacity=".08" />
      <polyline points={line} fill="none" stroke="currentColor" stroke-linejoin="round" stroke-width="2" />
      <circle cx="108" cy={points.at(-1)?.y} r="3" fill="currentColor" />
    </svg>
  );
}

function formatCumulativeLabel(sinceUnix: number | undefined, ui: AdminLocaleMessages["ui"]): string {
  if (!sinceUnix || sinceUnix <= 0) return ui.total;
  try {
    const locale = typeof document !== "undefined" ? document.documentElement.lang || undefined : undefined;
    const stamp = new Intl.DateTimeFormat(locale, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    }).format(new Date(sinceUnix * 1000));
    return ui.sinceTime.replace("{time}", stamp);
  } catch {
    return ui.total;
  }
}

function HealthStrip({ metrics, messages, history }: OverviewProps) {
  const cards = overviewCards(metrics, {
    ...messages.overview,
    silentWasmLabel: messages.ui.silentSolved,
  });
  const origin = cards.find((card) => card.kind === "defense");
  const cumulativeLabel = formatCumulativeLabel(metrics.cumulative_since_unix, messages.ui);
  return (
    <div class="health-strip">
      {cards.map((card) => {
        const badge = card.kind === "traffic" && origin ? origin : card;
        return (
          <section class={`panel health ${card.kind}`} key={card.kind}>
            <div class="between">
              <h2>
                <span class="symbol">
                  <Icon name={icons[card.kind]} size={18} />
                </span>
                {card.label}
              </h2>
              {card.kind === "defense" ? (
                <small>{cumulativeLabel}</small>
              ) : (
                <span class={`badge badge-${badge.tone}`}>
                  {card.kind === "traffic" && <span class="dot" />}
                  {badge.badge}
                  {card.kind === "human" && (
                    <HelpTip label={messages.overview.zeroClickRateLabel} text={messages.help.overview.zeroClick} />
                  )}
                </span>
              )}
            </div>
            <div class="reading">
              <strong>{card.value.toLocaleString()}</strong>
              <Trend label={messages.ui.trend} samples={history.map((sample) => sample[card.kind])} />
            </div>
            {card.kind === "traffic" && (
              <div class="meter pulse-bar" title={card.badge}>
                <i class="pass" style={{ width: `${card.passed}%` }} />
                <i class="check" style={{ width: `${card.gated}%` }} />
              </div>
            )}
            <dl class="breakdown">
              {card.fields.map(([label, value, help], index) => (
                <div key={label}>
                  <dt>
                    {card.kind === "traffic" && <i class={`dot ${index ? "check" : "pass"}`} />}
                    {label}
                    {help && <HelpTip label={label} text={messages.help.overview[help]} />}
                  </dt>
                  <dd>
                    {value.toLocaleString()}
                    {card.kind === "traffic" && index === 0 && card.value > 0 && (
                      <small> · {card.passed}%</small>
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        );
      })}
    </div>
  );
}

function CrawlerMatrix({ metrics, config, messages, onOpenPolicies }: OverviewProps) {
  const { botCategories: copy, policyEditor: editor, ui } = messages;
  const rows = crawlerTraffic(metrics, copy);
  const labels = { allow: editor.actionAllow, challenge: editor.actionChallenge, deny: editor.actionDeny };
  const volume = Math.max(1, ...rows.map((row) => row.total));
  return (
    <section class="panel crawler">
      <div class="panel-head">
        <h2>
          <Icon name="robot" size={19} />
          {copy.sectionTitle}
        </h2>
        <button class="text-button" onClick={onOpenPolicies}>
          {copy.configureLink}
          <Icon name="arrow" />
        </button>
      </div>
      <table>
        <thead>
          <tr>
            <th>{copy.colCategory}</th>
            <th>{copy.colActiveRule}</th>
            <th>{copy.colAllowed}</th>
            <th>{copy.colChallenged}</th>
            <th>{copy.colDenied}</th>
            <th>{ui.volume}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(({ key, label, counts, share }, index) => {
            const rule = config.bots[key];
            return (
              <tr key={key}>
                <th scope="row">
                  <span>
                    <Icon name={categoryIcons[index]} />
                    {label}
                  </span>
                </th>
                <td>
                  <span class={`badge badge-${tones[rule]}`}>{labels[rule]}</span>
                </td>
                <td class={counts.allowed ? "ok" : ""}>{counts.allowed.toLocaleString()}</td>
                <td class={counts.challenged ? "warn" : ""}>{counts.challenged.toLocaleString()}</td>
                <td class={counts.denied ? "err" : ""}>{counts.denied.toLocaleString()}</td>
                <td>
                  <div class="meter" title={`${ui.share} · ${share.toFixed(1)}%`}>
                    <i class="pass" style={{ width: `${(counts.allowed / volume) * 100}%` }} />
                    <i class="check" style={{ width: `${(counts.challenged / volume) * 100}%` }} />
                    <i class="deny" style={{ width: `${(counts.denied / volume) * 100}%` }} />
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

export function OverviewPanel(props: OverviewProps) {
  const { messages, metrics, config, events, onOpenIntercepts, onInspectTrendWindow } = props;
  return (
    <div class="stack">
      <HealthStrip {...props} />
      <TrafficTrendsCard
        metrics={metrics}
        config={config}
        messages={messages}
        onInspectWindow={onInspectTrendWindow}
      />
      <div class="insights">
        <CrawlerMatrix {...props} />
        <Intelligence {...props} />
      </div>
      <section class="panel recent">
        <div class="panel-head">
          <h2>
            <Icon name="clock" size={18} />
            {messages.overview.recentTitle}
          </h2>
          <button class="text-button" onClick={onOpenIntercepts}>
            {messages.overview.recentViewAll}
            <Icon name="arrow" />
          </button>
        </div>
        {events.length ? (
          <ActivityList items={events.slice(0, 5)} messages={messages} />
        ) : (
          <div class="empty">
            <Icon name="pulse" size={26} />
            {messages.overview.recentEmpty}
          </div>
        )}
      </section>
    </div>
  );
}
