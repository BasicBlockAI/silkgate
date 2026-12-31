import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import {
  countryFlagEmoji,
  formatCountryName,
  resolveEffectiveCountryStatus,
  resolveExplicitCountryOverride,
} from "../utils/country-helpers";
import { CopyButton, Icon } from "./Controls";
import { resolveUiLocale } from "./CountryPolicySection";
import { GeoIpDownloadButton } from "./GeoIpDownloadButton";
import type { OverviewProps } from "./OverviewPanel";
import { TabPanel, Tabs } from "./Tabs";

function NetworkMap() {
  return (
    <svg aria-hidden="true" viewBox="0 0 340 132" class="network-map">
      <defs>
        <pattern id="land" width="5" height="5" patternUnits="userSpaceOnUse">
          <circle cx="2" cy="2" r="1.55" fill="currentColor" />
        </pattern>
      </defs>
      <g fill="url(#land)">
        <path d="M5 31 20 17 48 20 67 10 99 12 82 26 95 36 76 50 66 57 68 67 55 58 50 65 68 73 52 70 36 55 26 32Z" />
        <path d="M89 7 132 3 118 23 102 30ZM66 76 86 72 109 89 96 99 82 126 75 119 78 102 67 94Z" />
        <path d="M135 47 146 38 144 29 164 15 181 21 197 12 221 16 227 8 261 16 285 13 329 22 302 34 295 54 288 44 269 65 257 62 254 73 266 91 246 82 236 66 222 61 216 79 201 59 188 60 191 71 181 76 169 54 158 48 151 52Z" />
        <path d="M140 54 160 54 184 76 174 90 169 113 155 119 151 91 134 86 126 72ZM180 102 186 92 182 109ZM260 103 285 92 300 112 289 124 276 115 259 118ZM303 128 317 116 311 128ZM269 82 290 86 287 91ZM118 29 130 32 128 42 119 39Z" />
      </g>
      <path
        d="M54 43Q98-5 158 43T267 47M54 43Q70 50 86 90M158 43Q172 62 158 80"
        stroke="currentColor"
        stroke-width="1.5"
        fill="none"
        stroke-dasharray="3 3"
      />
      {[
        [54, 43],
        [158, 43],
        [267, 47],
        [86, 90],
        [158, 80],
      ].map(([x, y]) => (
        <g key={x + y} fill="var(--accent)">
          <circle cx={x} cy={y} r="7" opacity=".14" />
          <circle cx={x} cy={y} r="3" />
        </g>
      ))}
    </svg>
  );
}

function EmptyGeoIpMap({
  props,
  title,
  readyText,
  dbLoaded,
}: {
  props: OverviewProps;
  title: string;
  readyText: string;
  dbLoaded: boolean;
}) {
  const { messages } = props;
  const geoCommand = messages.ui.geoCommand;
  return (
    <div class="empty map">
      <NetworkMap />
      <strong>{title}</strong>
      <p>{dbLoaded ? readyText : messages.ui.networkTip}</p>
      {!dbLoaded && (
        <div class="tools geoip-tools">
          <GeoIpDownloadButton {...props} />
          <div class="command">
            <Icon name="terminal" />
            <code>{geoCommand}</code>
            <CopyButton value={geoCommand} messages={messages} compact />
          </div>
        </div>
      )}
    </div>
  );
}

function HoldableRows<T>({
  liveRows,
  renderRow,
}: {
  liveRows: readonly T[];
  renderRow: (row: T) => ComponentChildren;
}) {
  const [snapshot, setSnapshot] = useState<readonly T[] | null>(null);
  const rows = snapshot ?? liveRows;
  return (
    <div
      class="network-rows"
      onMouseEnter={() => setSnapshot(rows)}
      onMouseLeave={() => setSnapshot(null)}
      onFocusIn={() => setSnapshot(rows)}
      onFocusOut={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node)) setSnapshot(null);
      }}
    >
      {rows.map(renderRow)}
    </div>
  );
}

function Networks(props: OverviewProps) {
  const { config, metrics, messages, onSetAsnRule, busy } = props;
  const { geoip } = config;
  const { topAsns: copy, ui } = messages;
  if (!metrics.top_asns.length) {
    return (
      <EmptyGeoIpMap
        props={props}
        title={copy.empty}
        readyText={ui.networkReady}
        dbLoaded={geoip.asn_db_loaded}
      />
    );
  }
  return (
    <HoldableRows
      liveRows={metrics.top_asns}
      renderRow={(row) => {
        const denied = geoip.deny_asns.includes(row.asn);
        const escalated = geoip.escalate_asns.includes(row.asn);
        return (
          <div class="network" key={row.asn}>
            <div>
              <strong>{row.as_org || `AS${row.asn}`}</strong>
              {row.is_datacenter && <span class="badge">{ui.datacenter}</span>}
              <small>{[row.country, row.as_org && `AS${row.asn}`].filter(Boolean).join(" · ")}</small>
            </div>
            <div class="network-counts">
              <span class="ok">
                {copy.colAllowed} {row.allowed.toLocaleString()}
              </span>
              <span class="warn">
                {copy.colChallenged} {row.challenged.toLocaleString()}
              </span>
              <span class="err">
                {copy.colDenied} {row.denied.toLocaleString()}
              </span>
            </div>
            <div class="tools">
              {denied && <span class="badge badge-err">{ui.blocked}</span>}
              {escalated && <span class="badge badge-warn">{ui.verify}</span>}
              {!escalated && (
                <button class="btn small" disabled={busy} onClick={() => onSetAsnRule(row.asn, "escalate")}>
                  {copy.escalateAsnButton}
                </button>
              )}
              {!denied && (
                <button class="btn small err" disabled={busy} onClick={() => onSetAsnRule(row.asn, "deny")}>
                  {copy.denyAsnButton}
                </button>
              )}
              {(denied || escalated) && (
                <button class="btn small" disabled={busy} onClick={() => onSetAsnRule(row.asn, "clear")}>
                  {copy.clearAsnButton}
                </button>
              )}
            </div>
          </div>
        );
      }}
    />
  );
}

function Countries(props: OverviewProps) {
  const { config, metrics, messages, onSetCountryRule, busy } = props;
  const { geoip } = config;
  const { topCountries: copy, ui } = messages;
  const locale = resolveUiLocale(messages);
  const liveRows = metrics.top_countries ?? [];

  if (!liveRows.length) {
    return (
      <EmptyGeoIpMap
        props={props}
        title={copy.empty}
        readyText={copy.countryReady}
        dbLoaded={geoip.country_db_loaded}
      />
    );
  }

  const regionalActive = (geoip.non_target_action ?? "none") !== "none";
  const targetCount = geoip.target_countries?.length ?? 0;

  return (
    <HoldableRows
      liveRows={liveRows}
      renderRow={(row) => {
        const status = resolveEffectiveCountryStatus(row.country, geoip);
        const explicit = resolveExplicitCountryOverride(row.country, geoip);
        const isSoleTarget = regionalActive && status === "target" && targetCount <= 1;
        const canReset = explicit !== null && !isSoleTarget;
        const flag = countryFlagEmoji(row.country);
        const displayName = formatCountryName(row.country, locale);
        return (
          <div class="network" key={row.country}>
            <div>
              <strong>{flag ? `${flag} ${displayName}` : displayName}</strong>
              {displayName !== row.country && <small>{row.country}</small>}
            </div>
            <div class="network-counts">
              <span class="ok">
                {copy.colAllowed} {row.allowed.toLocaleString()}
              </span>
              <span class="warn">
                {copy.colChallenged} {row.challenged.toLocaleString()}
              </span>
              <span class="err">
                {copy.colDenied} {row.denied.toLocaleString()}
              </span>
            </div>
            <div class="tools">
              {status === "denied" && <span class="badge badge-err">{ui.blocked}</span>}
              {status === "escalated" && <span class="badge badge-warn">{ui.verify}</span>}
              {status === "target" && <span class="badge badge-ok">{copy.targetBadge}</span>}
              {onSetCountryRule && regionalActive && status !== "target" && (
                <button
                  class="btn small"
                  disabled={busy}
                  onClick={() => onSetCountryRule(row.country, "target")}
                >
                  {copy.targetButton}
                </button>
              )}
              {onSetCountryRule && status !== "escalated" && !isSoleTarget && (
                <button
                  class="btn small"
                  disabled={busy}
                  onClick={() => onSetCountryRule(row.country, "escalate")}
                >
                  {copy.escalateButton}
                </button>
              )}
              {onSetCountryRule && status !== "denied" && !isSoleTarget && (
                <button
                  class="btn small err"
                  disabled={busy}
                  onClick={() => onSetCountryRule(row.country, "deny")}
                >
                  {copy.denyButton}
                </button>
              )}
              {onSetCountryRule && canReset && (
                <button
                  class="btn small"
                  disabled={busy}
                  onClick={() => onSetCountryRule(row.country, "clear")}
                >
                  {regionalActive && (explicit === "escalate" || explicit === "deny")
                    ? copy.useRegionalButton
                    : copy.clearButton}
                </button>
              )}
            </div>
          </div>
        );
      }}
    />
  );
}

export function Intelligence(props: OverviewProps) {
  const { geoip } = props.config;
  const hasCountryPolicy =
    (geoip.non_target_action ?? "none") !== "none" ||
    (geoip.escalate_countries?.length ?? 0) > 0 ||
    (geoip.deny_countries?.length ?? 0) > 0 ||
    (!props.metrics.top_asns.length && (props.metrics.top_countries?.length ?? 0) > 0);
  const [tab, setTab] = useState<"countries" | "networks" | "routes">(
    hasCountryPolicy ? "countries" : "networks",
  );
  const { topRoutes: routes, overview } = props.messages;
  return (
    <section class="panel intelligence">
      <div class="panel-head">
        <Tabs
          id="intel"
          value={tab}
          label={props.messages.topAsns.sectionTitle}
          onChange={setTab}
          options={[
            {
              id: "countries",
              label: (
                <>
                  <Icon name="flag" />
                  {overview.intelTabCountries}
                </>
              ),
            },
            {
              id: "networks",
              label: (
                <>
                  <Icon name="globe" />
                  {overview.intelTabNetworks}
                </>
              ),
            },
            {
              id: "routes",
              label: (
                <>
                  <Icon name="route" />
                  {overview.intelTabRoutes}
                </>
              ),
            },
          ]}
        />
      </div>
      <TabPanel id="intel" value={tab}>
        {tab === "countries" ? (
          <Countries {...props} />
        ) : tab === "networks" ? (
          <Networks {...props} />
        ) : props.metrics.top_routes.length ? (
          <table aria-label={routes.sectionTitle}>
            <thead>
              <tr>
                <th>{routes.colPath}</th>
                <th>{routes.colHits}</th>
                <th>{routes.colAvgLatency}</th>
                <th>{routes.colMaxLatency}</th>
              </tr>
            </thead>
            <tbody>
              {props.metrics.top_routes.map((route) => (
                <tr key={route.path}>
                  <th scope="row">
                    <code>{route.path}</code>
                  </th>
                  <td>{route.hits.toLocaleString()}</td>
                  <td>
                    {route.avg_latency_ms} {routes.unitMs}
                  </td>
                  <td>
                    {route.max_latency_ms} {routes.unitMs}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div class="empty">
            <Icon name="route" size={28} />
            {routes.empty}
          </div>
        )}
      </TabPanel>
    </section>
  );
}
