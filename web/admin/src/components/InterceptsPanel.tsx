import type { ComponentChildren } from "preact";
import { useRef, useState } from "preact/hooks";
import type {
  AdminConfigResponse,
  CountryRuleMode,
  InterceptRecord,
  IpRuleMode,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  normalizeCountryCode,
  resolveEffectiveCountryStatus,
  resolveExplicitCountryOverride,
} from "../utils/country-helpers";
import { downloadFile } from "../utils/download";
import {
  type InterceptFilterKind,
  buildDiagnosticExportPayload,
  collectInterceptDomains,
  countInterceptFilterGroups,
  filterInterceptRecords,
  interceptSearchText,
} from "../utils/inspector-helpers";
import {
  canQuickAllowlistIntercept,
  hasMultiDomainPolicy,
  hostPatternMatches,
  isIpInDenyList,
  isLoopbackIp,
  isPathExemptByFirstMatch,
} from "../utils/policy-helpers";
import { ActivityList } from "./ActivityList";
import { Icon } from "./Controls";

interface InterceptsProps {
  items: readonly InterceptRecord[];
  config: AdminConfigResponse;
  messages: AdminLocaleMessages;
  busy: boolean;
  modeSwitcher?: ComponentChildren;
  onAllowlist: (path: string, host?: string) => Promise<boolean>;
  onSetIpRule: (ip: string, mode: IpRuleMode) => Promise<boolean>;
  onSetCountryRule?: (country: string, mode: CountryRuleMode) => Promise<boolean>;
}

export function InterceptsPanel({
  items,
  config,
  messages,
  busy,
  modeSwitcher,
  onAllowlist,
  onSetIpRule,
  onSetCountryRule,
}: InterceptsProps) {
  const [filter, setFilter] = useState<InterceptFilterKind>("all");
  const [domainFilter, setDomainFilter] = useState("");
  const [{ query, exactIp }, setSearch] = useState({ query: "", exactIp: false });
  const [snapshot, setSnapshot] = useState(items);
  const [inspecting, setInspecting] = useState(false);
  const search = useRef<HTMLInputElement>(null);
  const { intercepts: copy, ui } = messages;
  const multiDomainActive = hasMultiDomainPolicy(config.sites, config.routes);
  const domainOptions = collectInterceptDomains(items, config.sites, domainFilter, config.routes);
  const showDomainFilter = multiDomainActive || domainOptions.length > 1 || Boolean(domainFilter);
  const searching = query.trim().length > 0;
  const records = searching || inspecting ? snapshot : items;
  const domainScopedRecords = domainFilter
    ? records.filter((row) => {
        const lowerHost = row.host?.toLowerCase() ?? "";
        return domainFilter.startsWith("*.")
          ? hostPatternMatches(domainFilter, lowerHost)
          : lowerHost === domainFilter;
      })
    : records;
  const counts = countInterceptFilterGroups(domainScopedRecords);
  const nowUnix = Math.floor(Date.now() / 1000);
  const candidates = exactIp
    ? domainScopedRecords.filter((row) => row.client_ip === query)
    : domainScopedRecords;
  const results = filterInterceptRecords(candidates, filter, exactIp ? "" : query, (row) =>
    interceptSearchText(row, messages, nowUnix),
  );

  const filters: Record<InterceptFilterKind, string> = {
    all: copy.filterAll,
    blocked: copy.filterBlocked,
    challenged: copy.filterChallenged,
    api_shield: copy.filterApiShield,
    observed: copy.filterObserved,
  };

  function changeSearch(next: string, matchAddress = false) {
    if (!searching && !inspecting) setSnapshot(items);
    setSearch({ query: next, exactIp: matchAddress });
    setInspecting(false);
  }

  function exportResults() {
    const payload = buildDiagnosticExportPayload(config, results, filter, query);
    const stamp = payload.exported_at.slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
    downloadFile(`silkgate-intercepts-${stamp}.json`, JSON.stringify(payload, null, 2), "application/json");
  }

  function handleToggleIpBlock(clientIp: string, currentlyBlocked: boolean) {
    if (
      !currentlyBlocked &&
      config.diagnostics?.untrusted_cdn_suspected &&
      typeof window !== "undefined" &&
      typeof window.confirm === "function" &&
      !window.confirm(copy.confirmBlockUntrustedCdnIp.replace(/\{ip\}/g, clientIp))
    ) {
      return;
    }
    void onSetIpRule(clientIp, currentlyBlocked ? "clear" : "deny");
  }

  function remedies(row: InterceptRecord) {
    const blocked = isIpInDenyList(row.client_ip, config.security.deny_ips);
    const exempt = isPathExemptByFirstMatch(row.path, config.routes, row.host);
    const countryCode = onSetCountryRule ? normalizeCountryCode(row.country ?? "") : null;
    const regionalActive = (config.geoip.non_target_action ?? "none") !== "none";
    const countryStatus = countryCode ? resolveEffectiveCountryStatus(countryCode, config.geoip) : "default";
    const countryExplicit = countryCode ? resolveExplicitCountryOverride(countryCode, config.geoip) : null;
    const isSoleTarget =
      regionalActive &&
      countryStatus === "target" &&
      (config.geoip.target_countries?.length ?? 0) <= 1;

    return (
      <>
        {exempt ? (
          <span class="badge badge-ok">{copy.allowlistedBadge}</span>
        ) : (
          canQuickAllowlistIntercept(row.path, row.host, multiDomainActive) && (
            <button
              class="btn small"
              disabled={busy}
              onClick={() => (row.host ? onAllowlist(row.path, row.host) : onAllowlist(row.path))}
            >
              {copy.allowlistButton}
            </button>
          )
        )}
        {countryCode && onSetCountryRule && regionalActive && countryStatus !== "target" && (
          <button
            class="btn small"
            disabled={busy}
            onClick={() => onSetCountryRule(countryCode, "target")}
          >
            {copy.targetCountryButton.replace("{country}", countryCode)}
          </button>
        )}
        {countryCode && onSetCountryRule && (countryExplicit === "escalate" || countryExplicit === "deny") && (
          <button
            class="btn small"
            disabled={busy}
            onClick={() => onSetCountryRule(countryCode, "clear")}
          >
            {(regionalActive ? copy.useRegionalCountryButton : copy.clearCountryButton).replace(
              "{country}",
              countryCode,
            )}
          </button>
        )}
        {countryCode &&
          onSetCountryRule &&
          countryExplicit === null &&
          countryStatus === "default" &&
          !isSoleTarget && (
            <button
              class="btn small"
              disabled={busy}
              onClick={() => onSetCountryRule(countryCode, "escalate")}
            >
              {copy.escalateCountryButton.replace("{country}", countryCode)}
            </button>
          )}
        {!isLoopbackIp(row.client_ip) && (
          <button
            class={`btn small ${blocked ? "ok" : "err"}`}
            disabled={busy}
            onClick={() => handleToggleIpBlock(row.client_ip, blocked)}
          >
            {blocked ? copy.unblockIpButton : copy.blockIpButton}
          </button>
        )}
      </>
    );
  }

  return (
    <section class="panel inspector">
      {modeSwitcher && <div class="panel-head inspector-head">{modeSwitcher}</div>}
      <div class="stream-toolbar">
        <div class="seg-group" role="group" aria-label={copy.sectionTitle}>
          {(Object.keys(filters) as InterceptFilterKind[]).map((id) => (
            <button
              key={id}
              class="seg-btn"
              aria-pressed={filter === id}
              onClick={() => {
                setFilter(id);
                setInspecting(false);
              }}
            >
              {filters[id]}
              <span class="tab-count">{counts[id]}</span>
            </button>
          ))}
        </div>
        {showDomainFilter && (
          <select
            class="domain-filter"
            aria-label={copy.domainFilterLabel}
            value={domainFilter}
            onChange={(event) => {
              setDomainFilter(event.currentTarget.value);
              setInspecting(false);
            }}
          >
            <option value="">{copy.domainFilterAll}</option>
            {domainOptions.map((host) => (
              <option key={host} value={host}>
                {host}
              </option>
            ))}
          </select>
        )}
        <div class="input-icon">
          <Icon name="search" />
          <input
            type="search"
            ref={search}
            value={query}
            aria-label={copy.searchPlaceholder}
            placeholder={copy.searchPlaceholder}
            onInput={(event) => changeSearch(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.key === "Escape" && !event.isComposing) {
                event.preventDefault();
                changeSearch("");
              }
            }}
          />
          {query && (
            <button
              class="icon-button"
              aria-label={ui.clear}
              onClick={() => {
                changeSearch("");
                search.current?.focus();
              }}
            >
              <Icon name="close" />
            </button>
          )}
        </div>
        <button class="btn" disabled={!results.length} onClick={exportResults}>
          <Icon name="download" />
          {results.length ? copy.exportCount.replace("{count}", String(results.length)) : copy.exportJson}
        </button>
      </div>
      <p class="stream-hint" role="status">
        {searching || inspecting ? (
          <>
            <Icon name="pause" size={13} />
            {ui.held}
          </>
        ) : (
          copy.subtitle
        )}
      </p>
      <p class="remedy-hint">{messages.help.allowPath}</p>
      {results.length ? (
        <ActivityList
          key={`${filter}:${domainFilter}:${exactIp}:${query}`}
          items={results}
          messages={messages}
          onInspect={(held) => {
            if (held && !inspecting && !searching) setSnapshot(items);
            setInspecting(held);
          }}
          onFilterQuery={(address) => {
            setFilter("all");
            changeSearch(address, true);
            search.current?.focus();
          }}
          onFilterDomain={
            showDomainFilter
              ? (host) => {
                  setDomainFilter(host.toLowerCase());
                  setInspecting(false);
                }
              : undefined
          }
          actions={remedies}
        />
      ) : (
        <div class="empty">
          <Icon name="search" size={24} />
          {records.length ? copy.noMatchEmpty : copy.empty}
        </div>
      )}
    </section>
  );
}
