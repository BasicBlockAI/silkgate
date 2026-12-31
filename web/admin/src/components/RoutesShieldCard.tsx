import { useState } from "preact/hooks";
import type { RouteGateLevel, RouteRule, SiteRule, SiteView } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { resolveSimulatedBackend, simulatePathResolution } from "../utils/inspector-helpers";
import {
  type QuickRouteTemplateId,
  SDK_SCRIPT_SNIPPET,
  activeCrossSubdomainScopes,
  applyHostToSimulatorInput,
  canonicalizeRouteHostScope,
  collectKnownRouteHosts,
  findFirstShadowedRoute,
  hasAnyDynamicSigRoute,
  hasMultiDomainPolicy,
  hasRootExemptSpaConflict,
  isValidRouteHostPattern,
  suggestCrossSubdomainScope,
  upsertQuickRouteTemplate,
} from "../utils/policy-helpers";
import { CopyButton, HelpTip, Icon } from "./Controls";
import { SitesEditor } from "./SitesEditor";
import { SwitchToggle } from "./SwitchToggle";

interface RoutesProps {
  messages: AdminLocaleMessages;
  routes: readonly RouteRule[];
  sites?: readonly SiteView[];
  defaultTarget?: string;
  exemptStaticAssets?: boolean;
  autoInjectSdk?: boolean;
  cookieDomain?: string;
  apiSigDomainsInput?: string;
  onChange: (rules: readonly RouteRule[]) => void;
  onChangeSites?: (sites: readonly SiteRule[]) => void;
  onChangeDefaultTarget?: (target: string) => void;
  onChangeAutoInjectSdk?: (enabled: boolean) => void;
  onEnableSharedDomain?: (domain: string) => void;
}

export function RoutesShieldCard({
  messages,
  routes,
  sites,
  defaultTarget,
  exemptStaticAssets = true,
  autoInjectSdk = false,
  cookieDomain = "",
  apiSigDomainsInput = "",
  onChange,
  onChangeSites,
  onChangeDefaultTarget,
  onChangeAutoInjectSdk,
  onEnableSharedDomain,
}: RoutesProps) {
  const [path, setPath] = useState("");
  const [templateHost, setTemplateHost] = useState("");
  const [domainColumnExpanded, setDomainColumnExpanded] = useState(false);
  const { pathSimulator: simulator, policyEditor: copy, ui } = messages;
  const multiDomainActive = hasMultiDomainPolicy(sites, routes);
  const showDomainColumn = multiDomainActive || domainColumnExpanded;
  const knownHosts = collectKnownRouteHosts(sites, routes);
  const activeTemplateHost = knownHosts.includes(templateHost) ? templateHost : "";
  const shadowed = findFirstShadowedRoute(routes);
  const templates: Record<QuickRouteTemplateId, string> = {
    api_shield: copy.tplApiShield,
    webhook_exempt: copy.tplWebhookExempt,
    app_exempt: copy.tplAppExempt,
    feed_exempt: copy.tplFeedExempt,
    auth_checkbox: copy.tplAuthCheckbox,
  };
  const levels = { silent: copy.levelSilent, checkbox: copy.levelCheckbox, exempt: copy.levelExempt };
  const result = path.trim() ? simulatePathResolution(path, routes, exemptStaticAssets) : null;
  const matched = result?.kind === "route" ? result.routeIndex : null;
  const backendMatch = result ? resolveSimulatedBackend(result.simulatedHost, sites, defaultTarget) : null;
  const verdict = {
    internal: simulator.matchedInternal,
    rfc_protocol: simulator.matchedRfcProtocol,
    static_asset: simulator.matchedStaticAsset,
    default_silent: simulator.matchedDefaultSilent,
    route: simulator.matchedRouteTemplate.replace("{index}", String((matched ?? 0) + 1)),
  };

  function update(index: number, patch: Partial<RouteRule>) {
    const next = [...routes];
    const merged: Record<string, unknown> = { ...next[index], ...patch };
    if ("host" in patch && !patch.host?.trim()) {
      delete merged.host;
    }
    next[index] = merged as unknown as RouteRule;
    onChange(next);
  }

  function move(index: number, direction: number) {
    const next = [...routes];
    const target = index + direction;
    next.splice(target, 0, ...next.splice(index, 1));
    onChange(next);
    requestAnimationFrame(() => {
      const row = document.getElementById(`rule-${target}`);
      row?.querySelector<HTMLButtonElement>(direction < 0 ? ".up:enabled" : ".down:enabled")?.focus();
      if (!row?.contains(document.activeElement)) row?.querySelector("input")?.focus();
    });
  }

  function add() {
    onChange([{ pattern: "", level: "silent" }, ...routes]);
    requestAnimationFrame(() => document.querySelector<HTMLInputElement>("#rule-0 input")?.focus());
  }

  return (
    <section class="panel editor" id="routes" tabIndex={-1}>
      <div class="between">
        <h2>
          <Icon name="route" size={19} />
          {copy.routesTitle}
        </h2>
        <button type="button" class="btn" onClick={add}>
          <Icon name="plus" />
          {copy.addRouteButton}
        </button>
      </div>
      <p>{copy.routesGuideSummary}</p>
      {onChangeSites && onChangeDefaultTarget ? (
        <SitesEditor
          messages={messages}
          sites={sites ?? []}
          defaultTarget={defaultTarget ?? ""}
          multiDomainActive={multiDomainActive}
          domainColumnExpanded={domainColumnExpanded}
          activeSimulatedHost={result?.simulatedHost ?? null}
          onChangeSites={(nextSites) => {
            if (nextSites.length === 0 && !routes.some((rule) => Boolean(rule.host?.trim()))) {
              setDomainColumnExpanded(false);
            }
            onChangeSites(nextSites);
          }}
          onChangeDefaultTarget={onChangeDefaultTarget}
          onToggleDomainColumn={() => {
            const nextExpanded = !domainColumnExpanded;
            setDomainColumnExpanded(nextExpanded);
            if (nextExpanded) {
              requestAnimationFrame(() =>
                document.querySelector<HTMLInputElement>("#rule-0 .host-filter")?.focus(),
              );
            }
          }}
          onSelectSiteHost={(siteHost) => {
            const normalized = canonicalizeRouteHostScope(siteHost) ?? siteHost;
            setTemplateHost(normalized);
            setPath((current) => applyHostToSimulatorInput(current, siteHost));
          }}
        />
      ) : (
        !!sites?.length && (
          <div class="sites-overview">
            <div class="between">
              <strong>{copy.sitesOverviewTitle}</strong>
              <small>{copy.sitesOverviewHint}</small>
            </div>
            <div class="sites-list">
              {sites.map((site) => {
                const normalizedSiteHost = canonicalizeRouteHostScope(site.host) ?? site.host;
                const isSelected =
                  activeTemplateHost === normalizedSiteHost ||
                  result?.simulatedHost === normalizedSiteHost;
                return (
                  <button
                    type="button"
                    class="site-chip interactive"
                    key={site.host}
                    aria-pressed={isSelected}
                    onClick={() => {
                      setTemplateHost(normalizedSiteHost);
                      setPath((current) => applyHostToSimulatorInput(current, site.host));
                    }}
                  >
                    <code>{site.host}</code>
                    <Icon name="arrow" size={13} />
                    <code>{site.target}</code>
                    {(site.has_custom_tls || (site.cert_file && site.key_file)) && (
                      <span class="badge badge-ok">{copy.sitesCustomTlsBadge}</span>
                    )}
                  </button>
                );
              })}
              {defaultTarget && (
                <div class="site-chip fallback">
                  <span>{copy.sitesDefaultLabel}</span>
                  <Icon name="arrow" size={13} />
                  <code>{defaultTarget}</code>
                </div>
              )}
            </div>
          </div>
        )
      )}
      {hasRootExemptSpaConflict(routes) && (
        <div class="notice warn" role="status">
          {copy.rootExemptSpaWarning}
        </div>
      )}
      {shadowed && (
        <div class="notice warn" role="status">
          {copy.routeShadowedWarning
            .replace("{rule}", String(shadowed.ruleIndex + 1))
            .replace(
              "{target}",
              `${shadowed.rule.host ? `${shadowed.rule.host} ` : ""}${shadowed.rule.pattern}`,
            )
            .replace(/\{blocker\}/g, String(shadowed.blockerIndex + 1))}
        </div>
      )}
      <div class="simulator">
        <label for="simulation">
          <Icon name="search" />
          {simulator.title}
        </label>
        <input
          type="text"
          class="mono"
          id="simulation"
          value={path}
          placeholder={showDomainColumn ? simulator.inputPlaceholder : simulator.singleSitePlaceholder}
          spellcheck={false}
          onInput={(event) => setPath(event.currentTarget.value)}
        />
        {result && (
          <div class="tools verdict" role="status">
            <strong>{verdict[result.kind]}</strong>
            {matched !== null && (
              <code>
                {result.matchedRule?.host ? `${result.matchedRule.host}` : ""}
                {result.matchedRule?.pattern}
              </code>
            )}
            <span class="badge badge-accent">{levels[result.level]}</span>
            {matched !== null && result.matchedRule?.require_dynamic_sig && (
              <span class="badge badge-warn">{simulator.badgeDynamicSig}</span>
            )}
            {matched !== null && !!result.matchedRule?.session_rpm && (
              <span class="badge">
                {simulator.badgeSessionRpm} {result.matchedRule.session_rpm}
              </span>
            )}
            {!!sites?.length &&
              (backendMatch ? (
                <span class="sim-backend">
                  <span>{simulator.backendLabel}:</span>
                  <code>{backendMatch.target}</code>
                  {backendMatch.isDefaultFallback ? (
                    <span class="badge">{simulator.backendDefaultBadge}</span>
                  ) : (
                    backendMatch.matchedSiteHost &&
                    backendMatch.matchedSiteHost !== result.simulatedHost && (
                      <code>({backendMatch.matchedSiteHost})</code>
                    )
                  )}
                </span>
              ) : (
                <small class="sim-backend-hint">{simulator.backendDomainHint}</small>
              ))}
          </div>
        )}
      </div>
      <div class="tools templates">
        <small>{copy.quickTemplatesLabel}</small>
        {knownHosts.length > 0 && (
          <select
            class="template-scope"
            aria-label={copy.templateScopeLabel}
            value={activeTemplateHost}
            onChange={(event) => setTemplateHost(event.currentTarget.value)}
          >
            <option value="">{copy.templateScopeAll}</option>
            {knownHosts.map((host) => (
              <option key={host} value={host}>
                {host}
              </option>
            ))}
          </select>
        )}
        {(Object.keys(templates) as QuickRouteTemplateId[]).map((id) => (
          <button
            key={id}
            class="btn small"
            type="button"
            onClick={() =>
              onChange(upsertQuickRouteTemplate(routes, id, activeTemplateHost || null))
            }
          >
            {templates[id]}
          </button>
        ))}
      </div>
      {knownHosts.length > 0 && (
        <datalist id="known-route-hosts">
          {knownHosts.map((host) => (
            <option key={host} value={host} />
          ))}
        </datalist>
      )}
      <div class="rules">
        <div class="rule-grid column-names">
          <div class={`target-cell ${showDomainColumn ? "" : "single-domain"}`}>
            <span>{copy.colRoutePattern}</span>
            {showDomainColumn && <span>{copy.colRouteHost}</span>}
          </div>
          <span>
            {copy.colRouteTier}
            <HelpTip label={copy.colRouteTier} text={messages.help.routes.tier} />
          </span>
          <span>
            {copy.colSessionRpm}
            <HelpTip label={copy.colSessionRpm} text={messages.help.routes.sessionRpm} />
          </span>
          <span>
            {copy.colDynamicSig}
            <HelpTip label={copy.colDynamicSig} text={messages.help.routes.dynamicSig} />
          </span>
          <span>{copy.colRouteActions}</span>
        </div>
        {routes.map((rule, index) => {
          const exempt = rule.level === "exempt";
          return (
            <div
              key={index}
              id={`rule-${index}`}
              class="rule-grid"
              data-match={index === matched}
              aria-current={index === matched ? "true" : undefined}
            >
              <div class={`target-cell ${showDomainColumn ? "" : "single-domain"}`}>
                <label class="pattern">
                  <span>{index + 1}</span>
                  <input
                    class="mono"
                    aria-label={copy.colRoutePattern}
                    placeholder={copy.patternPlaceholder}
                    value={rule.pattern}
                    required
                    pattern="/[^*]*\*?"
                    title={ui.badPattern}
                    spellcheck={false}
                    onInput={(event) => update(index, { pattern: event.currentTarget.value })}
                  />
                </label>
                {showDomainColumn && (
                  <input
                    class="mono host-filter"
                    aria-label={copy.colRouteHost}
                    placeholder={copy.hostPlaceholder}
                    list={knownHosts.length ? "known-route-hosts" : undefined}
                    value={rule.host ?? ""}
                    aria-invalid={rule.host && !isValidRouteHostPattern(rule.host) ? "true" : undefined}
                    title={ui.badHostPattern}
                    spellcheck={false}
                    onInput={(event) => {
                      const raw = event.currentTarget.value;
                      update(index, { host: raw.trim() ? raw : undefined });
                    }}
                  />
                )}
              </div>
              <select
                aria-label={copy.colRouteTier}
                value={rule.level}
                onChange={(event) => {
                  const level = event.currentTarget.value as RouteGateLevel;
                  update(
                    index,
                    level === "exempt" ? { level, session_rpm: null, require_dynamic_sig: false } : { level },
                  );
                }}
              >
                <option value="silent">{levels.silent}</option>
                <option value="checkbox">{levels.checkbox}</option>
                <option value="exempt">{levels.exempt}</option>
              </select>
              <label class="rpm">
                <span>{copy.colSessionRpm}</span>
                <input
                  type="number"
                  min="1"
                  max="100000"
                  disabled={exempt}
                  value={rule.session_rpm ?? ""}
                  aria-label={copy.colSessionRpm}
                  placeholder={copy.sessionRpmUnlimitedPlaceholder}
                  onInput={(event) =>
                    update(index, {
                      session_rpm: event.currentTarget.value === "" ? null : event.currentTarget.valueAsNumber,
                    })
                  }
                />
              </label>
              <SwitchToggle
                checked={!exempt && !!rule.require_dynamic_sig}
                disabled={exempt}
                label={copy.dynamicSigToggleLabel}
                onChange={(enabled) => update(index, { require_dynamic_sig: enabled })}
              />
              <div class="tools">
                <button
                  type="button"
                  class="icon-button up"
                  title={copy.moveUp}
                  aria-label={copy.moveUp}
                  disabled={!index}
                  onClick={() => move(index, -1)}
                >
                  <Icon name="up" />
                </button>
                <button
                  type="button"
                  class="icon-button down"
                  title={copy.moveDown}
                  aria-label={copy.moveDown}
                  disabled={index === routes.length - 1}
                  onClick={() => move(index, 1)}
                >
                  <Icon name="down" />
                </button>
                <button
                  type="button"
                  class="icon-button remove"
                  title={copy.removeRoute}
                  aria-label={copy.removeRoute}
                  onClick={() => onChange(routes.filter((_, at) => at !== index))}
                >
                  <Icon name="trash" />
                </button>
              </div>
            </div>
          );
        })}
      </div>
      {hasAnyDynamicSigRoute(routes) && (() => {
        const activeScopes = activeCrossSubdomainScopes(cookieDomain, apiSigDomainsInput);
        const suggestedScope = suggestCrossSubdomainScope(
          sites,
          routes,
          cookieDomain,
          apiSigDomainsInput,
        );
        return (
          <div class="snippet stack">
            <div>
              <strong>{copy.routesSdkActiveTitle}</strong>
              <p>{copy.routesSdkActiveDesc}</p>
            </div>
            {onChangeAutoInjectSdk && (
              <SwitchToggle
                checked={autoInjectSdk}
                label={copy.routesSdkAutoInjectLabel}
                description={copy.routesSdkAutoInjectDesc}
                onChange={onChangeAutoInjectSdk}
              />
            )}
            {suggestedScope && onEnableSharedDomain && (
              <div class="sdk-suggest-row between" role="status">
                <span>{copy.routesSdkSuggestDomainNotice.replace(/\{domain\}/g, suggestedScope)}</span>
                <button
                  type="button"
                  class="btn small"
                  onClick={() => onEnableSharedDomain(suggestedScope)}
                >
                  {copy.routesSdkEnableDomainButton.replace("{domain}", suggestedScope)}
                </button>
              </div>
            )}
            {activeScopes.length > 0 && (
              <small class="setting-caption" role="status">
                {copy.routesSdkCrossDomainActive.replace(
                  "{domains}",
                  activeScopes.map((dom) => `${dom}, *.${dom}`).join(" · "),
                )}
              </small>
            )}
            <details class="sub-disclosure sdk-manual-disclosure" open={!autoInjectSdk}>
              <summary>
                <span>{copy.routesSdkManualTitle}</span>
                <Icon name="down" size={14} />
              </summary>
              <div class="between sdk-manual-snippet">
                <code>{SDK_SCRIPT_SNIPPET}</code>
                <CopyButton value={SDK_SCRIPT_SNIPPET} messages={messages} label={copy.copySdkButton} />
              </div>
            </details>
          </div>
        );
      })()}
    </section>
  );
}
