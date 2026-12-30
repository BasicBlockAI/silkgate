import { useState } from "preact/hooks";
import type { SiteRule } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  canonicalizeRouteHostScope,
  isValidSiteHost,
  isValidUpstreamTarget,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";

interface SitesEditorProps {
  messages: AdminLocaleMessages;
  sites: readonly SiteRule[];
  defaultTarget: string;
  multiDomainActive: boolean;
  domainColumnExpanded: boolean;
  activeSimulatedHost: string | null;
  onChangeSites: (nextSites: readonly SiteRule[]) => void;
  onChangeDefaultTarget: (nextTarget: string) => void;
  onToggleDomainColumn: () => void;
  onSelectSiteHost: (hostPattern: string) => void;
}

export function SitesEditor({
  messages,
  sites,
  defaultTarget,
  multiDomainActive,
  domainColumnExpanded,
  activeSimulatedHost,
  onChangeSites,
  onChangeDefaultTarget,
  onToggleDomainColumn,
  onSelectSiteHost,
}: SitesEditorProps) {
  const { policyEditor: copy, ui } = messages;
  const [expandedRow, setExpandedRow] = useState<number | null>(null);

  const seenHosts = new Set<string>();
  const duplicateRows = new Set<number>();
  for (let idx = 0; idx < sites.length; idx += 1) {
    const canonical = canonicalizeRouteHostScope(sites[idx]?.host);
    if (canonical) {
      if (seenHosts.has(canonical)) {
        duplicateRows.add(idx);
      } else {
        seenHosts.add(canonical);
      }
    }
  }

  function updateSite(index: number, patch: Partial<SiteRule>) {
    const next = [...sites];
    next[index] = { ...next[index], ...patch } as SiteRule;
    onChangeSites(next);
  }

  function addSite() {
    const nextIndex = sites.length;
    onChangeSites([...sites, { host: "", target: defaultTarget || "http://127.0.0.1:3000" }]);
    requestAnimationFrame(() =>
      document.querySelector<HTMLInputElement>(`#site-row-${nextIndex} .site-host-input`)?.focus(),
    );
  }

  function removeSite(index: number) {
    onChangeSites(sites.filter((_, at) => at !== index));
    if (expandedRow === index) {
      setExpandedRow(null);
    } else if (expandedRow !== null && expandedRow > index) {
      setExpandedRow(expandedRow - 1);
    }
  }

  const defaultTargetValid = isValidUpstreamTarget(defaultTarget);
  const compactSingleSite = !multiDomainActive && !domainColumnExpanded;

  if (compactSingleSite) {
    return (
      <div class="sites-overview compact-single">
        <div class="site-default-row">
          <label for="default-upstream-target">{copy.defaultBackendLabel}</label>
          <Icon name="arrow" size={14} />
          <input
            id="default-upstream-target"
            class="mono default-target-input"
            value={defaultTarget}
            required
            aria-invalid={!defaultTargetValid ? "true" : undefined}
            title={copy.badUpstreamTarget}
            placeholder="http://127.0.0.1:3000"
            spellcheck={false}
            onInput={(event) => onChangeDefaultTarget(event.currentTarget.value)}
          />
          <div class="tools">
            <button type="button" class="btn small" onClick={onToggleDomainColumn}>
              {copy.perDomainRulesButton}
            </button>
            <button type="button" class="btn small" onClick={addSite}>
              <Icon name="plus" />
              {copy.addSiteButton}
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div class="sites-overview">
      <div class="between">
        <div>
          <strong>{copy.sitesOverviewTitle}</strong>
          <small class="setting-caption">
            {sites.length > 0 ? copy.sitesOverviewHint : copy.perDomainForwardAuthHint}
          </small>
        </div>
        <div class="tools">
          {!multiDomainActive && domainColumnExpanded && (
            <button type="button" class="btn small" onClick={onToggleDomainColumn}>
              {copy.hideDomainRulesButton}
            </button>
          )}
          <button type="button" class="btn small" onClick={addSite}>
            <Icon name="plus" />
            {copy.addSiteButton}
          </button>
        </div>
      </div>

      {sites.length > 0 && (
        <div class="site-rows">
          {sites.map((site, index) => {
            const validHost = isValidSiteHost(site.host);
            const isDuplicate = duplicateRows.has(index);
            const validTarget = isValidUpstreamTarget(site.target);
            const hasCert = Boolean(site.cert_file?.trim());
            const hasKey = Boolean(site.key_file?.trim());
            const halfTls = hasCert !== hasKey;
            const hasExtraOptions =
              hasCert ||
              hasKey ||
              typeof site.preserve_host === "boolean" ||
              Boolean(site.target_host?.trim()) ||
              Boolean(site.target_sni?.trim());
            const isOpen = expandedRow === index || halfTls;
            const canonicalHost = canonicalizeRouteHostScope(site.host);
            const isSimulated = Boolean(canonicalHost && activeSimulatedHost === canonicalHost);

            return (
              <div
                class="site-row"
                id={`site-row-${index}`}
                key={index}
                data-active={isSimulated ? "true" : undefined}
              >
                <div class="site-row-main">
                  <input
                    class="mono site-host-input"
                    aria-label={copy.siteHostLabel}
                    placeholder={copy.siteHostPlaceholder}
                    value={site.host}
                    required
                    aria-invalid={!validHost || isDuplicate ? "true" : undefined}
                    title={isDuplicate ? copy.siteDuplicateHostError : ui.badHostPattern}
                    spellcheck={false}
                    onInput={(event) => updateSite(index, { host: event.currentTarget.value })}
                  />
                  <Icon name="arrow" size={14} />
                  <input
                    class="mono site-target-input"
                    aria-label={copy.siteTargetLabel}
                    placeholder={copy.siteTargetPlaceholder}
                    value={site.target}
                    required
                    aria-invalid={!validTarget ? "true" : undefined}
                    title={copy.badUpstreamTarget}
                    spellcheck={false}
                    onInput={(event) => updateSite(index, { target: event.currentTarget.value })}
                  />
                  <div class="tools">
                    {hasCert && hasKey && (
                      <span class="badge badge-ok">{copy.sitesCustomTlsBadge}</span>
                    )}
                    <button
                      type="button"
                      class="icon-button test-site"
                      title={copy.testSiteInSimulator}
                      aria-label={copy.testSiteInSimulator}
                      disabled={!validHost}
                      onClick={() => onSelectSiteHost(site.host)}
                    >
                      <Icon name="search" size={15} />
                    </button>
                    <button
                      type="button"
                      class={`btn small ${hasExtraOptions ? "active-opt" : ""}`}
                      aria-expanded={isOpen}
                      onClick={() => setExpandedRow(expandedRow === index ? null : index)}
                    >
                      {copy.siteOptionsButton}
                    </button>
                    <button
                      type="button"
                      class="icon-button remove"
                      title={copy.removeSite}
                      aria-label={copy.removeSite}
                      onClick={() => removeSite(index)}
                    >
                      <Icon name="trash" />
                    </button>
                  </div>
                </div>
                {isDuplicate && (
                  <small class="field-error" role="status">
                    {copy.siteDuplicateHostError}
                  </small>
                )}
                {halfTls && (
                  <small class="field-error" role="status">
                    {copy.siteTlsPairError}
                  </small>
                )}
                {isOpen && (
                  <div class="site-row-options">
                    <label>
                      <span>{copy.siteCertFileLabel}</span>
                      <input
                        class="mono"
                        placeholder="/etc/letsencrypt/live/example.com/fullchain.pem"
                        value={site.cert_file ?? ""}
                        aria-invalid={halfTls && !hasCert ? "true" : undefined}
                        spellcheck={false}
                        onInput={(event) =>
                          updateSite(index, { cert_file: event.currentTarget.value })
                        }
                      />
                    </label>
                    <label>
                      <span>{copy.siteKeyFileLabel}</span>
                      <input
                        class="mono"
                        placeholder="/etc/letsencrypt/live/example.com/privkey.pem"
                        value={site.key_file ?? ""}
                        aria-invalid={halfTls && !hasKey ? "true" : undefined}
                        spellcheck={false}
                        onInput={(event) =>
                          updateSite(index, { key_file: event.currentTarget.value })
                        }
                      />
                    </label>
                    <label>
                      <span>{copy.sitePreserveHostLabel}</span>
                      <select
                        value={
                          site.preserve_host === true
                            ? "true"
                            : site.preserve_host === false
                              ? "false"
                              : ""
                        }
                        onChange={(event) => {
                          const raw = event.currentTarget.value;
                          updateSite(index, {
                            preserve_host: raw === "" ? null : raw === "true",
                          });
                        }}
                      >
                        <option value="">{copy.sitePreserveDefault}</option>
                        <option value="true">{copy.sitePreserveTrue}</option>
                        <option value="false">{copy.sitePreserveFalse}</option>
                      </select>
                    </label>
                    <label>
                      <span>{copy.siteTargetHostLabel}</span>
                      <input
                        class="mono"
                        placeholder="internal.service:8000"
                        value={site.target_host ?? ""}
                        spellcheck={false}
                        onInput={(event) =>
                          updateSite(index, { target_host: event.currentTarget.value })
                        }
                      />
                    </label>
                    <label>
                      <span>{copy.siteTargetSniLabel}</span>
                      <input
                        class="mono"
                        placeholder="internal.service"
                        value={site.target_sni ?? ""}
                        spellcheck={false}
                        onInput={(event) =>
                          updateSite(index, { target_sni: event.currentTarget.value })
                        }
                      />
                    </label>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      <div class="site-default-row">
        <label for="default-upstream-target">
          {sites.length > 0 ? copy.sitesDefaultLabel : copy.defaultBackendLabel}
        </label>
        <Icon name="arrow" size={14} />
        <input
          id="default-upstream-target"
          class="mono default-target-input"
          value={defaultTarget}
          required
          aria-invalid={!defaultTargetValid ? "true" : undefined}
          title={copy.badUpstreamTarget}
          placeholder="http://127.0.0.1:3000"
          spellcheck={false}
          onInput={(event) => onChangeDefaultTarget(event.currentTarget.value)}
        />
      </div>
    </div>
  );
}
