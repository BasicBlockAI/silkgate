import { useLayoutEffect, useRef, useState } from "preact/hooks";
import { adminApi, type AdminConfigResponse } from "../api/client";
import type { ApplyConfig } from "../api/useGateway";
import type { AdminLocaleMessages } from "../i18n/types";
import { advancedInputErrors, changedPolicy, createDraft, type PolicyDraft } from "../utils/draft";
import { hasMultiDomainPolicy, prependDiscoveredExemptRoutes } from "../utils/policy-helpers";
import { AdvancedPolicyDrawer } from "./AdvancedPolicyDrawer";
import { BotPresetsCard } from "./BotPresetsCard";
import { Icon } from "./Controls";
import {
  CountryPolicySection,
  EMPTY_COUNTRY_PENDING,
  applyResolvedPendingCountryDraft,
  resolveUiLocale,
  type CountryPendingQueries,
} from "./CountryPolicySection";
import { RoutesShieldCard } from "./RoutesShieldCard";
import { StudioDock } from "./StudioDock";
import { useSaveShortcut } from "./useSaveShortcut";
import { Tabs, TabPanel } from "./Tabs";
import { TomlStudioCard } from "./TomlStudioCard";

type StudioMode = "visual" | "toml";

export interface StudioProps {
  token: string;
  config: AdminConfigResponse;
  droppedEvents?: number;
  messages: AdminLocaleMessages;
  busy: boolean;
  updatingGeoIp?: boolean;
  onUpdateGeoIp?: () => Promise<boolean>;
  active: boolean;
  crawlerJump: number;
  tomlJump: number;
  loggingJump?: number;
  cdnJump?: number;
  write: ApplyConfig;
  expired: () => void;
  setDirty: (dirty: boolean) => void;
}

export function PolicyEditorPanel(props: StudioProps) {
  const {
    config,
    messages,
    active,
    busy,
    token,
    write,
    setDirty,
    crawlerJump,
    tomlJump,
    loggingJump = 0,
    cdnJump = 0,
  } = props;
  const { policyEditor: copy, ui } = messages;
  const [mode, setMode] = useState<StudioMode>("visual");
  const [activeSection, setActiveSection] = useState("protection");
  const [changes, setChanges] = useState<PolicyDraft | null>(null);
  const [countryPending, setCountryPending] = useState<CountryPendingQueries>(EMPTY_COUNTRY_PENDING);
  const [rawDirty, setRawDirty] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [retryingAcme, setRetryingAcme] = useState(false);
  const [error, setError] = useState(false);
  const form = useRef<HTMLFormElement>(null);
  const previousCrawlerJump = useRef(crawlerJump);
  const previousTomlJump = useRef(tomlJump);
  const previousLoggingJump = useRef(loggingJump);
  const previousCdnJump = useRef(cdnJump);
  const draft = changes ?? createDraft(config);
  const errors = advancedInputErrors(config, draft.advanced, draft.sites);
  const patch = changes ? changedPolicy(config, draft, errors) : {};
  const hasPendingCountry = Boolean(
    (draft.advanced.nonTargetAction !== "none" && countryPending.target.trim()) ||
      countryPending.escalate.trim() ||
      countryPending.deny.trim(),
  );
  const dirty = rawDirty || hasPendingCountry || !patch || Object.keys(patch).length > 0;
  const multiDomainActive = hasMultiDomainPolicy(draft.sites, draft.routes);
  const showEnforceHint =
    draft.mode === "enforce" &&
    (config.security.protection_mode === "observe" ||
      !draft.routes.some((rule) => rule.level === "exempt"));
  const sections = [
    ["protection", copy.postureStepTitle],
    ["routes", copy.routesTitle],
    ["crawlers", copy.botsTitle],
    ["countries", copy.countrySectionTitle],
    ["advanced", copy.advancedDrawerTitle],
  ];

  useLayoutEffect(() => setDirty(dirty), [dirty, setDirty]);
  useLayoutEffect(() => {
    // Feed sync or GeoIP DB download can finish while unrelated visual edits are still pending.
    if (!syncing) {
      setChanges(null);
      setCountryPending(EMPTY_COUNTRY_PENDING);
    }
  }, [config]);

  function edit(fields: Partial<PolicyDraft>) {
    setChanges((current) => ({ ...(current ?? createDraft(config)), ...fields }));
    setError(false);
  }

  function discard() {
    setChanges(null);
    setCountryPending(EMPTY_COUNTRY_PENDING);
    setRawDirty(false);
    setError(false);
  }

  function switchMode(next: StudioMode) {
    if (next === mode) return true;
    if (busy || (dirty && !window.confirm(ui.discardSwitch))) return false;
    discard();
    setMode(next);
    return true;
  }

  function visit(section: string) {
    setActiveSection(section);
    const element = document.getElementById(section);
    element?.scrollIntoView({ block: "start" });
    element?.focus({ preventScroll: true });
  }

  useLayoutEffect(() => {
    if (previousCrawlerJump.current === crawlerJump) return;
    previousCrawlerJump.current = crawlerJump;
    if (switchMode("visual")) requestAnimationFrame(() => visit("crawlers"));
  }, [crawlerJump]);

  useLayoutEffect(() => {
    if (previousTomlJump.current === tomlJump) return;
    previousTomlJump.current = tomlJump;
    if (switchMode("toml")) requestAnimationFrame(() => visit("studio-toml"));
  }, [tomlJump]);

  useLayoutEffect(() => {
    if (previousLoggingJump.current === loggingJump) return;
    previousLoggingJump.current = loggingJump;
    if (switchMode("visual")) {
      requestAnimationFrame(() => {
        const group = document.getElementById("logging-settings") as HTMLDetailsElement | null;
        if (group) group.open = true;
        setActiveSection("advanced");
        const element = document.getElementById("logging-settings");
        element?.scrollIntoView({ block: "start" });
        element?.focus({ preventScroll: true });
      });
    }
  }, [loggingJump]);

  useLayoutEffect(() => {
    if (previousCdnJump.current === cdnJump) return;
    previousCdnJump.current = cdnJump;
    if (switchMode("visual")) {
      requestAnimationFrame(() => {
        const group = document.getElementById("cdn-proxy-settings") as HTMLDetailsElement | null;
        if (group) group.open = true;
        setActiveSection("advanced");
        const element = document.getElementById("cdn-proxy-settings");
        element?.scrollIntoView({ block: "start" });
        element?.focus({ preventScroll: true });
      });
    }
  }, [cdnJump]);

  async function save() {
    if (busy || !active || !dirty) return;
    let effectiveDraft = draft;
    let effectivePatch = patch;
    if (hasPendingCountry) {
      const resolved = applyResolvedPendingCountryDraft(
        draft.advanced,
        countryPending,
        resolveUiLocale(messages),
      );
      if (resolved.hasInvalidPending) {
        setError(true);
        requestAnimationFrame(() => {
          const pendingInvalid = form.current?.querySelector<HTMLElement>("input[aria-invalid=true]");
          pendingInvalid?.focus();
          pendingInvalid?.scrollIntoView({ block: "center" });
        });
        return;
      }
      effectiveDraft = { ...draft, advanced: resolved.nextAdvanced };
      const effectiveErrors = advancedInputErrors(config, effectiveDraft.advanced);
      effectivePatch = changedPolicy(config, effectiveDraft, effectiveErrors);
      setChanges(effectiveDraft);
      setCountryPending(EMPTY_COUNTRY_PENDING);
      if (effectivePatch && Object.keys(effectivePatch).length === 0) {
        return;
      }
    }
    const invalid = form.current?.querySelector<HTMLElement>(
      "input:invalid, textarea:invalid, select:invalid, input[aria-invalid=true], textarea[aria-invalid=true], select[aria-invalid=true]",
    );
    if (!effectivePatch || invalid) {
      setError(true);
      for (
        let group = invalid?.closest("details") ?? null;
        group;
        group = group.parentElement?.closest("details") ?? null
      ) {
        group.open = true;
      }
      invalid?.focus();
      invalid?.scrollIntoView({ block: "center" });
      return;
    }
    await write(() => adminApi.updateConfig(token, effectivePatch), "savedHotReloaded");
  }

  useSaveShortcut(active && mode === "visual", save);

  async function syncFeeds() {
    setSyncing(true);
    await write(() => adminApi.syncBotFeeds(token), "botFeedsSynced");
    setSyncing(false);
  }

  async function retryAcmeNow() {
    setSyncing(true);
    setRetryingAcme(true);
    await write(() => adminApi.retryAcme(token), "acmeRetryTriggered");
    setRetryingAcme(false);
    setSyncing(false);
  }

  async function updateGeoIpPreservingDraft() {
    setSyncing(true);
    const ok = props.onUpdateGeoIp
      ? await write(() => adminApi.updateGeoIp(token), "geoIpUpdated")
      : false;
    setSyncing(false);
    return ok;
  }

  return (
    <>
      <div class="between studio-bar">
        <Tabs<StudioMode>
          id="studio"
          label={messages.nav.policies}
          value={mode}
          onChange={switchMode}
          options={[
            {
              id: "visual",
              label: (
                <>
                  <Icon name="studio" />
                  {copy.studioModeVisual}
                </>
              ),
            },
            {
              id: "toml",
              label: (
                <>
                  <Icon name="file" />
                  {copy.studioModeToml}
                </>
              ),
            },
          ]}
        />
        <span class={`badge badge-${dirty ? "warn" : "ok"}`} role="status">
          {dirty ? (
            <>
              <span class="dot" />
              {copy.unsavedChangesBadge}
            </>
          ) : (
            <>
              <Icon name="check" />
              {copy.activeSyncedBadge}
            </>
          )}
        </span>
      </div>
      <TabPanel id="studio" value={mode}>
        {mode === "toml" ? (
          <TomlStudioCard {...props} setDirty={setRawDirty} />
        ) : (
          <div class="builder">
            <nav aria-label={ui.sectionNav}>
              {sections.map(([id, title], index) => (
                <button
                  key={id}
                  aria-current={activeSection === id ? "location" : undefined}
                  onClick={() => visit(id)}
                >
                  <span>{index + 1}</span>
                  {title}
                </button>
              ))}
            </nav>
            <form
              ref={form}
              noValidate
              onSubmit={(event) => event.preventDefault()}
              onFocusCapture={(event) => {
                const target = event.target as HTMLElement | null;
                for (const [id] of sections) {
                  if (target?.closest(`#${id}`)) {
                    setActiveSection(id);
                    break;
                  }
                }
              }}
            >
              <fieldset class="stack" disabled={busy}>
                <section id="protection" class="panel editor" tabIndex={-1}>
                  <h2>
                    <Icon name="shield" size={19} />
                    {copy.postureStepTitle}
                  </h2>
                  {multiDomainActive && <p>{copy.gatewayWideScopeNote}</p>}
                  <div class="choices">
                    {(["enforce", "observe"] as const).map((value) => (
                      <button
                        type="button"
                        key={value}
                        class="choice"
                        aria-pressed={draft.mode === value}
                        onClick={() => edit({ mode: value })}
                      >
                        <strong>
                          <Icon name={value === "enforce" ? "shield" : "eye"} size={18} />
                          {value === "enforce" ? copy.modeEnforceTitle : copy.modeObserveTitle}
                        </strong>
                        <span>{value === "enforce" ? copy.modeEnforceDesc : copy.modeObserveDesc}</span>
                      </button>
                    ))}
                  </div>
                  {showEnforceHint && (
                    <div class="notice warn" role="status">
                      {copy.enforceNonBrowserHint}
                    </div>
                  )}
                </section>
                <RoutesShieldCard
                  messages={messages}
                  routes={draft.routes}
                  sites={draft.sites ?? []}
                  defaultTarget={draft.upstreamTarget ?? config.upstream_target}
                  exemptStaticAssets={draft.advanced.exemptStaticAssets}
                  autoInjectSdk={draft.advanced.autoInjectSdk}
                  cookieDomain={draft.advanced.cookieDomain}
                  apiSigDomainsInput={draft.advanced.apiSigDomainsInput}
                  onChange={(routes) => edit({ routes })}
                  onChangeSites={(sites) => edit({ sites })}
                  onChangeDefaultTarget={(upstreamTarget) => edit({ upstreamTarget })}
                  onChangeAutoInjectSdk={(autoInjectSdk) => {
                    setChanges((current) => {
                      const activeDraft = current ?? createDraft(config);
                      return {
                        ...activeDraft,
                        advanced: { ...activeDraft.advanced, autoInjectSdk },
                      };
                    });
                    setError(false);
                  }}
                  onEnableSharedDomain={(suggestedDomain) => {
                    setChanges((current) => {
                      const activeDraft = current ?? createDraft(config);
                      const existingCookieDomain = activeDraft.advanced.cookieDomain.trim();
                      if (!existingCookieDomain) {
                        return {
                          ...activeDraft,
                          advanced: { ...activeDraft.advanced, cookieDomain: suggestedDomain },
                        };
                      }
                      const existingExtras = activeDraft.advanced.apiSigDomainsInput
                        .split(/[,\r\n]/)
                        .map((item) => item.trim())
                        .filter(Boolean);
                      const nextExtras = existingExtras.includes(suggestedDomain)
                        ? existingExtras
                        : [...existingExtras, suggestedDomain];
                      return {
                        ...activeDraft,
                        advanced: {
                          ...activeDraft.advanced,
                          apiSigDomainsInput: nextExtras.join(", "),
                        },
                      };
                    });
                    setError(false);
                  }}
                />
                <BotPresetsCard
                  token={token}
                  messages={messages}
                  bots={draft.bots}
                  routes={draft.routes}
                  sites={draft.sites ?? []}
                  savedSites={config.sites ?? []}
                  defaultTarget={draft.upstreamTarget ?? config.upstream_target}
                  savedDefaultTarget={config.upstream_target}
                  multiDomainActive={multiDomainActive}
                  syncing={syncing}
                  feeds={config.bot_feeds_status}
                  onChange={(bots) => edit({ bots })}
                  onExemptPaths={(patterns, scannedHost) => {
                    setChanges((current) => {
                      const activeDraft = current ?? createDraft(config);
                      return {
                        ...activeDraft,
                        routes: prependDiscoveredExemptRoutes(
                          activeDraft.routes,
                          patterns,
                          scannedHost,
                        ),
                      };
                    });
                    setError(false);
                  }}
                  onSync={syncFeeds}
                  expired={props.expired}
                  feedsChanged={draft.bots.auto_sync_official_feeds !== config.bots.auto_sync_official_feeds}
                />
                <CountryPolicySection
                  messages={messages}
                  config={config}
                  draft={draft.advanced}
                  errors={errors}
                  pendingQueries={countryPending}
                  onPendingQueriesChange={(next) => {
                    setCountryPending(next);
                    setError(false);
                  }}
                  forceValidatePending={error}
                  multiDomainActive={multiDomainActive}
                  busy={busy}
                  updatingGeoIp={props.updatingGeoIp}
                  onUpdateGeoIp={props.onUpdateGeoIp ? updateGeoIpPreservingDraft : undefined}
                  update={(fields) => {
                    setChanges((current) => {
                      const activeDraft = current ?? createDraft(config);
                      return {
                        ...activeDraft,
                        advanced: { ...activeDraft.advanced, ...fields },
                      };
                    });
                    setError(false);
                  }}
                />
                <AdvancedPolicyDrawer
                  token={token}
                  dirty={dirty}
                  messages={messages}
                  config={config}
                  sites={draft.sites ?? []}
                  droppedEvents={props.droppedEvents}
                  draft={draft.advanced}
                  errors={errors}
                  bots={draft.bots}
                  retryingAcme={retryingAcme}
                  onRetryAcme={retryAcmeNow}
                  expired={props.expired}
                  update={(fields) => {
                    setChanges((current) => {
                      const activeDraft = current ?? createDraft(config);
                      return {
                        ...activeDraft,
                        advanced: { ...activeDraft.advanced, ...fields },
                      };
                    });
                    setError(false);
                  }}
                  updateBots={(bots) => edit({ bots })}
                />
              </fieldset>
              {dirty && (
                <StudioDock>
                  <strong role="status">
                    <span class="dot" />
                    {error ? ui.invalidField : copy.unsavedChangesBadge}
                  </strong>
                  <div class="tools">
                    <kbd>{ui.shortcut}</kbd>
                    <button type="button" class="btn" disabled={busy} onClick={discard}>
                      {copy.discardChanges}
                    </button>
                    <button
                      type="button"
                      class="btn-primary"
                      disabled={busy}
                      onClick={save}
                      aria-keyshortcuts="Control+S Meta+S"
                    >
                      {busy && !syncing ? copy.saving : copy.saveHotReload}
                    </button>
                  </div>
                </StudioDock>
              )}
            </form>
          </div>
        )}
      </TabPanel>
    </>
  );
}
