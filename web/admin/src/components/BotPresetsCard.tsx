import type { BotFeedsStatusView, BotsConfig, RouteRule, SiteView } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { crawlerGroups } from "../utils/overview";
import {
  type BotPresetId,
  applyBotPreset,
  detectActiveBotPreset,
  formatContentSignalHeader,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";
import { OriginDiscoveryPanel } from "./OriginDiscoveryPanel";
import { SwitchToggle } from "./SwitchToggle";

interface BotProps {
  token: string;
  messages: AdminLocaleMessages;
  bots: BotsConfig;
  routes: readonly RouteRule[];
  sites?: readonly SiteView[];
  savedSites?: readonly SiteView[];
  defaultTarget?: string;
  savedDefaultTarget?: string;
  multiDomainActive?: boolean;
  feeds: BotFeedsStatusView;
  feedsChanged: boolean;
  syncing: boolean;
  onChange: (settings: BotsConfig) => void;
  onExemptPaths: (patterns: readonly string[], scannedHost?: string | null) => void;
  onSync: () => void;
  expired: () => void;
}

export function BotPresetsCard({
  token,
  messages,
  bots,
  routes,
  sites,
  savedSites,
  defaultTarget,
  savedDefaultTarget,
  multiDomainActive = false,
  feeds,
  feedsChanged,
  syncing,
  onChange,
  onExemptPaths,
  onSync,
  expired,
}: BotProps) {
  const { policyEditor: copy, help, ui } = messages;
  const selected = detectActiveBotPreset(bots);
  const presets: [BotPresetId, string, string][] = [
    ["ai_referral", copy.presetAiReferralTitle, copy.presetAiReferralDesc],
    ["seo_only", copy.presetSeoOnlyTitle, copy.presetSeoOnlyDesc],
    ["human_only", copy.presetHumanOnlyTitle, copy.presetHumanOnlyDesc],
  ];
  const actions = { allow: copy.actionAllow, challenge: copy.actionChallenge, deny: copy.actionDeny };
  return (
    <section class="panel editor" id="crawlers" tabIndex={-1}>
      <div class="between">
        <h2>
          <Icon name="robot" size={19} />
          {copy.botsTitle}
        </h2>
        {selected === "custom" && <span class="badge">{copy.presetCustomBadge}</span>}
      </div>
      <p>{copy.botsSubtitle}</p>
      {multiDomainActive && <small class="setting-caption">{copy.gatewayWideScopeNote}</small>}
      <div class="choices presets">
        {presets.map(([id, title, description]) => (
          <button
            type="button"
            class="choice"
            key={id}
            aria-pressed={id === selected}
            onClick={() => onChange(applyBotPreset(bots, id))}
          >
            <strong>{title}</strong>
            {id === "ai_referral" && <span class="badge badge-ok">{copy.presetRecommendedBadge}</span>}
            <span>{description}</span>
          </button>
        ))}
      </div>
      <div class="dispositions">
        {crawlerGroups.map(([key, , name]) => (
          <div class="between" key={key}>
            <div>
              <strong>{messages.botCategories[name]}</strong>
              <small class="setting-caption" id={key}>{help.bots[name]}</small>
            </div>
            <div class="seg-group" role="group" aria-label={messages.botCategories[name]} aria-describedby={key}>
              {(["allow", "challenge", "deny"] as const).map((action) => (
                <button
                  type="button"
                  key={action}
                  class={`seg-btn ${action}`}
                  aria-pressed={bots[key] === action}
                  onClick={() => onChange({ ...bots, [key]: action })}
                >
                  {actions[action]}
                </button>
              ))}
            </div>
          </div>
        ))}
      </div>
      <div class="between feeds">
        <SwitchToggle
          checked={bots.auto_sync_official_feeds}
          label={copy.autoSyncFeedsLabel}
          description={help.bots.autoSync}
          onChange={(value) => onChange({ ...bots, auto_sync_official_feeds: value })}
        />
        <div class="tools">
          <small>
            {copy.syncedPrefixesLabel} <strong>{feeds.synced_prefixes}</strong>
          </small>
          <button
            class="btn"
            type="button"
            disabled={syncing || feedsChanged || !feeds.configured_feeds}
            onClick={onSync}
          >
            {syncing ? <span class="spinner" /> : <Icon name="refresh" />}
            {syncing ? copy.syncingFeeds : copy.syncFeedsNowButton}
          </button>
        </div>
      </div>
      {feedsChanged ? <p>{ui.activateFeeds}</p> : !feeds.configured_feeds && <p>{ui.noFeeds}</p>}
      {feeds.last_error && <div class="notice err">{feeds.last_error}</div>}
      <div class="between feeds">
        <SwitchToggle
          checked={Boolean(bots.emit_content_signals)}
          label={copy.emitContentSignalsLabel}
          description={help.bots.emitContentSignals}
          onChange={(value) => onChange({ ...bots, emit_content_signals: value })}
        />
        <div class="tools">
          <code>
            {copy.contentSignalHeaderPreview.replace(
              "{value}",
              formatContentSignalHeader(bots),
            )}
          </code>
        </div>
      </div>
      <OriginDiscoveryPanel
        token={token}
        messages={messages}
        bots={bots}
        routes={routes}
        sites={sites}
        savedSites={savedSites}
        defaultTarget={defaultTarget}
        savedDefaultTarget={savedDefaultTarget}
        onChangeBots={onChange}
        onExemptPaths={onExemptPaths}
        expired={expired}
      />
    </section>
  );
}
