import { useId, useRef } from "preact/hooks";
import type {
  AdminConfigResponse,
  AlertChannelTarget,
  CustomAlertRuleConfig,
  CustomAlertSignal,
  SiteRule,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  MAX_CUSTOM_ALERT_RULES,
  createDefaultCustomAlertRule,
  validateCustomAlertRule,
} from "../utils/alerts-helpers";
import {
  type AdvancedPolicyDraft,
  collectKnownRouteHosts,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";

interface CustomAlertRulesEditorProps {
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  sites?: readonly SiteRule[];
  draft: AdvancedPolicyDraft;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

export function CustomAlertRulesEditor({
  messages,
  config,
  sites,
  draft,
  update,
}: CustomAlertRulesEditorProps) {
  const datalistId = useId();
  const { policyEditor: copy } = messages;
  const rules = draft.alertsRules;
  const latestRulesRef = useRef(rules);
  latestRulesRef.current = rules;
  const knownHosts = collectKnownRouteHosts(sites ?? config.sites, config.routes);

  const hasActiveWebhook =
    draft.alertsWebhookEnabled && Boolean(draft.alertsWebhookUrl.trim());
  const hasActiveEmail = draft.alertsEmailEnabled;

  function patchRule(index: number, partial: Partial<CustomAlertRuleConfig>) {
    const next = latestRulesRef.current.map((item, idx) =>
      idx === index ? { ...item, ...partial } : item,
    );
    latestRulesRef.current = next;
    update({ alertsRules: next });
  }

  function removeRule(index: number) {
    const next = latestRulesRef.current.filter((_, idx) => idx !== index);
    latestRulesRef.current = next;
    update({ alertsRules: next });
  }

  function addRule() {
    const currentRules = latestRulesRef.current;
    if (currentRules.length >= MAX_CUSTOM_ALERT_RULES) return;
    const defaultName = copy.alertsRuleDefaultName.replace(
      "{n}",
      String(currentRules.length + 1),
    );
    const next = [...currentRules, createDefaultCustomAlertRule(defaultName)];
    latestRulesRef.current = next;
    update({ alertsRules: next });
  }

  return (
    <details class="sub-disclosure" open={rules.length > 0}>
      <summary>
        <span>
          {copy.alertsRulesDisclosureTitle}
          {rules.length > 0 && (
            <span class="badge badge-accent">
              {rules.length === 1
                ? copy.alertsRulesCountOneBadge
                : copy.alertsRulesCountBadge.replace(
                    "{count}",
                    String(rules.length),
                  )}
            </span>
          )}
        </span>
        <Icon name="down" size={14} />
      </summary>
      <div class="custom-alert-rules">
        <div class="between custom-alert-rules-head">
          <small class="setting-caption">{copy.alertsRulesSubtitle}</small>
          <button
            type="button"
            class="btn small"
            disabled={rules.length >= MAX_CUSTOM_ALERT_RULES}
            onClick={addRule}
          >
            {copy.alertsRuleAddButton}
          </button>
        </div>

        {knownHosts.length > 0 && (
          <datalist id={datalistId}>
            {knownHosts.map((host) => (
              <option key={host} value={host} />
            ))}
          </datalist>
        )}

        {rules.length > 0 && (
          <div class="alert-rule-list">
            {rules.map((rule, index) => {
              const issue = validateCustomAlertRule(rule, {
                alertsEnabled: draft.alertsEnabled,
                hasActiveWebhook,
                hasActiveEmail,
              });
              const ruleEnabled = rule.enabled ?? true;
              return (
                <div
                  key={index}
                  class="alert-rule-card"
                  data-disabled={!ruleEnabled}
                >
                  <div class="alert-rule-top">
                    <input
                      aria-label={copy.alertsRuleNamePlaceholder}
                      aria-invalid={issue.nameInvalid}
                      placeholder={copy.alertsRuleNamePlaceholder}
                      value={rule.name}
                      onInput={(event) =>
                        patchRule(index, { name: event.currentTarget.value })
                      }
                    />
                    <div class="tools">
                      <button
                        type="button"
                        role="switch"
                        class="switch compact-switch"
                        aria-checked={ruleEnabled}
                        aria-label={rule.name || copy.alertsRuleNamePlaceholder}
                        onClick={() =>
                          patchRule(index, { enabled: !ruleEnabled })
                        }
                      >
                        <span class="track" />
                      </button>
                      <button
                        type="button"
                        class="icon-button"
                        title={copy.alertsRuleRemoveAria}
                        aria-label={copy.alertsRuleRemoveAria}
                        onClick={() => removeRule(index)}
                      >
                        <Icon name="trash" size={15} />
                      </button>
                    </div>
                  </div>

                  <div class="alert-rule-grid">
                    <label>
                      <span>{copy.alertsRuleSignalLabel}</span>
                      <select
                        value={rule.signal}
                        onChange={(event) =>
                          patchRule(index, {
                            signal: event.currentTarget
                              .value as CustomAlertSignal,
                          })
                        }
                      >
                        <option value="api_abuse">
                          {copy.alertsRuleSignalApiAbuse}
                        </option>
                        <option value="origin_5xx">
                          {copy.alertsRuleSignalOrigin5xx}
                        </option>
                        <option value="blocked_403">
                          {copy.alertsRuleSignalBlocked403}
                        </option>
                        <option value="rate_limit_429">
                          {copy.alertsRuleSignalRateLimit429}
                        </option>
                        <option value="dynamic_sig_403">
                          {copy.alertsRuleSignalDynamicSig403}
                        </option>
                        <option value="challenge_spike">
                          {copy.alertsRuleSignalChallengeSpike}
                        </option>
                      </select>
                    </label>

                    <label>
                      <span>{copy.alertsRuleChannelsLabel}</span>
                      <select
                        value={rule.channels ?? "all"}
                        aria-invalid={issue.channelInactive}
                        onChange={(event) =>
                          patchRule(index, {
                            channels: event.currentTarget
                              .value as AlertChannelTarget,
                          })
                        }
                      >
                        <option value="all">{copy.alertsRuleChannelAll}</option>
                        <option value="webhook">
                          {copy.alertsRuleChannelWebhook}
                        </option>
                        <option value="email">
                          {copy.alertsRuleChannelEmail}
                        </option>
                      </select>
                    </label>

                    <label>
                      <span>{copy.alertsRuleHostLabel}</span>
                      <input
                        class="mono"
                        list={knownHosts.length > 0 ? datalistId : undefined}
                        aria-invalid={issue.hostInvalid}
                        spellcheck={false}
                        placeholder={copy.alertsRuleHostPlaceholder}
                        value={rule.host ?? ""}
                        onInput={(event) =>
                          patchRule(index, { host: event.currentTarget.value })
                        }
                      />
                    </label>

                    <label>
                      <span>{copy.alertsRulePathLabel}</span>
                      <input
                        class="mono"
                        aria-invalid={issue.pathInvalid}
                        spellcheck={false}
                        placeholder={copy.alertsRulePathPlaceholder}
                        value={rule.path ?? ""}
                        onInput={(event) =>
                          patchRule(index, { path: event.currentTarget.value })
                        }
                      />
                    </label>

                    <label>
                      <span>{copy.alertsRuleWindowLabel}</span>
                      <select
                        value={String(rule.window_secs === 300 ? 300 : 60)}
                        onChange={(event) =>
                          patchRule(index, {
                            window_secs: Number(event.currentTarget.value),
                          })
                        }
                      >
                        <option value="60">{copy.alertsRuleWindow1m}</option>
                        <option value="300">{copy.alertsRuleWindow5m}</option>
                      </select>
                    </label>

                    <label>
                      <span>{copy.alertsRuleThresholdLabel}</span>
                      <input
                        type="number"
                        min={1}
                        max={1000000}
                        aria-invalid={issue.thresholdInvalid}
                        value={
                          Number.isNaN(rule.threshold) ? "" : rule.threshold
                        }
                        onInput={(event) =>
                          patchRule(index, {
                            threshold: event.currentTarget.valueAsNumber,
                          })
                        }
                      />
                    </label>
                  </div>

                  {issue.channelInactive && (
                    <small class="setting-caption err" role="alert">
                      {copy.alertsRuleChannelInactiveHint}
                    </small>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </details>
  );
}
