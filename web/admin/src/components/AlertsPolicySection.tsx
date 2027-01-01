import { useId, useState } from "preact/hooks";
import {
  UnauthorizedError,
  adminApi,
  type AdminConfigResponse,
  type AlertLocaleChoice,
  type ResolvedWebhookFormat,
  type SiteRule,
  type WebhookFormat,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import type { AdvancedInputErrors } from "../utils/draft";
import { formatGatewayErrorDetail } from "../utils/error-messages";
import {
  detectWebhookFormatFromUrl,
  isValidAlertSecret,
  validateAlertWebhookUrlInput,
} from "../utils/field-validators";
import {
  type AdvancedPolicyDraft,
  formatDurationHint,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";
import { CustomAlertRulesEditor } from "./CustomAlertRulesEditor";
import { EmailAlertChannelCard } from "./EmailAlertChannelCard";
import { Field, Group, Limit } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";

interface AlertsPolicySectionProps {
  token?: string;
  dirty?: boolean;
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  sites?: readonly SiteRule[];
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  expired?: () => void;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

function formatPlatformName(
  resolved: ResolvedWebhookFormat,
  copy: AdminLocaleMessages["policyEditor"],
): string {
  switch (resolved) {
    case "feishu":
      return copy.alertsPlatformFeishu;
    case "dingtalk":
      return copy.alertsPlatformDingtalk;
    case "wecom":
      return copy.alertsPlatformWecom;
    case "slack":
      return copy.alertsPlatformSlack;
    case "discord":
      return copy.alertsPlatformDiscord;
    case "telegram":
      return copy.alertsPlatformTelegram;
    case "generic":
      return copy.alertsPlatformGeneric;
  }
}

export function AlertsPolicySection({
  token = "",
  dirty = false,
  messages,
  config,
  sites,
  draft,
  errors,
  expired,
  update,
}: AlertsPolicySectionProps) {
  const secretFieldId = useId();
  const { policyEditor: copy } = messages;
  const help = messages.help.advanced;
  const [testing, setTesting] = useState(false);
  const [testOutcome, setTestOutcome] = useState<
    | { readonly ok: true; readonly platform: ResolvedWebhookFormat }
    | { readonly ok: false; readonly message: string }
    | null
  >(null);

  const secretConfigured = Boolean(config.alerts?.secret_configured);
  const smtpPasswordConfigured = Boolean(
    config.alerts?.email?.password_configured,
  );
  const savedUrl = (config.alerts?.webhook_url ?? "").trim();
  const trimmedUrl = draft.alertsWebhookUrl.trim();
  const resolvedFormat: ResolvedWebhookFormat =
    draft.alertsFormat === "auto"
      ? detectWebhookFormatFromUrl(trimmedUrl)
      : draft.alertsFormat;
  const platformLabel = formatPlatformName(resolvedFormat, copy);

  const urlErrorKey =
    errors.alertWebhookUrl ??
    (trimmedUrl
      ? validateAlertWebhookUrlInput(trimmedUrl, draft.alertsFormat, false)
      : null);
  const urlErrorText = urlErrorKey ? messages.errors[urlErrorKey] : undefined;

  const trimmedSecret = draft.alertsSecretInput.trim();
  const secretInvalid =
    draft.alertsSecretMode === "set" && !isValidAlertSecret(trimmedSecret);
  const secretStatus = {
    set: { tone: "badge-accent", label: copy.bypassPendingUpdate },
    clear: { tone: "badge-warn", label: copy.bypassPendingRemoval },
    unchanged: secretConfigured
      ? { tone: "badge-ok", label: copy.bypassConfigured }
      : { tone: "", label: copy.alertsSecretOptionalBadge },
  }[draft.alertsSecretMode];

  const urlChangedWhileKeepingSecret =
    secretConfigured &&
    draft.alertsSecretMode === "unchanged" &&
    Boolean(trimmedUrl) &&
    trimmedUrl !== savedUrl;

  const canSendTest =
    Boolean(trimmedUrl) && !urlErrorKey && !secretInvalid && !testing;

  const showControls =
    draft.alertsEnabled ||
    Boolean(trimmedUrl) ||
    secretConfigured ||
    draft.alertsSecretMode !== "unchanged" ||
    Boolean(urlErrorKey) ||
    draft.alertsEmailEnabled ||
    Boolean(draft.alertsSmtpHost.trim()) ||
    smtpPasswordConfigured ||
    draft.alertsSmtpPasswordMode !== "unchanged" ||
    draft.alertsRules.length > 0;

  const showWebhookToggle =
    Boolean(savedUrl) ||
    !draft.alertsWebhookEnabled ||
    (draft.alertsEmailEnabled && Boolean(trimmedUrl));

  const showLegacyBlockSpike =
    (config.alerts?.block_spike_per_min ?? 0) > 0 ||
    draft.alertsBlockSpikePerMin > 0;

  const activeWebhookSummary =
    draft.alertsEnabled && draft.alertsWebhookEnabled && Boolean(trimmedUrl);
  const activeEmailSummary = draft.alertsEnabled && draft.alertsEmailEnabled;
  const activeRulesCount = draft.alertsRules.filter(
    (rule) => rule.enabled ?? true,
  ).length;

  const runtimeStatus = config.alerts_status;

  function updateAlerts(patch: Partial<AdvancedPolicyDraft>) {
    setTestOutcome(null);
    update(patch);
  }

  function editSecret(rawValue: string) {
    updateAlerts({
      alertsSecretMode: rawValue ? "set" : "unchanged",
      alertsSecretInput: rawValue,
    });
  }

  async function runTestAlert() {
    if (!canSendTest) return;
    setTesting(true);
    setTestOutcome(null);
    try {
      const useSavedSecret =
        secretConfigured &&
        draft.alertsSecretMode === "unchanged" &&
        trimmedUrl === savedUrl;
      const report = await adminApi.testAlert(token, {
        webhook_url: trimmedUrl,
        ...(draft.alertsSecretMode === "set" ? { secret: trimmedSecret } : {}),
        ...(useSavedSecret ? { use_saved_secret: true } : {}),
        format: draft.alertsFormat,
        locale: draft.alertsLocale,
      });
      setTestOutcome({
        ok: true,
        platform: report.resolved_format,
      });
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        expired?.();
        return;
      }
      const rawMessage = err instanceof Error ? err.message : String(err);
      setTestOutcome({
        ok: false,
        message: formatGatewayErrorDetail(rawMessage, messages),
      });
    } finally {
      setTesting(false);
    }
  }

  return (
    <Group
      id="alerts-settings"
      icon="pulse"
      title={copy.alertsTitle}
      summary={
        draft.alertsEnabled && (activeWebhookSummary || activeEmailSummary) ? (
          <>
            {activeWebhookSummary && (
              <span class="badge badge-ok">{platformLabel}</span>
            )}
            {activeEmailSummary && (
              <span class="badge badge-ok">{copy.alertsEmailBadge}</span>
            )}
            {activeRulesCount > 0 && (
              <span class="badge badge-accent">
                {activeRulesCount === 1
                  ? copy.alertsRulesCountOneBadge
                  : copy.alertsRulesCountBadge.replace(
                      "{count}",
                      String(activeRulesCount),
                    )}
              </span>
            )}
          </>
        ) : undefined
      }
    >
      <SwitchToggle
        checked={draft.alertsEnabled}
        label={copy.alertsEnabledLabel}
        description={help.alertsEnabled}
        onChange={(alertsEnabled) => updateAlerts({ alertsEnabled })}
      />

      {showControls && (
        <>
          {showWebhookToggle && (
            <SwitchToggle
              checked={draft.alertsWebhookEnabled}
              label={copy.alertsWebhookEnableLabel}
              description={help.alertsWebhookEnable}
              onChange={(alertsWebhookEnabled) =>
                updateAlerts({ alertsWebhookEnabled })
              }
            />
          )}

          {draft.alertsWebhookEnabled && (
            <>
              <Field
                label={copy.alertsWebhookUrlLabel}
                description={help.alertsWebhookUrl}
                hint={
                  trimmedUrl
                    ? copy.alertsDetectedBadge.replace(
                        "{platform}",
                        platformLabel,
                      )
                    : undefined
                }
                error={urlErrorText}
              >
                <input
                  type="url"
                  class="mono"
                  autoComplete="off"
                  spellcheck={false}
                  placeholder={copy.alertsWebhookUrlPlaceholder}
                  value={draft.alertsWebhookUrl}
                  onInput={(event) =>
                    updateAlerts({
                      alertsWebhookUrl: event.currentTarget.value,
                    })
                  }
                />
              </Field>

              <div class="bypass-field">
                <div class="setting-field">
                  <div>
                    <div class="setting-title">
                      <label for={secretFieldId}>
                        {copy.alertsSecretLabel}
                      </label>
                      <span class={`badge ${secretStatus.tone}`} role="status">
                        {secretStatus.label}
                      </span>
                    </div>
                    <small
                      class="setting-caption"
                      id={`${secretFieldId}-help`}
                    >
                      {help.alertsSecret}
                    </small>
                  </div>
                  <div>
                    <input
                      id={secretFieldId}
                      type="password"
                      class="mono"
                      autoComplete="new-password"
                      spellcheck={false}
                      placeholder={copy.alertsSecretPlaceholder}
                      value={draft.alertsSecretInput}
                      aria-invalid={secretInvalid}
                      aria-describedby={
                        secretInvalid
                          ? `${secretFieldId}-error`
                          : `${secretFieldId}-help`
                      }
                      onInput={(event) => editSecret(event.currentTarget.value)}
                    />
                    {secretInvalid && (
                      <small
                        class="setting-caption err"
                        id={`${secretFieldId}-error`}
                        role="alert"
                      >
                        {messages.errors.alertSecret}
                      </small>
                    )}
                    {urlChangedWhileKeepingSecret && (
                      <small class="setting-caption warn" role="status">
                        {copy.alertsTestReenterSecretHint}
                      </small>
                    )}
                    <div class="tools">
                      <button
                        type="button"
                        class="btn small"
                        disabled={!canSendTest}
                        onClick={runTestAlert}
                      >
                        <Icon name="arrow" size={14} />
                        {testing ? copy.alertsTesting : copy.alertsTestButton}
                      </button>
                      {draft.alertsSecretMode !== "unchanged" ? (
                        <button
                          type="button"
                          class="btn small"
                          onClick={() => editSecret("")}
                        >
                          {copy.bypassUndo}
                        </button>
                      ) : (
                        secretConfigured && (
                          <button
                            type="button"
                            class="btn small err"
                            onClick={() =>
                              updateAlerts({
                                alertsSecretMode: "clear",
                                alertsSecretInput: "",
                              })
                            }
                          >
                            {copy.alertsSecretDisable}
                          </button>
                        )
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </>
          )}

          {testOutcome && (
            <div
              class={`notice ${testOutcome.ok ? "ok" : "err"}`}
              role={testOutcome.ok ? "status" : "alert"}
            >
              {testOutcome.ok
                ? (dirty
                    ? copy.alertsTestSentUnsaved
                    : copy.alertsTestSentSaved
                  ).replace(
                    "{platform}",
                    formatPlatformName(testOutcome.platform, copy),
                  )
                : testOutcome.message}
            </div>
          )}

          {runtimeStatus &&
            (runtimeStatus.total_sent > 0 || runtimeStatus.total_failed > 0) && (
              <div class="between">
                <small class="setting-caption">
                  {copy.alertsStatusSummary
                    .replace("{sent}", String(runtimeStatus.total_sent))
                    .replace("{failed}", String(runtimeStatus.total_failed))}
                </small>
                {runtimeStatus.last_error && (
                  <small class="setting-caption err">
                    {copy.alertsLastErrorLabel.replace(
                      "{error}",
                      runtimeStatus.last_error,
                    )}
                  </small>
                )}
              </div>
            )}

          <EmailAlertChannelCard
            token={token}
            dirty={dirty}
            messages={messages}
            config={config}
            draft={draft}
            errors={errors}
            expired={expired}
            update={update}
          />

          <div class="alerts-thresholds-header">
            <strong>{copy.alertsThresholdsHeading}</strong>
          </div>

          <Limit
            label={copy.alertsOrigin5xxLabel}
            description={help.alertsOrigin5xx}
            min={0}
            max={100000}
            value={draft.alertsOrigin5xxPerMin}
            onChange={(alertsOrigin5xxPerMin) =>
              updateAlerts({ alertsOrigin5xxPerMin })
            }
          />
          <Limit
            label={copy.alertsBlocked403Label}
            description={help.alertsBlocked403}
            min={0}
            max={1000000}
            value={draft.alertsBlocked403PerMin}
            onChange={(alertsBlocked403PerMin) =>
              updateAlerts({ alertsBlocked403PerMin })
            }
          />
          <Limit
            label={copy.alertsApiAbuseLabel}
            description={help.alertsApiAbuse}
            min={0}
            max={1000000}
            value={draft.alertsApiAbusePerMin}
            onChange={(alertsApiAbusePerMin) =>
              updateAlerts({ alertsApiAbusePerMin })
            }
          />
          <Limit
            label={copy.alertsAdminLoginFailedLabel}
            description={help.alertsAdminLoginFailed}
            min={0}
            max={10000}
            value={draft.alertsAdminLoginFailedPerMin}
            onChange={(alertsAdminLoginFailedPerMin) =>
              updateAlerts({ alertsAdminLoginFailedPerMin })
            }
          />
          {showLegacyBlockSpike && (
            <Limit
              label={copy.alertsBlockSpikeLabel}
              description={help.alertsBlockSpike}
              min={0}
              max={1000000}
              value={draft.alertsBlockSpikePerMin}
              onChange={(alertsBlockSpikePerMin) =>
                updateAlerts({ alertsBlockSpikePerMin })
              }
            />
          )}
          <Limit
            label={copy.alertsCertExpiryLabel}
            description={help.alertsCertExpiry}
            min={0}
            max={60}
            value={draft.alertsCertExpiryDays}
            onChange={(alertsCertExpiryDays) =>
              updateAlerts({ alertsCertExpiryDays })
            }
          />
          <Limit
            label={copy.alertsCooldownLabel}
            description={help.alertsCooldown}
            hint={formatDurationHint(
              draft.alertsCooldownSecs,
              messages.help.duration,
            )}
            min={60}
            max={86400}
            value={draft.alertsCooldownSecs}
            onChange={(alertsCooldownSecs) =>
              updateAlerts({ alertsCooldownSecs })
            }
          />
          <SwitchToggle
            checked={draft.alertsNotifyResolved}
            label={copy.alertsNotifyResolvedLabel}
            description={help.alertsNotifyResolved}
            onChange={(alertsNotifyResolved) =>
              updateAlerts({ alertsNotifyResolved })
            }
          />

          <CustomAlertRulesEditor
            messages={messages}
            config={config}
            sites={sites}
            draft={draft}
            update={update}
          />

          <details
            class="sub-disclosure"
            open={
              draft.alertsFormat !== "auto" || draft.alertsLocale !== "auto"
            }
          >
            <summary>
              <span>{copy.alertsAdvancedDisclosureTitle}</span>
              <Icon name="down" size={14} />
            </summary>
            <div class="fields">
              <Field
                label={copy.alertsFormatLabel}
                description={help.alertsFormat}
              >
                <select
                  value={draft.alertsFormat}
                  onChange={(event) =>
                    updateAlerts({
                      alertsFormat: event.currentTarget.value as WebhookFormat,
                    })
                  }
                >
                  <option value="auto">{copy.alertsFormatAuto}</option>
                  <option value="feishu">{copy.alertsPlatformFeishu}</option>
                  <option value="dingtalk">{copy.alertsPlatformDingtalk}</option>
                  <option value="wecom">{copy.alertsPlatformWecom}</option>
                  <option value="slack">{copy.alertsPlatformSlack}</option>
                  <option value="discord">{copy.alertsPlatformDiscord}</option>
                  <option value="telegram">{copy.alertsPlatformTelegram}</option>
                  <option value="generic">{copy.alertsPlatformGeneric}</option>
                </select>
              </Field>
              <Field
                label={copy.alertsLocaleLabel}
                description={help.alertsLocale}
              >
                <select
                  value={draft.alertsLocale}
                  onChange={(event) =>
                    updateAlerts({
                      alertsLocale: event.currentTarget
                        .value as AlertLocaleChoice,
                    })
                  }
                >
                  <option value="auto">{copy.alertsLocaleAuto}</option>
                  <option value="zh-CN">{messages.header.languageZh}</option>
                  <option value="en">{messages.header.languageEn}</option>
                </select>
              </Field>
            </div>
          </details>
        </>
      )}
    </Group>
  );
}
