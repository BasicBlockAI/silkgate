import { useId, useState } from "preact/hooks";
import {
  UnauthorizedError,
  adminApi,
  type AdminConfigResponse,
  type SmtpTlsMode,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  EMAIL_PROVIDER_PRESETS,
  type EmailProviderPresetId,
  defaultPortForSmtpTls,
  detectEmailProviderPreset,
  smtpHostNeedsAppAuthCodeHint,
} from "../utils/alerts-helpers";
import type { AdvancedInputErrors } from "../utils/draft";
import { formatGatewayErrorDetail } from "../utils/error-messages";
import {
  isValidSmtpPassword,
  splitEmailCsvInput,
  validateAlertEmailRecipientsInput,
  validateAlertSenderEmailInput,
  validateSmtpHostInput,
} from "../utils/field-validators";
import type { AdvancedPolicyDraft } from "../utils/policy-helpers";
import { Icon } from "./Controls";
import { Field, Limit } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";

interface EmailAlertChannelCardProps {
  token?: string;
  dirty?: boolean;
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  expired?: () => void;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

export function EmailAlertChannelCard({
  token = "",
  dirty = false,
  messages,
  config,
  draft,
  errors,
  expired,
  update,
}: EmailAlertChannelCardProps) {
  const passwordFieldId = useId();
  const { policyEditor: copy } = messages;
  const help = messages.help.advanced;
  const [testingEmail, setTestingEmail] = useState(false);
  const [emailOutcome, setEmailOutcome] = useState<
    | { readonly ok: true; readonly recipients: number }
    | { readonly ok: false; readonly message: string }
    | null
  >(null);

  const savedEmail = config.alerts?.email;
  const passwordConfigured = Boolean(savedEmail?.password_configured);
  const trimmedHost = draft.alertsSmtpHost.trim();
  const trimmedUser = draft.alertsSmtpUsername.trim();
  const trimmedFrom = draft.alertsEmailFrom.trim();
  const trimmedFromName = draft.alertsEmailFromName.trim();
  const recipients = splitEmailCsvInput(draft.alertsEmailToInput);

  const activePreset = detectEmailProviderPreset(
    draft.alertsSmtpHost,
    draft.alertsSmtpPort,
    draft.alertsSmtpTls,
  );
  const showAuthCodeHint = smtpHostNeedsAppAuthCodeHint(draft.alertsSmtpHost);

  const hostErrorKey =
    errors.alertSmtpHost ??
    (trimmedHost ? validateSmtpHostInput(trimmedHost, false) : null);
  const toErrorKey =
    errors.alertEmailTo ??
    (draft.alertsEmailToInput.trim()
      ? validateAlertEmailRecipientsInput(draft.alertsEmailToInput, false)
      : null);
  const fromErrorKey =
    errors.alertEmailFrom ??
    (trimmedFrom
      ? validateAlertSenderEmailInput(trimmedFrom, trimmedUser, false)
      : null);

  const passwordInvalid =
    draft.alertsSmtpPasswordMode === "set" &&
    !isValidSmtpPassword(draft.alertsSmtpPasswordInput);
  const passwordErrorKey =
    errors.alertSmtpPassword ?? (passwordInvalid ? "alertSmtpPassword" : null);

  const passwordStatus = {
    set: { tone: "badge-accent", label: copy.bypassPendingUpdate },
    clear: { tone: "badge-warn", label: copy.bypassPendingRemoval },
    unchanged: passwordConfigured
      ? { tone: "badge-ok", label: copy.bypassConfigured }
      : { tone: "", label: copy.alertsSecretOptionalBadge },
  }[draft.alertsSmtpPasswordMode];

  const savedHost = (savedEmail?.smtp_host ?? "").trim();
  const savedPort = savedEmail?.smtp_port ?? 465;
  const savedTls = savedEmail?.tls ?? "implicit_tls";
  const savedUser = (savedEmail?.username ?? "").trim();
  const sameSavedOrigin =
    trimmedHost.toLowerCase() === savedHost.toLowerCase() &&
    draft.alertsSmtpPort === savedPort &&
    draft.alertsSmtpTls === savedTls &&
    trimmedUser === savedUser;

  const originChangedWhileKeepingPassword =
    passwordConfigured &&
    draft.alertsSmtpPasswordMode === "unchanged" &&
    Boolean(trimmedHost) &&
    !sameSavedOrigin;

  const senderReady =
    validateAlertSenderEmailInput(trimmedFrom, trimmedUser, true) === null;
  const canSendTestEmail =
    Boolean(trimmedHost) &&
    !hostErrorKey &&
    !errors.alertSmtpPort &&
    !passwordErrorKey &&
    !originChangedWhileKeepingPassword &&
    recipients.length > 0 &&
    !toErrorKey &&
    senderReady &&
    !fromErrorKey &&
    !testingEmail;

  const showEmailFields =
    draft.alertsEmailEnabled ||
    Boolean(trimmedHost) ||
    passwordConfigured ||
    draft.alertsSmtpPasswordMode !== "unchanged" ||
    Boolean(draft.alertsEmailToInput.trim());

  const presetLabels: Record<EmailProviderPresetId, string> = {
    qq: copy.alertsEmailPresetQq,
    netease_163: copy.alertsEmailPreset163,
    exmail_qq: copy.alertsEmailPresetExmail,
    aliyun_qiye: copy.alertsEmailPresetAliyun,
    feishu_mail: copy.alertsEmailPresetFeishu,
    gmail: copy.alertsEmailPresetGmail,
  };

  const runtimeStatus = config.alerts_status;
  const emailSent = runtimeStatus?.email_sent ?? 0;
  const emailFailed = runtimeStatus?.email_failed ?? 0;

  function patchEmail(patch: Partial<AdvancedPolicyDraft>) {
    setEmailOutcome(null);
    update(patch);
  }

  function applyPreset(presetId: EmailProviderPresetId) {
    const spec = EMAIL_PROVIDER_PRESETS.find((item) => item.id === presetId);
    if (!spec) return;
    patchEmail({
      alertsEnabled: true,
      alertsEmailEnabled: true,
      alertsSmtpHost: spec.smtpHost,
      alertsSmtpPort: spec.smtpPort,
      alertsSmtpTls: spec.tls,
    });
  }

  function handleTlsChange(nextTls: SmtpTlsMode) {
    const previousDefault = defaultPortForSmtpTls(draft.alertsSmtpTls);
    const shouldAutoAdjustPort =
      draft.alertsSmtpPort === previousDefault ||
      draft.alertsSmtpPort === 465 ||
      draft.alertsSmtpPort === 587 ||
      draft.alertsSmtpPort === 25;
    patchEmail({
      alertsSmtpTls: nextTls,
      ...(shouldAutoAdjustPort
        ? { alertsSmtpPort: defaultPortForSmtpTls(nextTls) }
        : {}),
    });
  }

  function editSmtpPassword(rawValue: string) {
    patchEmail({
      alertsSmtpPasswordMode: rawValue ? "set" : "unchanged",
      alertsSmtpPasswordInput: rawValue,
    });
  }

  async function runTestEmail() {
    if (!canSendTestEmail) return;
    setTestingEmail(true);
    setEmailOutcome(null);
    try {
      const useSavedPassword =
        passwordConfigured &&
        draft.alertsSmtpPasswordMode === "unchanged" &&
        sameSavedOrigin;
      const report = await adminApi.testEmail(token, {
        smtp_host: trimmedHost,
        smtp_port: draft.alertsSmtpPort,
        tls: draft.alertsSmtpTls,
        username: trimmedUser,
        ...(draft.alertsSmtpPasswordMode === "set"
          ? { password: draft.alertsSmtpPasswordInput.trim() }
          : {}),
        ...(useSavedPassword ? { use_saved_password: true } : {}),
        ...(trimmedFrom ? { from: trimmedFrom } : {}),
        ...(trimmedFromName ? { from_name: trimmedFromName } : {}),
        to: recipients,
        locale: draft.alertsLocale,
      });
      setEmailOutcome({ ok: true, recipients: report.recipients });
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        expired?.();
        return;
      }
      const rawMessage = err instanceof Error ? err.message : String(err);
      setEmailOutcome({
        ok: false,
        message: formatGatewayErrorDetail(rawMessage, messages),
      });
    } finally {
      setTestingEmail(false);
    }
  }

  return (
    <div class="alert-channel-card">
      <SwitchToggle
        checked={draft.alertsEmailEnabled}
        label={copy.alertsEmailEnabledLabel}
        description={help.alertsEmailEnabled}
        onChange={(alertsEmailEnabled) =>
          patchEmail({
            alertsEmailEnabled,
            ...(alertsEmailEnabled ? { alertsEnabled: true } : {}),
          })
        }
      />

      {showEmailFields && (
        <div class="fields alert-channel-fields">
          <div
            class="country-presets"
            role="group"
            aria-label={copy.alertsEmailPresetsLabel}
          >
            <small>{copy.alertsEmailPresetsLabel}</small>
            {EMAIL_PROVIDER_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                class="btn small"
                aria-pressed={activePreset === preset.id}
                onClick={() => applyPreset(preset.id)}
              >
                {presetLabels[preset.id]}
              </button>
            ))}
          </div>

          {showAuthCodeHint && (
            <small class="setting-caption alert-auth-hint" role="note">
              {copy.alertsEmailAuthCodeHint}
            </small>
          )}

          <Field
            label={copy.alertsSmtpHostLabel}
            description={help.alertsSmtpHost}
            error={hostErrorKey ? messages.errors[hostErrorKey] : undefined}
          >
            <input
              class="mono"
              autoComplete="off"
              spellcheck={false}
              placeholder={copy.alertsSmtpHostPlaceholder}
              value={draft.alertsSmtpHost}
              onInput={(event) =>
                patchEmail({ alertsSmtpHost: event.currentTarget.value })
              }
            />
          </Field>

          <Field
            label={copy.alertsSmtpTlsLabel}
            description={help.alertsSmtpTls}
          >
            <select
              value={draft.alertsSmtpTls}
              onChange={(event) =>
                handleTlsChange(event.currentTarget.value as SmtpTlsMode)
              }
            >
              <option value="implicit_tls">{copy.alertsSmtpTlsImplicit}</option>
              <option value="starttls">{copy.alertsSmtpTlsStarttls}</option>
              <option value="none">{copy.alertsSmtpTlsNone}</option>
            </select>
          </Field>

          <Limit
            label={copy.alertsSmtpPortLabel}
            description={help.alertsSmtpPort}
            error={
              errors.alertSmtpPort
                ? messages.errors[errors.alertSmtpPort]
                : undefined
            }
            min={1}
            max={65535}
            value={draft.alertsSmtpPort}
            onChange={(alertsSmtpPort) => patchEmail({ alertsSmtpPort })}
          />

          <Field
            label={copy.alertsSmtpUsernameLabel}
            description={help.alertsSmtpUsername}
          >
            <input
              class="mono"
              autoComplete="off"
              spellcheck={false}
              placeholder={copy.alertsSmtpUsernamePlaceholder}
              value={draft.alertsSmtpUsername}
              onInput={(event) =>
                patchEmail({ alertsSmtpUsername: event.currentTarget.value })
              }
            />
          </Field>

          <div class="bypass-field">
            <div class="setting-field">
              <div>
                <div class="setting-title">
                  <label for={passwordFieldId}>
                    {copy.alertsSmtpPasswordLabel}
                  </label>
                  <span class={`badge ${passwordStatus.tone}`} role="status">
                    {passwordStatus.label}
                  </span>
                </div>
                <small
                  class="setting-caption"
                  id={`${passwordFieldId}-help`}
                >
                  {help.alertsSmtpPassword}
                </small>
              </div>
              <div>
                <input
                  id={passwordFieldId}
                  type="password"
                  class="mono"
                  autoComplete="new-password"
                  spellcheck={false}
                  placeholder={copy.alertsSmtpPasswordPlaceholder}
                  value={draft.alertsSmtpPasswordInput}
                  aria-invalid={Boolean(passwordErrorKey)}
                  aria-describedby={
                    passwordErrorKey
                      ? `${passwordFieldId}-error`
                      : `${passwordFieldId}-help`
                  }
                  onInput={(event) =>
                    editSmtpPassword(event.currentTarget.value)
                  }
                />
                {passwordErrorKey && (
                  <small
                    class="setting-caption err"
                    id={`${passwordFieldId}-error`}
                    role="alert"
                  >
                    {messages.errors[passwordErrorKey]}
                  </small>
                )}
                {originChangedWhileKeepingPassword && (
                  <small class="setting-caption warn" role="status">
                    {copy.alertsEmailReenterPasswordHint}
                  </small>
                )}
                {draft.alertsSmtpPasswordMode !== "unchanged" ? (
                  <div class="tools">
                    <button
                      type="button"
                      class="btn small"
                      onClick={() => editSmtpPassword("")}
                    >
                      {copy.bypassUndo}
                    </button>
                  </div>
                ) : (
                  passwordConfigured && (
                    <div class="tools">
                      <button
                        type="button"
                        class="btn small err"
                        onClick={() =>
                          patchEmail({
                            alertsSmtpPasswordMode: "clear",
                            alertsSmtpPasswordInput: "",
                          })
                        }
                      >
                        {copy.alertsSmtpPasswordDisable}
                      </button>
                    </div>
                  )
                )}
              </div>
            </div>
          </div>

          <Field
            label={copy.alertsEmailToLabel}
            description={help.alertsEmailTo}
            error={toErrorKey ? messages.errors[toErrorKey] : undefined}
            notice={
              <div class="field-actions">
                <button
                  type="button"
                  class="btn small"
                  disabled={!canSendTestEmail}
                  onClick={runTestEmail}
                >
                  <Icon name="mail" size={14} />
                  {testingEmail
                    ? copy.alertsEmailTesting
                    : copy.alertsEmailTestButton}
                </button>
              </div>
            }
          >
            <input
              class="mono"
              autoComplete="off"
              spellcheck={false}
              placeholder={copy.alertsEmailToPlaceholder}
              value={draft.alertsEmailToInput}
              onInput={(event) =>
                patchEmail({ alertsEmailToInput: event.currentTarget.value })
              }
            />
          </Field>

          {emailOutcome && (
            <div
              class={`notice ${emailOutcome.ok ? "ok" : "err"}`}
              role={emailOutcome.ok ? "status" : "alert"}
            >
              {emailOutcome.ok
                ? (dirty
                    ? copy.alertsEmailTestSentUnsaved
                    : copy.alertsEmailTestSentSaved
                  ).replace("{count}", String(emailOutcome.recipients))
                : emailOutcome.message}
            </div>
          )}

          {(emailSent > 0 || emailFailed > 0) && (
            <div class="between">
              <small class="setting-caption">
                {copy.alertsEmailStatusSummary
                  .replace("{sent}", String(emailSent))
                  .replace("{failed}", String(emailFailed))}
              </small>
              {runtimeStatus?.last_email_error && (
                <small class="setting-caption err">
                  {copy.alertsEmailLastErrorLabel.replace(
                    "{error}",
                    runtimeStatus.last_email_error,
                  )}
                </small>
              )}
            </div>
          )}

          <details
            class="sub-disclosure"
            open={
              Boolean(trimmedFrom) ||
              Boolean(trimmedFromName) ||
              Boolean(fromErrorKey)
            }
          >
            <summary>
              <span>{copy.alertsEmailSenderDisclosure}</span>
              <Icon name="down" size={14} />
            </summary>
            <div class="fields">
              <Field
                label={copy.alertsEmailFromLabel}
                description={help.alertsEmailFrom}
                error={fromErrorKey ? messages.errors[fromErrorKey] : undefined}
              >
                <input
                  type="email"
                  class="mono"
                  autoComplete="off"
                  spellcheck={false}
                  placeholder={
                    trimmedUser.includes("@")
                      ? trimmedUser
                      : copy.alertsSmtpUsernamePlaceholder
                  }
                  value={draft.alertsEmailFrom}
                  onInput={(event) =>
                    patchEmail({ alertsEmailFrom: event.currentTarget.value })
                  }
                />
              </Field>
              <Field
                label={copy.alertsEmailFromNameLabel}
                description={help.alertsEmailFromName}
              >
                <input
                  placeholder={copy.alertsEmailFromNamePlaceholder}
                  value={draft.alertsEmailFromName}
                  onInput={(event) =>
                    patchEmail({
                      alertsEmailFromName: event.currentTarget.value,
                    })
                  }
                />
              </Field>
            </div>
          </details>
        </div>
      )}
    </div>
  );
}
