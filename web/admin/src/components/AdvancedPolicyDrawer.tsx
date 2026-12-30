import {
  DEFAULT_LOGGING,
  type AdminConfigResponse,
  type BotsConfig,
  type EventLogMode,
  type GearboxSensitivity,
  type LogDetail,
  type LogScope,
} from "../api/client";
import type { AdvancedInputErrors } from "../utils/draft";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  type AdvancedPolicyDraft,
  countAdvancedCustomizations,
  evaluateVerifyRpmNotice,
  formatDurationHint,
  isValidLogMaxFiles,
  isValidLogSize,
  parseAsnCsvInput,
  parseLogExcludePathsInput,
} from "../utils/policy-helpers";
import { BypassTokenField } from "./BypassTokenField";
import { Icon } from "./Controls";
import { Field, Group, Limit } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";

interface AdvancedProps {
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  droppedEvents?: number;
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  bots: BotsConfig;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
  updateBots: (bots: BotsConfig) => void;
}

export function AdvancedPolicyDrawer(props: AdvancedProps) {
  const { messages, config, droppedEvents, draft, bots, update, updateBots } = props;
  const { policyEditor: copy, ui } = messages;
  const help = messages.help.advanced;
  const notice = evaluateVerifyRpmNotice(draft.verifyRpm);
  const { gearbox, logging } = draft;
  const activeLogging = config.logging ?? DEFAULT_LOGGING;
  const bypassTokenConfigured = Boolean(config.security.bypass_token_configured);
  const custom = countAdvancedCustomizations({ ...draft, bypassTokenConfigured });

  function errorFor(field: keyof AdvancedInputErrors) {
    const issue = props.errors[field];
    return issue ? messages.errors[issue] : undefined;
  }
  return (
    <section class="panel editor" id="advanced" tabIndex={-1}>
      <div class="between">
        <h2>
          <Icon name="studio" size={19} />
          {copy.advancedDrawerTitle}
        </h2>
        {custom > 0 && (
          <span class="badge">
            {custom} {copy.advancedCustomCountSuffix}
          </span>
        )}
      </div>
      <p>{copy.advancedDrawerSubtitle}</p>
      <Group icon="network" title={copy.geoipTitle}>
        <SwitchToggle
          checked={draft.escalateDatacenterAsn}
          label={copy.escalateDatacenterLabel}
          description={help.escalateDatacenter}
          onChange={(escalateDatacenterAsn) => update({ escalateDatacenterAsn })}
        />
        <Field
          label={copy.escalateAsnsLabel}
          description={help.escalateAsns}
          error={parseAsnCsvInput(draft.escalateAsnsInput) ? undefined : messages.statusBanner.invalidAsnFormat}
        >
          <input
            placeholder={copy.asnListPlaceholder}
            value={draft.escalateAsnsInput}
            onInput={(event) => update({ escalateAsnsInput: event.currentTarget.value })}
          />
        </Field>
        <Field
          label={copy.denyAsnsLabel}
          description={help.denyAsns}
          error={parseAsnCsvInput(draft.denyAsnsInput) ? undefined : messages.statusBanner.invalidAsnFormat}
        >
          <input
            placeholder={copy.asnListPlaceholder}
            value={draft.denyAsnsInput}
            onInput={(event) => update({ denyAsnsInput: event.currentTarget.value })}
          />
        </Field>
      </Group>
      <Group icon="lock" title={copy.securityTitle}>
        <BypassTokenField {...{ messages, draft, update }} configured={bypassTokenConfigured} />
        <Limit
          label={copy.cookieTtlLabel}
          description={help.cookieTtl}
          hint={formatDurationHint(draft.cookieTtl, messages.help.duration)}
          min={60}
          max={604800}
          value={draft.cookieTtl}
          onChange={(cookieTtl) => update({ cookieTtl })}
        />
        <Field label={copy.cookieDomainLabel} description={help.cookieDomain} error={errorFor("cookieDomain")}>
          <input
            placeholder={copy.cookieDomainPlaceholder}
            value={draft.cookieDomain}
            onInput={(event) => update({ cookieDomain: event.currentTarget.value })}
          />
        </Field>
        <Limit
          label={copy.verifyRpmLabel}
          description={help.verifyRpm}
          notice={
            <span class="rpm-notice" role="status">
              {notice && <span class={notice.tone}>{messages.help.verifyRpm[notice.key]}</span>}
            </span>
          }
          min={0}
          value={draft.verifyRpm}
          onChange={(verifyRpm) => update({ verifyRpm })}
        />
        <Limit
          label={copy.socialRpmLabel}
          description={help.socialRpm}
          min={1}
          value={bots.social_preview_rpm}
          onChange={(social_preview_rpm) => updateBots({ ...bots, social_preview_rpm })}
        />
        <Limit
          label={copy.aiCodingRpmLabel}
          description={help.aiCodingRpm}
          min={1}
          value={bots.ai_coding_rpm}
          onChange={(ai_coding_rpm) => updateBots({ ...bots, ai_coding_rpm })}
        />
        <SwitchToggle
          checked={draft.strictIp}
          label={copy.strictIpLabel}
          description={help.strictIp}
          onChange={(strictIp) => update({ strictIp })}
        />
        <SwitchToggle
          checked={draft.exemptStaticAssets}
          label={copy.exemptStaticAssetsLabel}
          description={help.exemptStaticAssets}
          onChange={(exemptStaticAssets) => update({ exemptStaticAssets })}
        />
        <SwitchToggle
          checked={draft.exposeIdentityHeaders}
          label={copy.exposeIdentityHeadersLabel}
          description={help.exposeIdentityHeaders}
          onChange={(exposeIdentityHeaders) => update({ exposeIdentityHeaders })}
        />
      </Group>
      <Group id="logging-settings" icon="terminal" title={copy.loggingTitle}>
        <Field label={copy.loggingMode} description={help.loggingMode}>
          <select
            value={logging.event_log}
            onChange={(event) => {
              const size = logging.max_file_size_mb;
              const files = logging.max_files;
              update({
                logging: {
                  ...logging,
                  event_log: event.currentTarget.value as EventLogMode,
                  max_file_size_mb: isValidLogSize(size) ? size : (activeLogging.max_file_size_mb ?? 10),
                  max_files: isValidLogMaxFiles(files) ? files : (activeLogging.max_files ?? 5),
                },
              });
            }}
          >
            <option value="off">{copy.loggingOff}</option>
            <option value="file">{copy.loggingFile}</option>
            <option value="stdout">{copy.loggingStdout}</option>
          </select>
        </Field>
        <Field label={copy.loggingScope} description={help.loggingScope}>
          <select
            value={logging.scope}
            disabled={logging.event_log === "off"}
            onChange={(event) =>
              update({ logging: { ...logging, scope: event.currentTarget.value as LogScope } })
            }
          >
            <option value="security">{copy.loggingScopeSecurity}</option>
            <option value="blocked">{copy.loggingScopeBlocked}</option>
            <option value="all">{copy.loggingScopeAll}</option>
          </select>
        </Field>
        <Field label={copy.loggingDetail} description={help.loggingDetail}>
          <select
            value={logging.detail}
            disabled={logging.event_log === "off"}
            onChange={(event) =>
              update({ logging: { ...logging, detail: event.currentTarget.value as LogDetail } })
            }
          >
            <option value="minimal">{copy.loggingDetailMinimal}</option>
            <option value="standard">{copy.loggingDetailStandard}</option>
            <option value="forensic">{copy.loggingDetailForensic}</option>
          </select>
        </Field>
        <Limit
          label={copy.loggingSize}
          description={help.loggingSize}
          min={0}
          max={1024}
          disabled={logging.event_log !== "file"}
          notice={
            logging.event_log === "file" ? (
              <small class="setting-caption" role="status">
                {logging.max_file_size_mb === 0
                  ? copy.loggingBudgetUnlimited
                  : copy.loggingBudgetCap
                      .replace("{files}", String((logging.max_files || 5) + 1))
                      .replace(
                        "{total}",
                        String((logging.max_file_size_mb || 0) * ((logging.max_files || 5) + 1)),
                      )}
              </small>
            ) : undefined
          }
          value={logging.max_file_size_mb}
          onChange={(max_file_size_mb) => update({ logging: { ...logging, max_file_size_mb } })}
        />
        <Limit
          label={copy.loggingMaxFiles}
          description={help.loggingMaxFiles}
          min={1}
          max={30}
          disabled={logging.event_log !== "file" || logging.max_file_size_mb === 0}
          value={logging.max_files}
          onChange={(max_files) => update({ logging: { ...logging, max_files } })}
        />
        <SwitchToggle
          checked={logging.compress_rotated}
          disabled={logging.event_log !== "file" || logging.max_file_size_mb === 0}
          label={copy.loggingCompress}
          description={help.loggingCompress}
          onChange={(compress_rotated) => update({ logging: { ...logging, compress_rotated } })}
        />
        <SwitchToggle
          checked={logging.redact_sensitive_query}
          disabled={logging.event_log === "off"}
          label={copy.loggingRedactQuery}
          description={help.loggingRedactQuery}
          onChange={(redact_sensitive_query) => update({ logging: { ...logging, redact_sensitive_query } })}
        />
        <SwitchToggle
          checked={logging.propagate_request_id}
          label={copy.loggingPropagateReqId}
          description={help.loggingPropagateReqId}
          onChange={(propagate_request_id) => update({ logging: { ...logging, propagate_request_id } })}
        />
        <SwitchToggle
          checked={logging.exclude_health_checks}
          disabled={logging.event_log === "off"}
          label={copy.loggingExcludeHealth}
          description={help.loggingExcludeHealth}
          onChange={(exclude_health_checks) => update({ logging: { ...logging, exclude_health_checks } })}
        />
        <SwitchToggle
          checked={logging.exclude_static_assets}
          disabled={logging.event_log === "off" || logging.scope !== "all"}
          label={copy.loggingExcludeStatic}
          description={help.loggingExcludeStatic}
          onChange={(exclude_static_assets) => update({ logging: { ...logging, exclude_static_assets } })}
        />
        <Field
          label={copy.loggingExcludePaths}
          description={help.loggingExcludePaths}
          error={
            parseLogExcludePathsInput(draft.loggingExcludePathsInput ?? "")
              ? undefined
              : ui.badPattern
          }
        >
          <textarea
            rows={3}
            placeholder={copy.loggingExcludePathsPlaceholder}
            disabled={logging.event_log === "off"}
            value={draft.loggingExcludePathsInput ?? ""}
            onInput={(event) => update({ loggingExcludePathsInput: event.currentTarget.value })}
          />
        </Field>
        <div class="between">
          <small>{copy.loggingPath} <code>{activeLogging.file}</code></small>
          {droppedEvents !== undefined && (
            <span class={droppedEvents ? "badge badge-warn" : "badge"}>
              {copy.loggingDropped} · {droppedEvents}
            </span>
          )}
        </div>
      </Group>
      <Group icon="ban" title={ui.ipRules}>
        <p>{ui.listHint}</p>
        <Field label={copy.allowIpsLabel} description={help.allowIps} error={errorFor("allowIps")}>
          <textarea
            rows={3}
            placeholder={copy.ipListPlaceholder}
            value={draft.allowIpsInput}
            onInput={(event) => update({ allowIpsInput: event.currentTarget.value })}
          />
        </Field>
        <Field label={copy.denyIpsLabel} description={help.denyIps} error={errorFor("denyIps")}>
          <textarea
            rows={3}
            placeholder={copy.ipListPlaceholder}
            value={draft.denyIpsInput}
            onInput={(event) => update({ denyIpsInput: event.currentTarget.value })}
          />
        </Field>
      </Group>
      <Group icon="mail" title={copy.challengeFooterTitle}>
        <Field label={copy.contactEmailLabel} description={help.contactEmail} error={errorFor("contactEmail")}>
          <input
            type="email"
            placeholder={copy.contactEmailPlaceholder}
            value={draft.contactEmail}
            onInput={(event) => update({ contactEmail: event.currentTarget.value })}
          />
        </Field>
        <Field label={copy.legalUrlLabel} description={help.legalUrl} error={errorFor("legalUrl")}>
          <input
            placeholder={copy.legalUrlPlaceholder}
            value={draft.legalUrl}
            onInput={(event) => update({ legalUrl: event.currentTarget.value })}
          />
        </Field>
        <Field label={copy.legalLabelLabel} description={help.legalLabel}>
          <input
            placeholder={copy.legalLabelPlaceholder}
            value={draft.legalLabel}
            onInput={(event) => update({ legalLabel: event.currentTarget.value })}
          />
        </Field>
      </Group>
      <Group
        icon="pulse"
        title={
          <>
            {copy.gearboxTitle}
            <span class="badge badge-warn">{messages.gearbox.experimentalBadge}</span>
          </>
        }
      >
        <SwitchToggle
          checked={gearbox.enabled}
          label={copy.gearboxEnabledLabel}
          description={help.gearboxEnabled}
          onChange={(enabled) => update({ gearbox: { ...gearbox, enabled } })}
        />
        <Field
          label={copy.gearboxSensitivityLabel}
          description={help.gearboxSensitivity}
          notice={<small class="setting-caption" role="status">{messages.help.thresholds[gearbox.sensitivity]}</small>}
        >
          <select
            value={gearbox.sensitivity}
            disabled={!gearbox.enabled}
            onChange={(event) =>
              update({ gearbox: { ...gearbox, sensitivity: event.currentTarget.value as GearboxSensitivity } })
            }
          >
            <option value="relaxed">{copy.sensitivityRelaxed}</option>
            <option value="balanced">{copy.sensitivityBalanced}</option>
            <option value="strict">{copy.sensitivityStrict}</option>
          </select>
        </Field>
      </Group>
    </section>
  );
}
