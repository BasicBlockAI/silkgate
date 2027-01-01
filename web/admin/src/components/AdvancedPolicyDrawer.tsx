import {
  type AdminConfigResponse,
  type BotsConfig,
  type GearboxSensitivity,
  type SiteRule,
} from "../api/client";
import type { AdvancedInputErrors } from "../utils/draft";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  type AdvancedPolicyDraft,
  countAdvancedCustomizations,
  evaluateVerifyRpmNotice,
  formatDurationHint,
  parseAsnCsvInput,
} from "../utils/policy-helpers";
import { AlertsPolicySection } from "./AlertsPolicySection";
import { BypassTokenField } from "./BypassTokenField";
import { CdnProxySection } from "./CdnProxySection";
import { Icon } from "./Controls";
import { LoggingPolicySection } from "./LoggingPolicySection";
import { Field, Group, Limit } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";
import { TlsAcmeSection } from "./TlsAcmeSection";

interface AdvancedProps {
  token?: string;
  dirty?: boolean;
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  sites?: readonly SiteRule[];
  droppedEvents?: number;
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  bots: BotsConfig;
  retryingAcme?: boolean;
  onRetryAcme?: () => void;
  expired?: () => void;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
  updateBots: (bots: BotsConfig) => void;
}

export function AdvancedPolicyDrawer(props: AdvancedProps) {
  const { messages, config, droppedEvents, draft, bots, update, updateBots } = props;
  const { policyEditor: copy, ui } = messages;
  const help = messages.help.advanced;
  const notice = evaluateVerifyRpmNotice(draft.verifyRpm);
  const { gearbox } = draft;
  const bypassTokenConfigured = Boolean(config.security.bypass_token_configured);
  const alertsSecretConfigured = Boolean(config.alerts?.secret_configured);
  const alertsSmtpPasswordConfigured = Boolean(
    config.alerts?.email?.password_configured,
  );
  const custom = countAdvancedCustomizations({
    ...draft,
    bypassTokenConfigured,
    alertsSecretConfigured,
    alertsSmtpPasswordConfigured,
  });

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
        <SwitchToggle
          checked={draft.autoInjectSdk}
          label={copy.routesSdkAutoInjectLabel}
          description={copy.routesSdkAutoInjectDesc}
          onChange={(autoInjectSdk) => update({ autoInjectSdk })}
        />
        <Field label={copy.apiSigDomainsLabel} description={help.apiSigDomains} error={errorFor("apiSigDomains")}>
          <input
            placeholder={copy.apiSigDomainsPlaceholder}
            value={draft.apiSigDomainsInput}
            onInput={(event) => update({ apiSigDomainsInput: event.currentTarget.value })}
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
      <LoggingPolicySection
        messages={messages}
        config={config}
        droppedEvents={droppedEvents}
        draft={draft}
        update={update}
      />
      <AlertsPolicySection
        token={props.token}
        dirty={props.dirty}
        messages={messages}
        config={config}
        sites={props.sites ?? config.sites ?? []}
        draft={draft}
        errors={props.errors}
        expired={props.expired}
        update={update}
      />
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
      <CdnProxySection
        messages={messages}
        config={config}
        draft={draft}
        errors={props.errors}
        update={update}
      />
      <TlsAcmeSection
        messages={messages}
        config={config}
        sites={props.sites ?? config.sites ?? []}
        draft={draft}
        errors={props.errors}
        retryingAcme={props.retryingAcme}
        onRetryAcme={props.onRetryAcme}
        update={update}
      />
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
