import type { AdminConfigResponse } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import type { AdvancedInputErrors } from "../utils/draft";
import {
  type AdvancedPolicyDraft,
  type CdnPresetId,
  appendTrustedProxyEntry,
  applyCdnPreset,
  detectActiveCdnPreset,
  splitIpCsvInput,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";
import { Field, Group } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";

interface CdnProxySectionProps {
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

export function CdnProxySection({
  messages,
  config,
  draft,
  errors,
  update,
}: CdnProxySectionProps) {
  const { policyEditor: copy } = messages;
  const help = messages.help.advanced;
  const activePreset = detectActiveCdnPreset(draft.trustCloudflareIps, draft.realIpHeader);

  const detectedProxyIp =
    config.diagnostics?.untrusted_private_proxy_ip ||
    (config.diagnostics?.untrusted_cdn_suspected
      ? config.diagnostics.untrusted_cdn_sample_ip
      : null);
  const currentEntries = splitIpCsvInput(draft.trustedProxiesInput);
  const canQuickTrustDetected = Boolean(
    detectedProxyIp &&
      !currentEntries.includes(detectedProxyIp) &&
      !currentEntries.includes(`${detectedProxyIp}/32`) &&
      !currentEntries.includes(`${detectedProxyIp}/128`),
  );

  const presets: readonly { readonly id: CdnPresetId; readonly label: string }[] = [
    { id: "cloudflare", label: copy.cdnPresetCloudflare },
    { id: "aliyun_cdn", label: copy.cdnPresetAliyun },
    { id: "tencent_eo", label: copy.cdnPresetTencent },
    { id: "standard_xff", label: copy.cdnPresetStandard },
  ];

  const summaryBadge = draft.trustCloudflareIps
    ? copy.cdnPresetCloudflare
    : draft.realIpHeader.trim()
      ? draft.realIpHeader.trim()
      : undefined;

  return (
    <Group
      id="cdn-proxy-settings"
      icon="globe"
      title={copy.cdnProxyTitle}
      summary={summaryBadge ? <span class="badge badge-accent">{summaryBadge}</span> : undefined}
    >
      <div class="notice ok" role="note">
        {copy.cdnReassuranceNotice}
      </div>
      <div class="country-presets" role="group" aria-label={copy.cdnPresetsLabel}>
        <small>{copy.cdnPresetsLabel}</small>
        {presets.map((preset) => (
          <button
            key={preset.id}
            type="button"
            class="btn small"
            aria-pressed={activePreset === preset.id}
            onClick={() => update(applyCdnPreset(preset.id))}
          >
            {preset.label}
          </button>
        ))}
      </div>
      <SwitchToggle
        checked={draft.trustCloudflareIps}
        label={copy.trustCloudflareIpsLabel}
        description={help.trustCloudflareIps}
        onChange={(trustCloudflareIps) => update({ trustCloudflareIps })}
      />
      <Field
        label={copy.realIpHeaderLabel}
        description={help.realIpHeader}
        error={errors.realIpHeader ? messages.errors[errors.realIpHeader] : undefined}
      >
        <input
          class="mono"
          placeholder={copy.realIpHeaderPlaceholder}
          value={draft.realIpHeader}
          spellcheck={false}
          onInput={(event) => update({ realIpHeader: event.currentTarget.value })}
        />
      </Field>
      <Field
        label={copy.trustedProxiesLabel}
        description={help.trustedProxies}
        error={errors.trustedProxies ? messages.errors[errors.trustedProxies] : undefined}
        notice={
          canQuickTrustDetected && detectedProxyIp ? (
            <div class="field-actions">
              <button
                type="button"
                class="btn small"
                onClick={() =>
                  update({
                    trustedProxiesInput: appendTrustedProxyEntry(
                      draft.trustedProxiesInput,
                      detectedProxyIp,
                    ),
                  })
                }
              >
                <Icon name="plus" size={14} />
                {copy.trustDetectedProxyButton.replace("{ip}", detectedProxyIp)}
              </button>
            </div>
          ) : undefined
        }
      >
        <textarea
          rows={3}
          class="mono"
          placeholder={copy.trustedProxiesPlaceholder}
          value={draft.trustedProxiesInput}
          spellcheck={false}
          onInput={(event) => update({ trustedProxiesInput: event.currentTarget.value })}
        />
      </Field>
    </Group>
  );
}
