import type { AcmeDomainStatusView, AdminConfigResponse, SiteRule } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import type { AdvancedInputErrors } from "../utils/draft";
import {
  type AdvancedPolicyDraft,
  deduceEligibleSiteAcmeDomains,
} from "../utils/policy-helpers";
import { Icon } from "./Controls";
import { Field, Group } from "./SettingsFields";
import { SwitchToggle } from "./SwitchToggle";

interface TlsAcmeSectionProps {
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  sites: readonly SiteRule[];
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  retryingAcme?: boolean;
  onRetryAcme?: () => void;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

function formatAcmeBadge(
  row: AcmeDomainStatusView,
  copy: AdminLocaleMessages["policyEditor"],
): { readonly tone: "ok" | "accent" | "warn"; readonly label: string } {
  const nowSecs = Math.floor(Date.now() / 1000);
  switch (row.state) {
    case "valid": {
      const daysLeft =
        row.expires_at_unix > nowSecs
          ? Math.max(0, Math.floor((row.expires_at_unix - nowSecs) / 86400))
          : 0;
      return {
        tone: "ok",
        label: copy.acmeStateValid.replace("{days}", String(daysLeft)),
      };
    }
    case "issuing":
      return { tone: "accent", label: copy.acmeStateIssuing };
    case "retry_scheduled":
      return { tone: "warn", label: copy.acmeStateRetry };
    case "pending":
      return { tone: "accent", label: copy.acmeStatePending };
  }
}

export function TlsAcmeSection({
  messages,
  config,
  sites,
  draft,
  errors,
  retryingAcme = false,
  onRetryAcme,
  update,
}: TlsAcmeSectionProps) {
  const { policyEditor: copy } = messages;
  const help = messages.help.advanced;
  const bindLabel = (config.proxy_bind ?? "").trim();
  const isBoundOn443 = bindLabel.endsWith(":443");
  const deduced = deduceEligibleSiteAcmeDomains(sites);
  const acmeStatus = config.acme_status;
  const pairError = errors.tlsFilePair ? messages.errors[errors.tlsFilePair] : undefined;
  const hasAcmeError = Boolean(errors.acmeDomains || errors.acmeEmail || errors.httpRedirectBind);
  const showAcmeFields = draft.tlsAcmeEnabled || hasAcmeError;
  const hasManualTls = Boolean(draft.tlsCertFile.trim() || draft.tlsKeyFile.trim() || pairError);
  const summaryLabel = draft.tlsAcmeEnabled ? "Let's Encrypt" : hasManualTls ? "PEM" : undefined;

  return (
    <Group
      id="tls-acme-settings"
      icon="lock"
      title={copy.tlsSectionTitle}
      summary={summaryLabel ? <span class="badge badge-ok">{summaryLabel}</span> : undefined}
    >
      {Boolean(bindLabel) && !isBoundOn443 && (
        <div class="notice" role="note">
          {copy.tlsNon443Hint.replace("{bind}", bindLabel)}
        </div>
      )}
      <SwitchToggle
        checked={draft.tlsAcmeEnabled}
        label={copy.acmeEnabledLabel}
        description={help.acmeEnabled}
        onChange={(tlsAcmeEnabled) => update({ tlsAcmeEnabled })}
      />

      {showAcmeFields && (
        <>
          {deduced.eligible.length > 0 && (
            <div class="domain-pills" role="status">
              <small>{copy.acmeDeducedSitesLabel}</small>
              {deduced.eligible.map((domain) => (
                <span key={domain} class="badge badge-accent mono">
                  {domain}
                </span>
              ))}
            </div>
          )}
          {draft.tlsAcmeEnabled && deduced.skippedWildcards.length > 0 && (
            <div class="notice warn" role="status">
              {copy.acmeSkippedWildcardsNotice.replace(
                "{hosts}",
                deduced.skippedWildcards.join(", "),
              )}
            </div>
          )}
          <Field
            label={copy.acmeDomainsLabel}
            description={help.acmeDomains}
            error={errors.acmeDomains ? messages.errors[errors.acmeDomains] : undefined}
          >
            <input
              class="mono"
              placeholder={copy.acmeDomainsPlaceholder}
              value={draft.tlsAcmeDomainsInput}
              spellcheck={false}
              onInput={(event) => update({ tlsAcmeDomainsInput: event.currentTarget.value })}
            />
          </Field>
          <Field
            label={copy.acmeEmailLabel}
            description={help.acmeEmail}
            error={errors.acmeEmail ? messages.errors[errors.acmeEmail] : undefined}
          >
            <input
              type="email"
              placeholder={copy.acmeEmailPlaceholder}
              value={draft.tlsAcmeEmail}
              spellcheck={false}
              onInput={(event) => update({ tlsAcmeEmail: event.currentTarget.value })}
            />
          </Field>
          <Field
            label={copy.httpRedirectBindLabel}
            description={help.httpRedirectBind}
            error={errors.httpRedirectBind ? messages.errors[errors.httpRedirectBind] : undefined}
          >
            <input
              class="mono"
              placeholder={copy.httpRedirectBindPlaceholder}
              value={draft.tlsHttpRedirectBind}
              spellcheck={false}
              onInput={(event) => update({ tlsHttpRedirectBind: event.currentTarget.value })}
            />
          </Field>
        </>
      )}

      {acmeStatus && (acmeStatus.enabled || acmeStatus.domains.length > 0) && (
        <div class="acme-status-box" role="status">
          <div class="between">
            <div class="tools">
              <strong>{copy.acmeStatusTitle}</strong>
              {acmeStatus.http_redirect_active && acmeStatus.http_redirect_addr && (
                <span class="badge badge-ok">
                  {copy.acmeRedirectActiveBadge.replace("{addr}", acmeStatus.http_redirect_addr)}
                </span>
              )}
            </div>
            {onRetryAcme && acmeStatus.enabled && (
              <button
                type="button"
                class="btn small"
                disabled={retryingAcme}
                onClick={onRetryAcme}
              >
                <Icon name="refresh" size={14} />
                {retryingAcme ? copy.acmeRetrying : copy.acmeRetryNowButton}
              </button>
            )}
          </div>
          {acmeStatus.domains.length > 0 && (
            <div class="acme-domain-list">
              {acmeStatus.domains.map((item) => {
                const badge = formatAcmeBadge(item, copy);
                return (
                  <div key={item.domain} class="acme-domain-row">
                    <div class="between">
                      <code class="mono">{item.domain}</code>
                      <span class={`badge badge-${badge.tone}`}>{badge.label}</span>
                    </div>
                    {item.last_error && <small class="err">{item.last_error}</small>}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      <details class="sub-disclosure" open={hasManualTls}>
        <summary>
          <span>{copy.tlsManualDisclosureTitle}</span>
          <Icon name="down" size={14} />
        </summary>
        <div class="fields">
          <Field
            label={copy.tlsDefaultCertFileLabel}
            description={help.tlsManualFiles}
            error={pairError && !draft.tlsCertFile.trim() ? pairError : undefined}
          >
            <input
              class="mono"
              placeholder="/etc/silkgate/fullchain.pem"
              value={draft.tlsCertFile}
              spellcheck={false}
              onInput={(event) => update({ tlsCertFile: event.currentTarget.value })}
            />
          </Field>
          <Field
            label={copy.tlsDefaultKeyFileLabel}
            description={help.tlsManualFiles}
            error={pairError && !draft.tlsKeyFile.trim() ? pairError : undefined}
          >
            <input
              class="mono"
              placeholder="/etc/silkgate/privkey.pem"
              value={draft.tlsKeyFile}
              spellcheck={false}
              onInput={(event) => update({ tlsKeyFile: event.currentTarget.value })}
            />
          </Field>
        </div>
      </details>
    </Group>
  );
}
