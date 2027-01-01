import type {
  AdminConfigPatch,
  AdminConfigResponse,
  AlertsPolicyPatch,
  BotsConfig,
  EmailAlertPolicyPatch,
  ProtectionMode,
  RouteRule,
  SiteRule,
  TlsPolicyPatch,
} from "../api/client";
import {
  MAX_CUSTOM_ALERT_RULES,
  hasCustomAlertRuleIssue,
  normalizeCustomAlertRule,
  validateCustomAlertRule,
} from "./alerts-helpers";
import { canonicalizeCountryList } from "./country-helpers";
import {
  type AdvancedPolicyDraft,
  canonicalizeRouteHostScope,
  createAdvancedPolicyDraft,
  deduceEligibleSiteAcmeDomains,
  isValidAlertThresholds,
  isValidBypassToken,
  isValidLogMaxFiles,
  isValidLogSize,
  normalizeLoggingPatch,
  normalizeSiteRule,
  parseAsnCsvInput,
  parseLogExcludePathsInput,
  splitIpCsvInput,
} from "./policy-helpers";
import {
  isLocalOrPrivateSmtpHost,
  isValidAlertSecret,
  isValidSmtpPassword,
  splitAcmeDomainsInput,
  splitDomainCsvInput,
  splitEmailCsvInput,
  validateAcmeDomainsInput,
  validateAlertEmailRecipientsInput,
  validateAlertSenderEmailInput,
  validateAlertWebhookUrlInput,
  validateContactEmailInput,
  validateCookieDomainInput,
  validateDomainListInput,
  validateHttpRedirectBindInput,
  validateIpCidrListInput,
  validateLegalUrlInput,
  validateRealIpHeaderInput,
  validateSmtpHostInput,
} from "./field-validators";

export interface PolicyDraft {
  mode: ProtectionMode;
  upstreamTarget?: string;
  sites?: readonly SiteRule[];
  routes: readonly RouteRule[];
  bots: BotsConfig;
  advanced: AdvancedPolicyDraft;
}

export function createDraft(config: AdminConfigResponse): PolicyDraft {
  return {
    mode: config.security.protection_mode,
    upstreamTarget: config.upstream_target ?? "",
    sites: (config.sites ?? []).map(normalizeSiteRule),
    routes: config.routes,
    bots: config.bots,
    advanced: createAdvancedPolicyDraft(config),
  };
}

export function advancedInputErrors(
  config: AdminConfigResponse,
  draft: AdvancedPolicyDraft,
  sites: readonly SiteRule[] = config.sites ?? [],
) {
  // An existing gateway may allow wider deny ranges. Only validate fields being edited.
  const saved = createAdvancedPolicyDraft(config);
  const nonTargetAction = draft.nonTargetAction ?? "none";
  const targetCountries = canonicalizeCountryList(draft.targetCountries);
  const hasCert = Boolean(draft.tlsCertFile.trim());
  const hasKey = Boolean(draft.tlsKeyFile.trim());
  const explicitAcmeDomains = splitAcmeDomainsInput(draft.tlsAcmeDomainsInput);
  const deducedSites = deduceEligibleSiteAcmeDomains(sites);
  const acmeDomainsSyntaxError =
    draft.tlsAcmeDomainsInput !== saved.tlsAcmeDomainsInput
      ? validateAcmeDomainsInput(draft.tlsAcmeDomainsInput)
      : null;
  const acmeDomainsMissingError =
    draft.tlsAcmeEnabled &&
    explicitAcmeDomains.length === 0 &&
    deducedSites.eligible.length === 0 &&
    !(hasCert && hasKey)
      ? ("acmeDomainsRequired" as const)
      : null;
  const webhookRequired =
    draft.alertsEnabled && !draft.alertsEmailEnabled;
  const alertUrlNeedsCheck =
    webhookRequired ||
    Boolean(draft.alertsWebhookUrl.trim()) ||
    draft.alertsWebhookUrl !== saved.alertsWebhookUrl ||
    draft.alertsFormat !== saved.alertsFormat;
  const webhookChannelError =
    webhookRequired && !draft.alertsWebhookEnabled
      ? ("alertChannelRequired" as const)
      : null;
  const alertWebhookUrlError =
    webhookChannelError ??
    (alertUrlNeedsCheck
      ? validateAlertWebhookUrlInput(
          draft.alertsWebhookUrl,
          draft.alertsFormat,
          webhookRequired,
        )
      : null);
  const alertSecretError =
    draft.alertsSecretMode === "set" && !isValidAlertSecret(draft.alertsSecretInput.trim())
      ? ("alertSecret" as const)
      : null;

  const smtpHostNeedsCheck =
    draft.alertsEmailEnabled || draft.alertsSmtpHost !== saved.alertsSmtpHost;
  const alertSmtpHostError = smtpHostNeedsCheck
    ? validateSmtpHostInput(draft.alertsSmtpHost, draft.alertsEmailEnabled)
    : null;
  const alertSmtpPortError =
    !Number.isInteger(draft.alertsSmtpPort) ||
    draft.alertsSmtpPort < 1 ||
    draft.alertsSmtpPort > 65535
      ? ("alertSmtpPort" as const)
      : null;
  const hasEffectiveSmtpPassword =
    draft.alertsSmtpPasswordMode === "set" ||
    (draft.alertsSmtpPasswordMode === "unchanged" &&
      Boolean(config.alerts?.email?.password_configured));
  const alertSmtpPasswordError =
    draft.alertsSmtpPasswordMode === "set" &&
    !isValidSmtpPassword(draft.alertsSmtpPasswordInput)
      ? ("alertSmtpPassword" as const)
      : draft.alertsSmtpTls === "none" &&
          hasEffectiveSmtpPassword &&
          Boolean(draft.alertsSmtpHost.trim()) &&
          !isLocalOrPrivateSmtpHost(draft.alertsSmtpHost)
        ? ("alertSmtpPlainAuth" as const)
        : null;
  const alertEmailFromError =
    draft.alertsEmailEnabled || draft.alertsEmailFrom !== saved.alertsEmailFrom
      ? validateAlertSenderEmailInput(
          draft.alertsEmailFrom,
          draft.alertsSmtpUsername,
          draft.alertsEmailEnabled,
        )
      : null;
  const alertEmailToError =
    draft.alertsEmailEnabled || draft.alertsEmailToInput !== saved.alertsEmailToInput
      ? validateAlertEmailRecipientsInput(draft.alertsEmailToInput, draft.alertsEmailEnabled)
      : null;

  const hasActiveWebhook =
    draft.alertsWebhookEnabled && Boolean(draft.alertsWebhookUrl.trim());
  const hasActiveEmail = draft.alertsEmailEnabled;
  const alertCustomRulesError =
    draft.alertsRules.length > MAX_CUSTOM_ALERT_RULES ||
    draft.alertsRules.some((rule) =>
      hasCustomAlertRuleIssue(
        validateCustomAlertRule(rule, {
          alertsEnabled: draft.alertsEnabled,
          hasActiveWebhook,
          hasActiveEmail,
        }),
      ),
    )
      ? ("alertCustomRule" as const)
      : null;
  return {
    trustedProxies:
      draft.trustedProxiesInput !== saved.trustedProxiesInput
        ? validateIpCidrListInput(draft.trustedProxiesInput, "trusted")
        : null,
    realIpHeader:
      draft.realIpHeader !== saved.realIpHeader
        ? validateRealIpHeaderInput(draft.realIpHeader)
        : null,
    acmeDomains: acmeDomainsSyntaxError ?? acmeDomainsMissingError,
    acmeEmail:
      draft.tlsAcmeEmail !== saved.tlsAcmeEmail
        ? validateContactEmailInput(draft.tlsAcmeEmail.trim())
        : null,
    httpRedirectBind:
      draft.tlsHttpRedirectBind !== saved.tlsHttpRedirectBind
        ? validateHttpRedirectBindInput(draft.tlsHttpRedirectBind)
        : null,
    tlsFilePair: hasCert !== hasKey ? ("tlsFilePair" as const) : null,
    alertWebhookUrl: alertWebhookUrlError,
    alertSecret: alertSecretError,
    alertSmtpHost: alertSmtpHostError,
    alertSmtpPort: alertSmtpPortError,
    alertSmtpPassword: alertSmtpPasswordError,
    alertEmailFrom: alertEmailFromError,
    alertEmailTo: alertEmailToError,
    alertCustomRules: alertCustomRulesError,
    cookieDomain: draft.cookieDomain !== saved.cookieDomain ? validateCookieDomainInput(draft.cookieDomain) : null,
    apiSigDomains:
      draft.apiSigDomainsInput !== saved.apiSigDomainsInput
        ? validateDomainListInput(draft.apiSigDomainsInput)
        : null,
    contactEmail: draft.contactEmail !== saved.contactEmail ? validateContactEmailInput(draft.contactEmail) : null,
    legalUrl: draft.legalUrl !== saved.legalUrl ? validateLegalUrlInput(draft.legalUrl) : null,
    allowIps: draft.allowIpsInput !== saved.allowIpsInput ? validateIpCidrListInput(draft.allowIpsInput, "allow") : null,
    denyIps: draft.denyIpsInput !== saved.denyIpsInput ? validateIpCidrListInput(draft.denyIpsInput, "deny") : null,
    targetCountries: nonTargetAction !== "none" && targetCountries.length === 0 ? ("targetCountriesRequired" as const) : null,
  } as const;
}

export type AdvancedInputErrors = ReturnType<typeof advancedInputErrors>;

function toPatch(
  config: AdminConfigResponse,
  { mode, upstreamTarget, sites, routes, bots, advanced }: PolicyDraft,
): AdminConfigPatch | null {
  const escalate = parseAsnCsvInput(advanced.escalateAsnsInput);
  const deny = parseAsnCsvInput(advanced.denyAsnsInput);
  const normalizedLogging = normalizeLoggingPatch(advanced.logging);
  const savedAdvanced = createAdvancedPolicyDraft(config);
  const rawExcludeInput = advanced.loggingExcludePathsInput ?? "";
  const excludePaths =
    rawExcludeInput === savedAdvanced.loggingExcludePathsInput
      ? normalizeLoggingPatch(config.logging).exclude_paths
      : parseLogExcludePathsInput(rawExcludeInput);
  const nonTargetAction = advanced.nonTargetAction ?? "none";
  const targetCountries = canonicalizeCountryList(advanced.targetCountries);
  const escalateCountries = canonicalizeCountryList(advanced.escalateCountries);
  const denyCountries = canonicalizeCountryList(advanced.denyCountries);
  if (
    !escalate ||
    !deny ||
    !excludePaths ||
    !isValidLogSize(normalizedLogging.max_file_size_mb) ||
    !isValidLogMaxFiles(normalizedLogging.max_files) ||
    !isValidAlertThresholds(advanced) ||
    (nonTargetAction !== "none" && targetCountries.length === 0)
  ) {
    return null;
  }

  let alertSecret: string | undefined;
  if (advanced.alertsSecretMode === "set") {
    alertSecret = advanced.alertsSecretInput.trim();
    if (!isValidAlertSecret(alertSecret)) return null;
  } else if (advanced.alertsSecretMode === "clear" && config.alerts?.secret_configured) {
    alertSecret = "";
  }

  let smtpPassword: string | undefined;
  if (advanced.alertsSmtpPasswordMode === "set") {
    smtpPassword = advanced.alertsSmtpPasswordInput.trim();
    if (!isValidSmtpPassword(smtpPassword)) return null;
  } else if (
    advanced.alertsSmtpPasswordMode === "clear" &&
    config.alerts?.email?.password_configured
  ) {
    smtpPassword = "";
  }

  const emailTo = splitEmailCsvInput(advanced.alertsEmailToInput);
  const savedEmailTo = splitEmailCsvInput(savedAdvanced.alertsEmailToInput);
  const emailPatch: EmailAlertPolicyPatch = {
    ...(advanced.alertsEmailEnabled !== savedAdvanced.alertsEmailEnabled && {
      enabled: advanced.alertsEmailEnabled,
    }),
    ...(advanced.alertsSmtpHost.trim() !== savedAdvanced.alertsSmtpHost.trim() && {
      smtp_host: advanced.alertsSmtpHost.trim(),
    }),
    ...(advanced.alertsSmtpPort !== savedAdvanced.alertsSmtpPort && {
      smtp_port: advanced.alertsSmtpPort,
    }),
    ...(advanced.alertsSmtpTls !== savedAdvanced.alertsSmtpTls && {
      tls: advanced.alertsSmtpTls,
    }),
    ...(advanced.alertsSmtpUsername.trim() !== savedAdvanced.alertsSmtpUsername.trim() && {
      username: advanced.alertsSmtpUsername.trim(),
    }),
    ...(smtpPassword !== undefined && { password: smtpPassword }),
    ...(advanced.alertsEmailFrom.trim() !== savedAdvanced.alertsEmailFrom.trim() && {
      from: advanced.alertsEmailFrom.trim(),
    }),
    ...(advanced.alertsEmailFromName.trim() !== savedAdvanced.alertsEmailFromName.trim() && {
      from_name: advanced.alertsEmailFromName.trim(),
    }),
    ...(JSON.stringify(emailTo) !== JSON.stringify(savedEmailTo) && {
      to: emailTo,
    }),
  };

  const normalizedRules = advanced.alertsRules.map(normalizeCustomAlertRule);
  const savedNormalizedRules = savedAdvanced.alertsRules.map(normalizeCustomAlertRule);

  const alertsPatch: AlertsPolicyPatch = {
    ...(advanced.alertsEnabled !== savedAdvanced.alertsEnabled && {
      enabled: advanced.alertsEnabled,
    }),
    ...(advanced.alertsWebhookEnabled !== savedAdvanced.alertsWebhookEnabled && {
      webhook_enabled: advanced.alertsWebhookEnabled,
    }),
    ...(advanced.alertsWebhookUrl.trim() !== savedAdvanced.alertsWebhookUrl.trim() && {
      webhook_url: advanced.alertsWebhookUrl.trim(),
    }),
    ...(alertSecret !== undefined && { secret: alertSecret }),
    ...(advanced.alertsFormat !== savedAdvanced.alertsFormat && {
      format: advanced.alertsFormat,
    }),
    ...(advanced.alertsLocale !== savedAdvanced.alertsLocale && {
      locale: advanced.alertsLocale,
    }),
    ...(advanced.alertsCooldownSecs !== savedAdvanced.alertsCooldownSecs && {
      cooldown_secs: advanced.alertsCooldownSecs,
    }),
    ...(advanced.alertsOrigin5xxPerMin !== savedAdvanced.alertsOrigin5xxPerMin && {
      origin_5xx_per_min: advanced.alertsOrigin5xxPerMin,
    }),
    ...(advanced.alertsBlocked403PerMin !== savedAdvanced.alertsBlocked403PerMin && {
      blocked_403_per_min: advanced.alertsBlocked403PerMin,
    }),
    ...(advanced.alertsApiAbusePerMin !== savedAdvanced.alertsApiAbusePerMin && {
      api_abuse_per_min: advanced.alertsApiAbusePerMin,
    }),
    ...(advanced.alertsAdminLoginFailedPerMin !== savedAdvanced.alertsAdminLoginFailedPerMin && {
      admin_login_failed_per_min: advanced.alertsAdminLoginFailedPerMin,
    }),
    ...(advanced.alertsBlockSpikePerMin !== savedAdvanced.alertsBlockSpikePerMin && {
      block_spike_per_min: advanced.alertsBlockSpikePerMin,
    }),
    ...(advanced.alertsCertExpiryDays !== savedAdvanced.alertsCertExpiryDays && {
      cert_expiry_days: advanced.alertsCertExpiryDays,
    }),
    ...(advanced.alertsNotifyResolved !== savedAdvanced.alertsNotifyResolved && {
      notify_resolved: advanced.alertsNotifyResolved,
    }),
    ...(Object.keys(emailPatch).length > 0 && { email: emailPatch }),
    ...(JSON.stringify(normalizedRules) !== JSON.stringify(savedNormalizedRules) && {
      rules: normalizedRules,
    }),
  };

  let bypassToken: string | undefined;
  if (advanced.bypassTokenMode === "set") {
    bypassToken = advanced.bypassTokenInput.trim();
    if (!isValidBypassToken(bypassToken)) return null;
  } else if (advanced.bypassTokenMode === "clear" && config.security.bypass_token_configured) {
    bypassToken = "";
  }

  const tlsDomains = splitAcmeDomainsInput(advanced.tlsAcmeDomainsInput);
  const savedTlsDomains = splitAcmeDomainsInput(savedAdvanced.tlsAcmeDomainsInput);
  const tlsPatch: TlsPolicyPatch = {
    ...(advanced.tlsAcmeEnabled !== savedAdvanced.tlsAcmeEnabled && {
      acme_enabled: advanced.tlsAcmeEnabled,
    }),
    ...(JSON.stringify(tlsDomains) !== JSON.stringify(savedTlsDomains) && {
      acme_domains: tlsDomains,
    }),
    ...(advanced.tlsAcmeEmail.trim() !== savedAdvanced.tlsAcmeEmail.trim() && {
      acme_email: advanced.tlsAcmeEmail.trim(),
    }),
    ...(advanced.tlsHttpRedirectBind.trim() !== savedAdvanced.tlsHttpRedirectBind.trim() && {
      http_redirect_bind: advanced.tlsHttpRedirectBind.trim(),
    }),
    ...(advanced.tlsCertFile.trim() !== savedAdvanced.tlsCertFile.trim() && {
      cert_file: advanced.tlsCertFile.trim(),
    }),
    ...(advanced.tlsKeyFile.trim() !== savedAdvanced.tlsKeyFile.trim() && {
      key_file: advanced.tlsKeyFile.trim(),
    }),
  };

  return {
    ...(bypassToken !== undefined && { bypass_token: bypassToken }),
    ...(Object.keys(tlsPatch).length > 0 && { tls: tlsPatch }),
    ...(Object.keys(alertsPatch).length > 0 && { alerts: alertsPatch }),
    upstream_target: (upstreamTarget ?? config.upstream_target ?? "").trim(),
    sites: (sites ?? config.sites ?? []).map(normalizeSiteRule),
    logging: {
      ...normalizedLogging,
      exclude_paths: excludePaths,
    },
    protection_mode: mode,
    expose_identity_headers: advanced.exposeIdentityHeaders,
    trusted_proxies: splitIpCsvInput(advanced.trustedProxiesInput),
    trust_cloudflare_ips: advanced.trustCloudflareIps,
    real_ip_header: advanced.realIpHeader.trim(),
    cookie_ttl_secs: advanced.cookieTtl,
    cookie_domain: advanced.cookieDomain.trim(),
    auto_inject_sdk: advanced.autoInjectSdk,
    api_sig_domains: splitDomainCsvInput(advanced.apiSigDomainsInput),
    strict_ip_binding: advanced.strictIp,
    exempt_static_assets: advanced.exemptStaticAssets,
    verify_rate_limit_per_min: advanced.verifyRpm,
    allow_ips: splitIpCsvInput(advanced.allowIpsInput),
    deny_ips: splitIpCsvInput(advanced.denyIpsInput),
    challenge: {
      contact_email: advanced.contactEmail.trim(),
      legal_url: advanced.legalUrl.trim(),
      legal_label: advanced.legalLabel.trim(),
    },
    bots: bots
      ? {
          ...bots,
          emit_content_signals: Boolean(bots.emit_content_signals),
        }
      : bots,
    geoip: {
      escalate_datacenter_asn: advanced.escalateDatacenterAsn,
      escalate_asns: escalate,
      deny_asns: deny,
      ...(JSON.stringify(targetCountries) !== JSON.stringify(savedAdvanced.targetCountries) && {
        target_countries: targetCountries,
      }),
      ...(nonTargetAction !== savedAdvanced.nonTargetAction && {
        non_target_action: nonTargetAction,
      }),
      ...(JSON.stringify(escalateCountries) !== JSON.stringify(savedAdvanced.escalateCountries) && {
        escalate_countries: escalateCountries,
      }),
      ...(JSON.stringify(denyCountries) !== JSON.stringify(savedAdvanced.denyCountries) && {
        deny_countries: denyCountries,
      }),
    },
    gearbox: advanced.gearbox,
    routes: routes.map((rule) => {
      const cleanHost = canonicalizeRouteHostScope(rule.host) ?? rule.host?.trim().toLowerCase();
      return {
        ...(cleanHost ? { host: cleanHost } : {}),
        pattern: rule.pattern.trim(),
        level: rule.level,
        session_rpm: rule.session_rpm ?? null,
        require_dynamic_sig: rule.require_dynamic_sig ?? false,
      };
    }),
  };
}

/** Compare the actual payloads so reverting an edit also removes it from the write. */
export function changedPolicy(
  config: AdminConfigResponse,
  draft: PolicyDraft,
  errors = advancedInputErrors(config, draft.advanced, draft.sites),
): AdminConfigPatch | null {
  if (Object.values(errors).some(Boolean)) return null;
  const baseline = toPatch(config, createDraft(config));
  const edited = toPatch(config, draft);
  if (!baseline || !edited) return null;
  return Object.fromEntries(
    Object.entries(edited).filter(
      ([field, value]) => JSON.stringify(baseline[field as keyof AdminConfigPatch]) !== JSON.stringify(value),
    ),
  );
}
