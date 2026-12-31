import type {
  AdminConfigPatch,
  AdminConfigResponse,
  BotsConfig,
  ProtectionMode,
  RouteRule,
  SiteRule,
} from "../api/client";
import { canonicalizeCountryList } from "./country-helpers";
import {
  type AdvancedPolicyDraft,
  canonicalizeRouteHostScope,
  createAdvancedPolicyDraft,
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
  splitDomainCsvInput,
  validateContactEmailInput,
  validateCookieDomainInput,
  validateDomainListInput,
  validateIpCidrListInput,
  validateLegalUrlInput,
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

export function advancedInputErrors(config: AdminConfigResponse, draft: AdvancedPolicyDraft) {
  // An existing gateway may allow wider deny ranges. Only validate fields being edited.
  const saved = createAdvancedPolicyDraft(config);
  const nonTargetAction = draft.nonTargetAction ?? "none";
  const targetCountries = canonicalizeCountryList(draft.targetCountries);
  return {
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
    (nonTargetAction !== "none" && targetCountries.length === 0)
  ) {
    return null;
  }

  let bypassToken: string | undefined;
  if (advanced.bypassTokenMode === "set") {
    bypassToken = advanced.bypassTokenInput.trim();
    if (!isValidBypassToken(bypassToken)) return null;
  } else if (advanced.bypassTokenMode === "clear" && config.security.bypass_token_configured) {
    bypassToken = "";
  }

  return {
    ...(bypassToken !== undefined && { bypass_token: bypassToken }),
    upstream_target: (upstreamTarget ?? config.upstream_target ?? "").trim(),
    sites: (sites ?? config.sites ?? []).map(normalizeSiteRule),
    logging: {
      ...normalizedLogging,
      exclude_paths: excludePaths,
    },
    protection_mode: mode,
    expose_identity_headers: advanced.exposeIdentityHeaders,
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
  errors = advancedInputErrors(config, draft.advanced),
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
