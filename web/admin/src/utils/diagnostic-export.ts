import { DEFAULT_LOGGING, type AdminConfigResponse, type InterceptRecord } from "../api/client";
import type { InterceptFilterKind } from "./inspector-helpers";
import { resolveEffectiveInterceptAction } from "./intercept-outcome";

function diagnosticText(value: string, entryPath: string | null): string {
  const adminPath = entryPath?.replace(/^\/+|\/+$/g, "");
  const text = adminPath ? value.replaceAll(adminPath, "[redacted]") : value;
  return text
    .replace(/(:\/\/)[^/?#\s]*@/g, "$1[redacted]@")
    .replace(/\b(?:sg_byp_[!-~]+|(?:Bearer|Basic)\s+\S+|X-Silkgate-Bypass:\s*\S+)/gi, "[redacted]")
    .replace(/((?:token|password|secret|api[_-]?key|signature|__sg_admin_sess)[:=]\s*)[^&#\s]+/gi, "$1[redacted]");
}

/** Allowlist fields at each level so future API additions stay out of shared reports. */
export function buildDiagnosticExportPayload(
  config: AdminConfigResponse,
  records: readonly InterceptRecord[],
  filter: InterceptFilterKind,
  query: string,
  nowUnix = Math.floor(Date.now() / 1000),
) {
  const { geoip, diagnostics, security } = config;
  const activeLogging = config.logging ?? DEFAULT_LOGGING;
  const { event_log, file, max_file_size_mb } = activeLogging;
  const sanitize = (text: string) => diagnosticText(text, config.admin_entry_path);
  return {
    exported_at: new Date(nowUnix * 1000).toISOString(),
    filter,
    query: sanitize(query),
    record_count: records.length,
    gateway: {
      proxy_bind: config.proxy_bind,
      upstream_target: sanitize(config.upstream_target),
      ...(config.sites?.length
        ? {
            sites: config.sites.map((site) => ({
              host: sanitize(site.host),
              target: sanitize(site.target),
              has_custom_tls: Boolean(site.has_custom_tls),
            })),
          }
        : {}),
      protection_mode: security.protection_mode,
      expose_identity_headers: config.expose_identity_headers,
      bypass_token_configured: Boolean(security.bypass_token_configured),
      geoip: {
        asn_db_loaded: geoip.asn_db_loaded,
        country_db_loaded: geoip.country_db_loaded,
        escalate_datacenter_asn: geoip.escalate_datacenter_asn,
      },
      logging: {
        event_log,
        file,
        max_file_size_mb,
        ...(activeLogging.scope && activeLogging.scope !== "security" ? { scope: activeLogging.scope } : {}),
        ...(activeLogging.detail && activeLogging.detail !== "standard" ? { detail: activeLogging.detail } : {}),
      },
      diagnostics: diagnostics ? {
        untrusted_private_proxy_hits: diagnostics.untrusted_private_proxy_hits,
        untrusted_private_proxy_ip: diagnostics.untrusted_private_proxy_ip,
        untrusted_cdn_suspected: diagnostics.untrusted_cdn_suspected,
        untrusted_cdn_hits: diagnostics.untrusted_cdn_hits,
        untrusted_cdn_sample_ip: diagnostics.untrusted_cdn_sample_ip,
        missing_forwarded_proto_hits: diagnostics.missing_forwarded_proto_hits,
        trusted_proxies: diagnostics.trusted_proxies,
      } : null,
    },
    records: records.map((row) => ({
      id: row.id,
      timestamp_unix: row.timestamp_unix,
      client_ip: row.client_ip,
      country: row.country,
      asn: row.asn,
      as_org: row.as_org,
      is_datacenter: row.is_datacenter,
      ...(row.host ? { host: sanitize(row.host) } : {}),
      method: row.method,
      path: sanitize(row.path),
      user_agent: sanitize(row.user_agent),
      category: row.category,
      reason: row.reason,
      action: row.action,
      effective_action: resolveEffectiveInterceptAction(row.action, row.timestamp_unix, nowUnix),
      verify_detail: row.verify_detail ?? null,
    })),
  };
}
