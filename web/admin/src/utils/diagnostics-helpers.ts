import type { AdminConfigResponse } from "../api/client";

export type Diagnostic =
  | { id: "untrusted_private_proxy" | "untrusted_cdn"; severity: "warn"; ip: string; hits: number }
  | { id: "missing_forwarded_proto"; severity: "warn"; hits: number }
  | { id: "geoip_unloaded"; severity: "info" };

export function collectActiveDiagnostics({ diagnostics, geoip }: AdminConfigResponse): Diagnostic[] {
  const alerts: Diagnostic[] = [];
  if (diagnostics?.untrusted_private_proxy_ip && diagnostics.untrusted_private_proxy_hits > 0) {
    alerts.push({
      id: "untrusted_private_proxy",
      severity: "warn",
      ip: diagnostics.untrusted_private_proxy_ip,
      hits: diagnostics.untrusted_private_proxy_hits,
    });
  }
  if (diagnostics?.untrusted_cdn_suspected && diagnostics.untrusted_cdn_sample_ip) {
    alerts.push({
      id: "untrusted_cdn",
      severity: "warn",
      ip: diagnostics.untrusted_cdn_sample_ip,
      hits: diagnostics.untrusted_cdn_hits,
    });
  }
  if (diagnostics && diagnostics.missing_forwarded_proto_hits > 0) {
    alerts.push({ id: "missing_forwarded_proto", severity: "warn", hits: diagnostics.missing_forwarded_proto_hits });
  }
  if (!geoip.asn_db_loaded || !geoip.country_db_loaded) {
    alerts.push({ id: "geoip_unloaded", severity: "info" });
  }
  return alerts;
}
