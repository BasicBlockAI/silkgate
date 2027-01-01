import type { AdminLocaleMessages } from "../i18n/types";

type ErrorKey = keyof AdminLocaleMessages["errors"];

const gatewayErrors: readonly [RegExp, ErrorKey][] = [
  [/request_body_too_large|^HTTP 413$/i, "bodyTooLarge"],
  [/csrf_header_required/i, "csrf"],
  [/csrf_origin_mismatch/i, "csrfOrigin"],
  [/rate_limited|^HTTP 429$/i, "rateLimited"],
  [/immutable over HTTP hot reload|requires? a process restart|startup listener|restart or send SIGHUP/i, "immutable"],
  [/cookie_domain|api_sig_domains/i, "cookieDomain"],
  [/real_ip_header/i, "realIpHeader"],
  [/acme_domains/i, "acmeDomains"],
  [/acme_email|contact_email/i, "contactEmail"],
  [/http_redirect_bind/i, "httpRedirectBind"],
  [/`tls\.cert_file` and `tls\.key_file`/i, "tlsFilePair"],
  [/configure an active `alerts\.webhook_url`|enable `alerts\.email` when `alerts\.enabled = true`/i, "alertChannelRequired"],
  [/`alerts\.webhook_url` must be configured|webhook_url is required/i, "alertWebhookRequired"],
  [/official bot webhook host[\s\S]*requires `https:\/\/`/i, "alertWebhookHttps"],
  [/Telegram webhook URL must include[\s\S]*chat_id/i, "alertTelegramChatId"],
  [/`alerts\.secret`/i, "alertSecret"],
  [/`alerts\.webhook_url` is invalid/i, "alertWebhookUrl"],
  [/`alerts\.email\.smtp_host` must be configured|smtp_host is required/i, "alertSmtpHostRequired"],
  [/`alerts\.email\.smtp_host`|SMTP server hostname/i, "alertSmtpHost"],
  [/`alerts\.email\.smtp_port`/i, "alertSmtpPort"],
  [/refusing to transmit SMTP password[\s\S]*unencrypted/i, "alertSmtpPlainAuth"],
  [/`alerts\.email\.password`/i, "alertSmtpPassword"],
  [/`alerts\.email\.to` must contain at least one|at least one recipient email/i, "alertEmailRecipientsRequired"],
  [/`alerts\.email\.from` \(or an email-formatted `alerts\.email\.username`\)/i, "alertEmailSenderRequired"],
  [/`alerts\.email\.(?:to|from)`|email address `[^`]*` is invalid/i, "alertEmailAddress"],
  [/`alerts\.rules\[/i, "alertCustomRule"],
  [/legal_url/i, "legalUrl"],
  [/invalid IP(?: address)? or CIDR/i, "invalidIp"],
  [/too broad|overly broad|prefix length|minimum prefix/i, "broadCidr"],
  [/reserved|private(?:-use)? ASN|\bASN\s*0\b/i, "reservedAsn"],
  [
    /non_target_action[\s\S]*at least one|target_countries[\s\S]*(?:at least one|empty)|only country in `geoip\.target_countries`/i,
    "targetCountriesRequired",
  ],
  [/ISO 3166-1|use [`']GB[`'] for United Kingdom|invalid country code/i, "invalidCountryCode"],
  [/cannot appear in both `geoip\./i, "countryOverlap"],
  [/checksum|sha-?256 mismatch|\.mmdb|geoip.*(?:download|update|network)|download.*geoip/i, "geoIp"],
  [/network(?:error| error)|failed to fetch|fetch failed|HTTP request failed/i, "network"],
  [
    /\bloopback\b|deny[\s\S]*(?:\b127\.0\.0\.1\b|(?:^|[^\da-f:])::1\b)|(?:\b127\.0\.0\.1\b|(?:^|[^\da-f:])::1\b)[\s\S]*deny/i,
    "loopback",
  ],
];

export function formatGatewayErrorDetail(rawError: string, messages: AdminLocaleMessages): string {
  const detail = rawError.trim();
  if (/non-loopback|loopback mirror/i.test(detail)) return detail;
  const diagnostic = detail.replace(/^\s*\d*\s*\|.*$/gm, "");
  const match = gatewayErrors.find(([pattern]) => pattern.test(diagnostic));
  return match ? messages.errors[match[1]] : detail;
}

export function extractTomlErrorLocation(errorText: string): { line: number; column?: number } | null {
  const match = /\bline\s+(\d+)\b(?:,?\s+column\s+(\d+)\b)?/i.exec(errorText);
  if (!match) return null;
  const line = Number(match[1]);
  const column = Number(match[2]);
  if (!Number.isSafeInteger(line) || line < 1) return null;
  return Number.isSafeInteger(column) && column > 0 ? { line, column } : { line };
}

/** Textarea offsets use UTF-16 code units. Exclude the newline, including a CR in CRLF input. */
export function tomlLineRange(text: string, line: number) {
  if (!Number.isSafeInteger(line) || line < 1) return null;
  let start = 0;
  for (let current = 1; current < line; current++) {
    const newline = text.indexOf("\n", start);
    if (newline < 0) return null;
    start = newline + 1;
  }
  const newline = text.indexOf("\n", start);
  const end = newline < 0 ? text.length : newline;
  return { start, end: end > start && text[end - 1] === "\r" ? end - 1 : end };
}
