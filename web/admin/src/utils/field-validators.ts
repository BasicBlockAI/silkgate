import type { ResolvedWebhookFormat, WebhookFormat } from "../api/types";

/**
 * Parses a comma-separated list of ASN numbers (accepting optional `AS` / `as` prefixes,
 * e.g. `"24940, AS14061"`). Returns `null` if any non-empty token is not a valid 32-bit ASN (`1..=4294967295`).
 */
export function parseAsnCsvInput(rawText: string): number[] | null {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return [];
  }
  const parsedNumbers: number[] = [];
  for (const segment of trimmed.split(",")) {
    const normalized = segment.trim().replace(/^as/i, "");
    if (!normalized) {
      continue;
    }
    if (!/^\d+$/.test(normalized)) {
      return null;
    }
    const numericAsn = Number(normalized);
    if (!Number.isSafeInteger(numericAsn) || numericAsn <= 0 || numericAsn > 4_294_967_295) {
      return null;
    }
    parsedNumbers.push(numericAsn);
  }
  return Array.from(new Set(parsedNumbers));
}

/**
 * Accept the same separators for validation and submission.
 */
export function splitIpCsvInput(rawText: string): string[] {
  return rawText
    .split(/[,\r\n]/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function isDomain(domain: string): boolean {
  const labels = domain.split(".");
  return domain.length <= 253 && labels.length > 1 && /[a-z]/i.test(labels.at(-1) ?? "") &&
    labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label));
}

export function validateCookieDomainInput(raw: string) {
  return !raw || isDomain(raw.replace(/^\./, "")) ? null : "cookieDomain";
}

export function splitDomainCsvInput(rawText: string): string[] {
  const seen = new Set<string>();
  for (const segment of rawText.split(/[,\r\n]/)) {
    const cleaned = segment.trim().replace(/^\./, "").toLowerCase();
    if (cleaned) {
      seen.add(cleaned);
    }
  }
  return Array.from(seen);
}

export function validateDomainListInput(raw: string) {
  const items = splitDomainCsvInput(raw);
  if (items.length > 64) {
    return "cookieDomain" as const;
  }
  return items.every((item) => isDomain(item)) ? null : ("cookieDomain" as const);
}

export function validateContactEmailInput(raw: string) {
  if (!raw) return null;
  const match = /^[a-z0-9._+-]+@([^@]+)$/i.exec(raw);
  return raw.length <= 128 && match && isDomain(match[1]) ? null : "contactEmail";
}

export function validateLegalUrlInput(raw: string) {
  if (!raw) return null;
  if (/[\s\\\x00-\x1f\x7f]/.test(raw) || new TextEncoder().encode(raw).length > 256) return "legalUrl";
  if (raw.startsWith("/") && !raw.startsWith("//")) return null;
  return /^https?:\/\/[^/]/.test(raw) && URL.canParse(raw) ? null : "legalUrl";
}

function ipv4Octets(address: string): number[] | null {
  const parts = address.split(".");
  if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) {
    return null;
  }
  return parts.map(Number);
}

/** Expand a single :: gap and count an embedded IPv4 suffix as two words. */
function ipv6Value(address: string): bigint | null {
  if (address.includes(".")) {
    const suffix = address.lastIndexOf(":") + 1;
    const octets = ipv4Octets(address.slice(suffix));
    if (!octets) return null;
    const high = (octets[0] << 8) | octets[1];
    const low = (octets[2] << 8) | octets[3];
    address = address.slice(0, suffix) + high.toString(16) + ":" + low.toString(16);
  }
  const halves = address.split("::");
  if (halves.length > 2) return null;
  const [left, right = []] = halves.map((half) => half ? half.split(":") : []);
  const gap = 8 - left.length - right.length;
  if (halves.length === 1 ? gap !== 0 : gap < 1) return null;
  const words = [...left, ...Array(gap).fill("0"), ...right];
  if (words.some((word) => !/^[a-f0-9]{1,4}$/i.test(word))) return null;
  return BigInt("0x" + words.map((word) => word.padStart(4, "0")).join(""));
}

const RESERVED_REAL_IP_HEADERS = new Set([
  "host",
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "content-length",
  "content-type",
  "transfer-encoding",
  "connection",
  "upgrade",
  "origin",
  "referer",
  "user-agent",
  "forwarded",
  "x-forwarded-proto",
  "x-forwarded-host",
  "x-forwarded-scheme",
  "x-client-scheme",
  "cloudfront-forwarded-proto",
  "x-silkgate-sig",
  "x-silkgate-admin",
  "x-silkgate-bypass",
  "x-silkgate-tls-ciphers",
  "x-silkgate-tls-curves",
  "x-silkgate-tls-peer",
  "x-silkgate-http-proto",
]);

const RESERVED_NON_PUBLIC_ACME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".lan",
  ".home.arpa",
  ".corp",
  ".invalid",
];

export function validateRealIpHeaderInput(raw: string) {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(trimmed)) return "realIpHeader" as const;
  return RESERVED_REAL_IP_HEADERS.has(trimmed.toLowerCase()) ? ("realIpHeader" as const) : null;
}

export function isEligibleAcmePublicDomain(rawHost: string): boolean {
  const cleaned = rawHost.trim().replace(/\.+$/, "").toLowerCase();
  if (!cleaned || cleaned.includes("*") || cleaned.includes(":")) return false;
  if (ipv4Octets(cleaned) !== null) return false;
  if (!isDomain(cleaned)) return false;
  return !RESERVED_NON_PUBLIC_ACME_SUFFIXES.some((suffix) => cleaned.endsWith(suffix));
}

export function splitAcmeDomainsInput(rawText: string): string[] {
  const seen = new Set<string>();
  for (const segment of rawText.split(/[,\r\n]/)) {
    const cleaned = segment.trim().replace(/\.+$/, "").toLowerCase();
    if (cleaned) {
      seen.add(cleaned);
    }
  }
  return Array.from(seen);
}

export function validateAcmeDomainsInput(raw: string) {
  const items = splitAcmeDomainsInput(raw);
  if (items.length > 128) return "acmeDomains" as const;
  return items.every((item) => isEligibleAcmePublicDomain(item)) ? null : ("acmeDomains" as const);
}

export function validateHttpRedirectBindInput(raw: string) {
  const trimmed = raw.trim();
  if (!trimmed || /^(?:off|none)$/i.test(trimmed)) return null;
  if (trimmed.startsWith("[")) {
    const closeIdx = trimmed.indexOf("]");
    if (closeIdx < 2 || trimmed[closeIdx + 1] !== ":") return "httpRedirectBind" as const;
    const portStr = trimmed.slice(closeIdx + 2);
    const port = Number(portStr);
    if (!/^\d{1,5}$/.test(portStr) || port < 1 || port > 65535) return "httpRedirectBind" as const;
    return ipv6Value(trimmed.slice(1, closeIdx)) !== null ? null : ("httpRedirectBind" as const);
  }
  const colonIdx = trimmed.indexOf(":");
  if (colonIdx < 1 || trimmed.indexOf(":", colonIdx + 1) !== -1) return "httpRedirectBind" as const;
  const hostPart = trimmed.slice(0, colonIdx);
  const portStr = trimmed.slice(colonIdx + 1);
  const port = Number(portStr);
  if (!/^\d{1,5}$/.test(portStr) || port < 1 || port > 65535) return "httpRedirectBind" as const;
  return ipv4Octets(hostPart) !== null ? null : ("httpRedirectBind" as const);
}

function validateIpEntry(
  entry: string,
  mode: "allow" | "deny" | "trusted",
): "loopback" | "broadCidr" | "invalidIp" | null {
  const [address, length, extra] = entry.split("/");
  const ipv6 = address.includes(":");
  const bits = ipv6 ? 128 : 32;
  if (extra !== undefined || (length !== undefined && !/^\d{1,3}$/.test(length))) return "invalidIp";
  const prefix = length === undefined ? bits : Number(length);
  if (prefix > bits) return "invalidIp";

  let loopback: boolean;
  if (ipv6) {
    const value = ipv6Value(address);
    if (value === null) return "invalidIp";
    // A network can contain ::1 even when the entered address is not ::1.
    const shift = BigInt(bits - prefix);
    loopback = (value >> shift) === (1n >> shift);
  } else {
    const octets = ipv4Octets(address);
    if (!octets) return "invalidIp";
    loopback = octets[0] === 127;
  }

  if (mode === "allow") return null;
  if (prefix < (ipv6 ? 16 : 8)) return "broadCidr";
  return mode === "deny" && loopback ? "loopback" : null;
}

export function validateIpCidrListInput(raw: string, mode: "allow" | "deny" | "trusted") {
  for (const entry of splitIpCsvInput(raw)) {
    const issue = validateIpEntry(entry, mode);
    if (issue) return issue;
  }
  return null;
}

export function isValidAlertSecret(value: string): boolean {
  return /^[\x21-\x7e]{1,256}$/.test(value) && value !== "***REDACTED***";
}

function isOfficialPublicBotHost(rawHost: string): boolean {
  const host = rawHost.trim().replace(/\.+$/, "").toLowerCase();
  return Boolean(host) && detectWebhookFormatFromUrl(`https://${host}/api/webhooks/probe`) !== "generic";
}

export function detectWebhookFormatFromUrl(rawUrl: string): ResolvedWebhookFormat {
  const trimmed = rawUrl.trim();
  if (!trimmed || !URL.canParse(trimmed)) return "generic";
  const parsed = new URL(trimmed);
  const host = parsed.hostname.replace(/\.+$/, "").toLowerCase();
  if (
    host === "open.feishu.cn" ||
    host.endsWith(".feishu.cn") ||
    host === "open.larksuite.com" ||
    host.endsWith(".larksuite.com")
  ) {
    return "feishu";
  }
  if (host === "oapi.dingtalk.com" || host === "api.dingtalk.com" || host.endsWith(".dingtalk.com")) {
    return "dingtalk";
  }
  if (host === "qyapi.weixin.qq.com") return "wecom";
  if (host === "hooks.slack.com" || host === "hooks.slack-gov.com") return "slack";
  if (
    (host === "discord.com" || host === "discordapp.com" || host.endsWith(".discord.com")) &&
    parsed.pathname.startsWith("/api/webhooks/")
  ) {
    return "discord";
  }
  if (host === "api.telegram.org") return "telegram";
  return "generic";
}

function isForbiddenWebhookHost(hostname: string): boolean {
  const clean = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (
    clean === "metadata.google.internal" ||
    clean === "metadata" ||
    clean === "instance-data"
  ) {
    return true;
  }
  const octets = ipv4Octets(clean);
  if (octets) {
    const [a, b, c, d] = octets;
    return (
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 100 && b === 100 && c === 100 && d === 200) ||
      a >= 224
    );
  }
  const v6 = ipv6Value(clean);
  if (v6 !== null) {
    if (v6 === 0n) return true;
    const top10 = v6 >> 118n;
    if (top10 === 0x3fan) return true; // fe80::/10
    if ((v6 >> 120n) === 0xffn) return true; // ff00::/8
    if (v6 === 0xfd000ec2000000000000000000000254n) return true; // AWS IPv6 IMDS
    if ((v6 >> 32n) === 0xffffn) {
      const low32 = Number(v6 & 0xffffffffn);
      const a = (low32 >>> 24) & 0xff;
      const b = (low32 >>> 16) & 0xff;
      const c = (low32 >>> 8) & 0xff;
      const d = low32 & 0xff;
      return a === 0 || (a === 169 && b === 254) || (a === 100 && b === 100 && c === 100 && d === 200) || a >= 224;
    }
  }
  return false;
}

export function validateAlertWebhookUrlInput(
  rawUrl: string,
  format: WebhookFormat = "auto",
  required = false,
):
  | "alertWebhookRequired"
  | "alertWebhookUrl"
  | "alertWebhookHttps"
  | "alertTelegramChatId"
  | null {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return required ? "alertWebhookRequired" : null;
  }
  if (trimmed.length > 2048 || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return "alertWebhookUrl";
  }
  if (!/^https?:\/\/[^/]/.test(trimmed) || !URL.canParse(trimmed)) {
    return "alertWebhookUrl";
  }
  const parsed = new URL(trimmed);
  if (parsed.username || parsed.password || !parsed.hostname || isForbiddenWebhookHost(parsed.hostname)) {
    return "alertWebhookUrl";
  }
  if (parsed.port !== "") {
    const port = Number(parsed.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return "alertWebhookUrl";
  }
  if (isOfficialPublicBotHost(parsed.hostname) && parsed.protocol !== "https:") {
    return "alertWebhookHttps";
  }
  const resolved: ResolvedWebhookFormat =
    format === "auto" ? detectWebhookFormatFromUrl(trimmed) : format;
  if (resolved === "telegram") {
    const chatId = parsed.searchParams.get("chat_id")?.trim() ?? "";
    if (!chatId) return "alertTelegramChatId";
  }
  return null;
}

export function isValidSmtpPassword(value: string): boolean {
  const trimmed = value.trim();
  return /^[\x20-\x7e]{1,256}$/.test(trimmed) && trimmed !== "***REDACTED***";
}

export function isLocalOrPrivateSmtpHost(rawHost: string): boolean {
  const clean = rawHost.trim().replace(/^\[|\]$/g, "").replace(/\.+$/, "").toLowerCase();
  if (!clean) return false;
  if (clean === "localhost" || clean.endsWith(".local") || clean.endsWith(".internal")) {
    return true;
  }
  const octets = ipv4Octets(clean);
  if (octets) {
    const [a, b] = octets;
    return (
      a === 127 ||
      a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  const v6 = ipv6Value(clean);
  if (v6 !== null) {
    return v6 === 1n || (v6 >> 121n) === 0x7en; // ::1 or fc00::/7
  }
  return false;
}

export function validateSmtpHostInput(
  rawHost: string,
  required = false,
): "alertSmtpHostRequired" | "alertSmtpHost" | null {
  const trimmed = rawHost.trim();
  if (!trimmed) {
    return required ? "alertSmtpHostRequired" : null;
  }
  if (
    trimmed.length > 253 ||
    trimmed.includes("://") ||
    /[\s/\\?#\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return "alertSmtpHost";
  }
  const unbracketed =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  if (!trimmed.startsWith("[") && unbracketed.includes(":")) {
    const isBareV6 = (unbracketed.match(/:/g) ?? []).length >= 2 && ipv6Value(unbracketed) !== null;
    if (!isBareV6) {
      return "alertSmtpHost";
    }
  }
  if (isForbiddenWebhookHost(unbracketed)) {
    return "alertSmtpHost";
  }
  if (ipv4Octets(unbracketed) !== null || ipv6Value(unbracketed) !== null) {
    return null;
  }
  const cleanDomain = unbracketed.replace(/\.+$/, "").toLowerCase();
  if (cleanDomain === "localhost") {
    return null;
  }
  return isDomain(cleanDomain) ? null : "alertSmtpHost";
}

export function isValidAlertEmailAddress(rawAddr: string): boolean {
  const trimmed = rawAddr.trim();
  if (
    trimmed.length < 3 ||
    trimmed.length > 254 ||
    /[\s<>;"\x00-\x1f\x7f]/.test(trimmed)
  ) {
    return false;
  }
  const atIdx = trimmed.indexOf("@");
  if (atIdx <= 0 || trimmed.indexOf("@", atIdx + 1) !== -1) {
    return false;
  }
  const local = trimmed.slice(0, atIdx);
  const domain = trimmed.slice(atIdx + 1).toLowerCase();
  if (
    local.length > 64 ||
    local.startsWith(".") ||
    local.endsWith(".") ||
    local.includes("..") ||
    !/^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local)
  ) {
    return false;
  }
  return domain === "localhost" || isDomain(domain);
}

export function splitEmailCsvInput(rawText: string): string[] {
  const out: string[] = [];
  const seenLower = new Set<string>();
  for (const part of rawText.split(/[,;\r\n]/)) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const atIdx = trimmed.indexOf("@");
    const normalized =
      atIdx > 0
        ? `${trimmed.slice(0, atIdx)}@${trimmed.slice(atIdx + 1).toLowerCase()}`
        : trimmed;
    const dedupKey = normalized.toLowerCase();
    if (!seenLower.has(dedupKey)) {
      seenLower.add(dedupKey);
      out.push(normalized);
    }
  }
  return out;
}

export function validateAlertEmailRecipientsInput(
  rawText: string,
  required = false,
): "alertEmailRecipientsRequired" | "alertEmailAddress" | null {
  const items = splitEmailCsvInput(rawText);
  if (items.length === 0) {
    return required ? "alertEmailRecipientsRequired" : null;
  }
  if (items.length > 16) {
    return "alertEmailAddress";
  }
  return items.every((item) => isValidAlertEmailAddress(item)) ? null : "alertEmailAddress";
}

export function validateAlertSenderEmailInput(
  rawFrom: string,
  rawUsername: string,
  required = false,
): "alertEmailSenderRequired" | "alertEmailAddress" | null {
  const trimmedFrom = rawFrom.trim();
  if (trimmedFrom) {
    return isValidAlertEmailAddress(trimmedFrom) ? null : "alertEmailAddress";
  }
  if (!required) {
    return null;
  }
  const trimmedUser = rawUsername.trim();
  return isValidAlertEmailAddress(trimmedUser) ? null : "alertEmailSenderRequired";
}

export function isValidCustomAlertRulePath(rawPath?: string | null): boolean {
  const trimmed = rawPath?.trim() ?? "";
  if (!trimmed) return true;
  if (!trimmed.startsWith("/") || trimmed.length > 256 || /[\s?#\x00-\x1f\x7f]/.test(trimmed)) {
    return false;
  }
  const starIdx = trimmed.indexOf("*");
  return starIdx === -1 || starIdx === trimmed.length - 1;
}
