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

function validateIpEntry(entry: string, mode: "allow" | "deny"): "loopback" | "broadCidr" | "invalidIp" | null {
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
  return loopback ? "loopback" : null;
}

export function validateIpCidrListInput(raw: string, mode: "allow" | "deny") {
  for (const entry of splitIpCsvInput(raw)) {
    const issue = validateIpEntry(entry, mode);
    if (issue) return issue;
  }
  return null;
}
