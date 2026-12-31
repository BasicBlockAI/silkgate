/**
 * Canonical 64-bit `FNV-1a` request-target hash
 * (`UPPERCASE(method) + " " + lowercase_host + pathname + search`)
 * matching `silkgate_proto::api_sig::compute_request_target_hash_with_host` bit-for-bit.
 */

const FNV1A_64_OFFSET = 0xcbf29ce484222325n;
const FNV1A_64_PRIME = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

const utf8Encoder = new TextEncoder();

export function canonicalizeHostname(rawHostname: string): string {
  const trimmed = rawHostname.trim();
  const unbracketed = trimmed.startsWith("[")
    ? trimmed.slice(1, trimmed.indexOf("]") > 0 ? trimmed.indexOf("]") : undefined)
    : trimmed.indexOf(":") === trimmed.lastIndexOf(":")
      ? trimmed.replace(/:\d+$/, "")
      : trimmed;
  return unbracketed.replace(/\.+$/, "").toLowerCase();
}

export function computeTargetHash64(
  method: string,
  pathnameAndSearch: string,
  canonicalHost: string = "",
): bigint {
  const hostPart = canonicalHost ? canonicalizeHostname(canonicalHost) : "";
  const canonicalText = `${method.toUpperCase()} ${hostPart}${pathnameAndSearch}`;
  const encodedBytes = utf8Encoder.encode(canonicalText);
  let hash = FNV1A_64_OFFSET;
  for (const byte of encodedBytes) {
    hash ^= BigInt(byte);
    hash = (hash * FNV1A_64_PRIME) & MASK_64;
  }
  return hash;
}
