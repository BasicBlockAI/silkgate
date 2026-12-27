/**
 * Canonical 64-bit `FNV-1a` request-target hash (`UPPERCASE(method) + " " + pathname + search`)
 * matching `silkgate_proto::api_sig::compute_request_target_hash` bit-for-bit.
 */

const FNV1A_64_OFFSET = 0xcbf29ce484222325n;
const FNV1A_64_PRIME = 0x100000001b3n;
const MASK_64 = 0xffffffffffffffffn;

const utf8Encoder = new TextEncoder();

export function computeTargetHash64(method: string, pathnameAndSearch: string): bigint {
  const canonicalText = `${method.toUpperCase()} ${pathnameAndSearch}`;
  const encodedBytes = utf8Encoder.encode(canonicalText);
  let hash = FNV1A_64_OFFSET;
  for (const byte of encodedBytes) {
    hash ^= BigInt(byte);
    hash = (hash * FNV1A_64_PRIME) & MASK_64;
  }
  return hash;
}
