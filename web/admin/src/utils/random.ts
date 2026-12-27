const ALPHANUMERIC = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const ACCEPT_BELOW = 256 - (256 % ALPHANUMERIC.length);

export function randomAlphanumeric(length: number, randomBytes?: Uint8Array): string {
  let result = "";
  let bytes = randomBytes;
  while (result.length < length) {
    bytes ??= crypto.getRandomValues(new Uint8Array(length));
    for (const byte of bytes) {
      // Reject the incomplete last group so all characters are equally likely.
      if (byte >= ACCEPT_BELOW) continue;
      result += ALPHANUMERIC[byte % ALPHANUMERIC.length];
      if (result.length === length) break;
    }
    bytes = undefined;
  }
  return result;
}
