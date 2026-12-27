export type InterceptBadgeTone = "ok" | "warn" | "err" | "accent" | "neutral";

/** Level 1 Silent WASM challenge token validity (`10s`) plus `2s` network jitter margin. */
export const SILENT_CHALLENGE_TTL_SECS = 12;

/** Level 2 Interactive Checkbox token validity (`120s`) plus `2s` network jitter margin. */
export const CHECKBOX_CHALLENGE_TTL_SECS = 122;

/**
 * Resolves the effective display outcome of an intercept record by transitioning unverified
 * `challenge_silent` / `challenge_checkbox` entries to `abandoned_*` once their token TTL expires.
 */
export function resolveEffectiveInterceptAction(
  action: string,
  timestampUnix: number,
  nowUnix = Math.floor(Date.now() / 1000),
): string {
  const ageSecs = nowUnix - timestampUnix;
  if (action === "challenge_silent" && ageSecs > SILENT_CHALLENGE_TTL_SECS) {
    return "abandoned_silent";
  }
  if (action === "challenge_checkbox" && ageSecs > CHECKBOX_CHALLENGE_TTL_SECS) {
    return "abandoned_checkbox";
  }
  return action;
}

/**
 * Maps an effective intercept action to its semantic badge tone (`ok`, `warn`, `err`, `accent`, `neutral`).
 */
export function resolveInterceptBadgeTone(effectiveAction: string): InterceptBadgeTone {
  if (effectiveAction.startsWith("passed_")) {
    return "ok";
  }
  if (effectiveAction.startsWith("abandoned_")) {
    return "neutral";
  }
  if (effectiveAction.startsWith("observe_")) {
    return "accent";
  }
  if (
    effectiveAction === "deny_403" ||
    effectiveAction === "failed_challenge" ||
    effectiveAction === "sig_403_json" ||
    effectiveAction === "rate_limit_429"
  ) {
    return "err";
  }
  return "warn";
}
