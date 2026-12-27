/**
 * Shared wire contracts for the SilkGate Visitor Gate.
 *
 * Full 10-locale compile-time typed translations live in `./locales.ts` (`locales.json`) and are
 * negotiated server-side from `Accept-Language` / `admin.default_locale` into `boot.copy`.
 */

export interface ChallengeLocaleCopy {
  readonly verifying: string;
  readonly confirm: string;
  readonly footer: string;
  readonly failed: string;
  readonly legalDefault?: string;
}

export interface ChallengeBoot {
  readonly token: string;
  readonly level: number;
  readonly nonce_hex: string;
  readonly mask_hex: string;
  readonly map_hex: string;
  readonly prog_lo_hex: string;
  readonly prog_hi_hex: string;
  readonly wasm_b64: string;
  readonly return_to: string;
  readonly copy?: ChallengeLocaleCopy;
  readonly contact_email?: string;
  readonly legal_url?: string;
  readonly legal_label?: string;
}

export interface WasmProbeExports {
  readonly memory: WebAssembly.Memory;
  /** Prepare worker blob (`sg_prepare_worker`). */
  w(): void;
  /** Reset pointer trajectory (`sg_cb_reset`). */
  r(): void;
  /** Record pointer move (`sg_cb_move`). */
  m(horizSubpx16: number, vertSubpx16: number): void;
  /** Stage checkbox hit (`sg_cb_hit`). */
  t(
    reactionMs: number,
    holdMs: number,
    relHorizSubpx16: number,
    relVertSubpx16: number,
    boxWidthSubpx16: number,
    boxHeightSubpx16: number,
    kindAndFlags: number,
  ): void;
  /** Collect and seal proof (`sg_collect_and_seal`). */
  s(
    opcodeMapLe: bigint,
    programLoLe: bigint,
    programHiLe: bigint,
    nonce: bigint,
    streamMaskKey: bigint,
  ): void;
}

export type CheckboxPhysicalSample = readonly [
  reactionMs: number,
  holdMs: number,
  relHorizSubpx16: number,
  relVertSubpx16: number,
  boxWidthSubpx16: number,
  boxHeightSubpx16: number,
  kindAndFlags: number,
];

export interface VerifyApiResponse {
  readonly status: "passed" | "escalate" | "rejected";
  readonly challenge?: ChallengeBoot;
}
