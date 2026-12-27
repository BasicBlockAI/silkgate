/**
 * `#![no_std]` WASM bridge, hourly `sdk-init` key-schedule cache, and same-origin URL filter
 * for SilkGate's Per-Request Dynamic API Shield (`/__silkgate/sdk.js`).
 */

import { computeTargetHash64 } from "./target-hash";

export interface SdkInitResponse {
  readonly epoch_lsb: number;
  readonly server_unix: number;
  readonly k0_hex: string;
  readonly k1_hex: string;
  readonly map_hex: string;
  readonly prog_lo_hex: string;
  readonly prog_hi_hex: string;
}

interface WasmApiSignerExports {
  readonly memory: WebAssembly.Memory;
  readonly sg_sign_api_req: (
    keyK0: bigint,
    keyK1: bigint,
    opcodeMapLe: bigint,
    programLoLe: bigint,
    programHiLe: bigint,
    epochAndIdle: number,
    timestampUnix: number,
    tabId: number,
    sequence: number,
    targetHash: bigint,
  ) => void;
}

export type WasmSignInvoker = (
  keyK0: bigint,
  keyK1: bigint,
  opcodeMapLe: bigint,
  programLoLe: bigint,
  programHiLe: bigint,
  epochAndIdle: number,
  timestampUnix: number,
  tabId: number,
  sequence: number,
  targetHash: bigint,
) => string;

export type ApiHeaderMinter = (method: string, pathnameAndSearch: string) => string;

type InternalSigningContext = readonly [
  epochLsb: number,
  clockOffsetSecs: number,
  mint: ApiHeaderMinter,
];

const INTERNAL_PREFIX = "/__silkgate/";
const MAX_IDLE_SECS = 0x7fff;
const INTERNAL_FETCH_OPTIONS: RequestInit = {
  credentials: "same-origin",
  cache: "no-store",
};

const parseHex64 = (hex: string): bigint => BigInt(`0x${hex}`);

/**
 * Resolves `rawUrl` against `currentLocationHref` and returns `pathname + search` strictly
 * when the destination shares `currentOrigin` and is NOT an internal `/__silkgate/*` endpoint.
 * Cross-origin requests return `null` so third-party CORS preflights are never polluted.
 */
export function resolveSameOriginApiTarget(
  rawUrl: string | URL,
  currentLocationHref: string,
  currentOrigin: string,
): string | null {
  try {
    const parsed = new URL(String(rawUrl), currentLocationHref);
    if (parsed.origin !== currentOrigin || parsed.pathname.startsWith(INTERNAL_PREFIX)) {
      return null;
    }
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return null;
  }
}

/**
 * Instantiates `silkgate_wasm.wasm` with minimal host bindings for `sg_sign_api_req`.
 */
export async function instantiateWasmApiSigner(
  wasmBuffer: ArrayBuffer,
  globalObject: unknown,
): Promise<WasmSignInvoker> {
  const utf8Decoder = new TextDecoder();
  const hostHandles: unknown[] = [null, globalObject];
  let wasmMemory: WebAssembly.Memory | null = null;
  let emittedSigHex = "";

  const readString = (bytePtr: number, byteLen: number): string =>
    utf8Decoder.decode(
      new Uint8Array((wasmMemory as WebAssembly.Memory).buffer, bytePtr, byteLen),
    );
  const noopZero = (): number => 0;

  const withTargetProp = (
    objectHandle: number,
    keyPtr: number,
    keyLen: number,
    evaluate: (targetObj: object, propName: string) => number,
  ): number => {
    try {
      const target = hostHandles[objectHandle];
      return target == null ? 0 : evaluate(Object(target), readString(keyPtr, keyLen));
    } catch {
      return 0;
    }
  };

  const sgImports: WebAssembly.ModuleImports = {
    a: (objectHandle: number, keyPtr: number, keyLen: number): number =>
      withTargetProp(objectHandle, keyPtr, keyLen, (targetObj, propName) => {
        const value = Reflect.get(targetObj, propName, targetObj);
        return value == null ? 0 : hostHandles.push(value) - 1;
      }),
    b: (objectHandle: number, keyPtr: number, keyLen: number): number =>
      withTargetProp(objectHandle, keyPtr, keyLen, (targetObj, propName) =>
        Object.hasOwn(targetObj, propName) ? 1 : 0,
      ),
    h: (valueHandle: number): number => (hostHandles[valueHandle] ? 1 : 0),
    m: (hexPtr: number, hexLen: number): void => {
      emittedSigHex = readString(hexPtr, hexLen);
    },
  };
  for (const stubName of "cdefgijkl") {
    sgImports[stubName] = noopZero;
  }

  const instantiated = await WebAssembly.instantiate(wasmBuffer, { sg: sgImports });

  const wasmExports = instantiated.instance.exports as unknown as WasmApiSignerExports;
  wasmMemory = wasmExports.memory;

  return (...args): string => {
    emittedSigHex = "";
    wasmExports.sg_sign_api_req(...args);
    hostHandles.length = 2;
    return emittedSigHex;
  };
}

/**
 * Coordinates lazy WASM compilation, `/__silkgate/sdk-init` session key derivation,
 * server clock-offset alignment, and monotonic per-tab sequence counters.
 */
export function createSigningSessionController(
  rawFetch: typeof fetch,
  globalObject: unknown,
  tabId: number,
  initialSequence: number,
  nowMs: () => number,
  getLastHumanActiveMs: () => number,
) {
  let nextSequence = Math.max(1, initialSequence >>> 0);
  if (nextSequence >= 0xffff_ffff) {
    nextSequence = 1;
  }
  let cachedWasmInvokerPromise: Promise<WasmSignInvoker> | null = null;
  let activeContext: InternalSigningContext | null = null;
  let inflightInitPromise: Promise<ApiHeaderMinter | null> | null = null;

  const nowSecs = (): number => Math.floor(nowMs() / 1000);
  const isContextFresh = (ctx: InternalSigningContext): boolean =>
    (((nowSecs() + ctx[1]) / 3600) & 0xff) === ctx[0];

  const getWasmInvoker = (): Promise<WasmSignInvoker> => {
    if (!cachedWasmInvokerPromise) {
      cachedWasmInvokerPromise = rawFetch(`${INTERNAL_PREFIX}probe.wasm`, INTERNAL_FETCH_OPTIONS)
        .then((response) => {
          if (!response.ok) {
            throw new Error();
          }
          return response.arrayBuffer();
        })
        .then((buffer) => instantiateWasmApiSigner(buffer, globalObject))
        .catch((error) => {
          cachedWasmInvokerPromise = null;
          throw error;
        });
    }
    return cachedWasmInvokerPromise;
  };

  const ensureMinter = (forceRefresh: boolean): Promise<ApiHeaderMinter | null> => {
    if (forceRefresh) {
      activeContext = null;
      inflightInitPromise = null;
    }
    if (activeContext) {
      if (isContextFresh(activeContext)) {
        return Promise.resolve(activeContext[2]);
      }
      activeContext = null;
    }
    if (inflightInitPromise) {
      return inflightInitPromise;
    }

    inflightInitPromise = Promise.all([
      rawFetch(`${INTERNAL_PREFIX}sdk-init`, INTERNAL_FETCH_OPTIONS),
      getWasmInvoker(),
    ])
      .then(async ([initResponse, invokeWasm]) => {
        if (!initResponse.ok) {
          return null;
        }
        const material = (await initResponse.json()) as SdkInitResponse;
        const clockOffsetSecs = material.server_unix - nowSecs();
        const epochLsb = material.epoch_lsb & 0xff;
        const [keyK0, keyK1, opcodeMapLe, programLoLe, programHiLe] = [
          material.k0_hex,
          material.k1_hex,
          material.map_hex,
          material.prog_lo_hex,
          material.prog_hi_hex,
        ].map(parseHex64);

        const mint: ApiHeaderMinter = (method: string, pathnameAndSearch: string): string => {
          const idleSecs = Math.min(
            MAX_IDLE_SECS,
            Math.max(0, ((nowMs() - getLastHumanActiveMs()) / 1000) | 0),
          );
          const alignedUnix = Math.max(0, nowSecs() + clockOffsetSecs) >>> 0;
          const epochAndIdle = (epochLsb << 16) | (idleSecs & MAX_IDLE_SECS);
          const sequence = nextSequence >>> 0;
          nextSequence = nextSequence >= 0xffff_fffe ? 1 : nextSequence + 1;
          return invokeWasm(
            keyK0,
            keyK1,
            opcodeMapLe,
            programLoLe,
            programHiLe,
            epochAndIdle,
            alignedUnix,
            tabId,
            sequence,
            computeTargetHash64(method, pathnameAndSearch),
          );
        };
        activeContext = [epochLsb, clockOffsetSecs, mint];
        return mint;
      })
      .catch(() => null)
      .finally(() => {
        inflightInitPromise = null;
      });

    return inflightInitPromise;
  };

  const peekMinter = (): ApiHeaderMinter | null => {
    if (activeContext && !isContextFresh(activeContext)) {
      activeContext = null;
    }
    return activeContext ? activeContext[2] : null;
  };

  const readNextSeq = (): number => nextSequence;
  const raiseNextSeq = (floorSeq: number): void => {
    const normalized = floorSeq >>> 0;
    if (normalized > nextSequence && normalized < 0xffff_ffff) {
      nextSequence = normalized;
    }
  };

  return [ensureMinter, peekMinter, readNextSeq, raiseNextSeq] as const;
}
