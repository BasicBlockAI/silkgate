/**
 * `#![no_std]` WASM bridge, hourly `sdk-init` key-schedule cache, and domain-scoped URL filter
 * for SilkGate's Per-Request Dynamic API Shield (`/__silkgate/sdk.js`).
 */

import { canonicalizeHostname, computeTargetHash64 } from "./target-hash";

export interface SdkInitResponse {
  readonly epoch_lsb: number;
  readonly server_unix: number;
  readonly k0_hex: string;
  readonly k1_hex: string;
  readonly map_hex: string;
  readonly prog_lo_hex: string;
  readonly prog_hi_hex: string;
  readonly domains?: readonly string[];
  readonly ticket?: string;
  readonly ticket_ttl?: number;
}

export interface ResolvedApiTarget {
  readonly host: string;
  readonly pathAndQuery: string;
  readonly crossOrigin: boolean;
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

export type ApiHeaderMinter = (method: string, target: ResolvedApiTarget) => string;

type InternalSigningContext = readonly [
  epochLsb: number,
  clockOffsetSecs: number,
  mint: ApiHeaderMinter,
  ticketRefreshAtUnix: number,
];

const INTERNAL_PREFIX = "/__silkgate/";
const MAX_IDLE_SECS = 0x7fff;

const parseHex64 = (hex: string): bigint => BigInt(`0x${hex}`);

export function normalizeAllowedDomains(rawList: Iterable<string>): string[] {
  const seen = new Set<string>();
  for (const item of rawList) {
    const cleaned = item.trim().replace(/^\.+|\.+$/g, "").toLowerCase();
    if (cleaned) {
      seen.add(cleaned);
    }
  }
  return Array.from(seen);
}

export function domainScopeMatchesHost(domain: string, canonicalHost: string): boolean {
  return (
    canonicalHost === domain ||
    (canonicalHost.length > domain.length && canonicalHost.endsWith(`.${domain}`))
  );
}

/**
 * Resolves `rawUrl` against `currentLocationHref` for same-origin callers.
 */
export function resolveSameOriginApiTarget(
  rawUrl: string | URL,
  currentLocationHref: string,
  currentOrigin: string,
): string | null {
  const resolved = resolveSignableApiTarget(rawUrl, currentLocationHref, currentOrigin, [], null);
  return resolved && !resolved.crossOrigin ? resolved.pathAndQuery : null;
}

/**
 * Resolves `rawUrl` into a signable target strictly when the destination is either same-origin
 * or belongs to the gateway's authorized sibling signing domains (skipping `/__silkgate/*` and
 * all third-party origins so S3/OSS/analytics CORS preflights are never touched).
 */
export function resolveSignableApiTarget(
  rawUrl: string | URL,
  currentLocationHref: string,
  currentOrigin: string,
  allowedDomains: readonly string[],
  sdkScriptOrigin: string | null,
): ResolvedApiTarget | null {
  try {
    const parsed = new URL(String(rawUrl), currentLocationHref);
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.pathname.startsWith(INTERNAL_PREFIX)
    ) {
      return null;
    }
    const host = canonicalizeHostname(parsed.hostname);
    const pathAndQuery = `${parsed.pathname}${parsed.search}`;
    if (parsed.origin === currentOrigin) {
      return { host, pathAndQuery, crossOrigin: false };
    }
    if (currentOrigin.startsWith("https:") && parsed.protocol !== "https:") {
      return null;
    }
    const matchesScriptOrigin = sdkScriptOrigin !== null && parsed.origin === sdkScriptOrigin;
    const matchesScope = allowedDomains.some((domain) => domainScopeMatchesHost(domain, host));
    if (!matchesScriptOrigin && !matchesScope) {
      return null;
    }
    return { host, pathAndQuery, crossOrigin: true };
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
 * server clock-offset alignment, cross-origin ticket attachment, and monotonic per-tab sequence counters.
 */
export function createSigningSessionController(
  rawFetch: typeof fetch,
  globalObject: unknown,
  tabId: number,
  initialSequence: number,
  nowMs: () => number,
  getLastHumanActiveMs: () => number,
  sdkEndpointBase: string = INTERNAL_PREFIX,
  crossOriginSdkEndpoint: boolean = false,
  onDomainsUpdated?: (domains: readonly string[]) => void,
  onInitSettled?: () => void,
) {
  const internalFetchOptions: RequestInit = {
    credentials: crossOriginSdkEndpoint ? "include" : "same-origin",
    cache: "no-store",
  };
  let nextSequence = Math.max(1, initialSequence >>> 0);
  if (nextSequence >= 0xffff_ffff) {
    nextSequence = 1;
  }
  let cachedWasmInvokerPromise: Promise<WasmSignInvoker> | null = null;
  let activeContext: InternalSigningContext | null = null;
  let inflightInitPromise: Promise<ApiHeaderMinter | null> | null = null;

  const nowSecs = (): number => Math.floor(nowMs() / 1000);
  const isContextFresh = (ctx: InternalSigningContext): boolean => {
    const alignedUnix = nowSecs() + ctx[1];
    return (
      (((alignedUnix / 3600) & 0xff) === ctx[0]) &&
      (ctx[3] === 0 || alignedUnix < ctx[3])
    );
  };

  const getWasmInvoker = (): Promise<WasmSignInvoker> => {
    if (!cachedWasmInvokerPromise) {
      cachedWasmInvokerPromise = rawFetch(`${sdkEndpointBase}probe.wasm`, internalFetchOptions)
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
      rawFetch(`${sdkEndpointBase}sdk-init`, internalFetchOptions),
      getWasmInvoker(),
    ])
      .then(async ([initResponse, invokeWasm]) => {
        if (!initResponse.ok) {
          return null;
        }
        const material = (await initResponse.json()) as SdkInitResponse;
        if (material.domains?.length && onDomainsUpdated) {
          onDomainsUpdated(material.domains);
        }
        const apiTicket = typeof material.ticket === "string" ? material.ticket.trim() : "";
        const ticketRefreshAtUnix =
          apiTicket && typeof material.ticket_ttl === "number" && material.ticket_ttl > 0
            ? material.server_unix + Math.max(15, material.ticket_ttl - 10)
            : 0;
        const clockOffsetSecs = material.server_unix - nowSecs();
        const epochLsb = material.epoch_lsb & 0xff;
        const [keyK0, keyK1, opcodeMapLe, programLoLe, programHiLe] = [
          material.k0_hex,
          material.k1_hex,
          material.map_hex,
          material.prog_lo_hex,
          material.prog_hi_hex,
        ].map(parseHex64);

        const mint: ApiHeaderMinter = (method: string, target: ResolvedApiTarget): string => {
          const idleSecs = Math.min(
            MAX_IDLE_SECS,
            Math.max(0, ((nowMs() - getLastHumanActiveMs()) / 1000) | 0),
          );
          const alignedUnix = Math.max(0, nowSecs() + clockOffsetSecs) >>> 0;
          const epochAndIdle = (epochLsb << 16) | (idleSecs & MAX_IDLE_SECS);
          const sequence = nextSequence >>> 0;
          nextSequence = nextSequence >= 0xffff_fffe ? 1 : nextSequence + 1;
          const signatureHex = invokeWasm(
            keyK0,
            keyK1,
            opcodeMapLe,
            programLoLe,
            programHiLe,
            epochAndIdle,
            alignedUnix,
            tabId,
            sequence,
            computeTargetHash64(method, target.pathAndQuery, target.host),
          );
          if (!signatureHex) {
            return "";
          }
          return target.crossOrigin && apiTicket ? `${apiTicket}.${signatureHex}` : signatureHex;
        };
        activeContext = [epochLsb, clockOffsetSecs, mint, ticketRefreshAtUnix];
        return mint;
      })
      .catch(() => null)
      .finally(() => {
        inflightInitPromise = null;
        onInitSettled?.();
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
