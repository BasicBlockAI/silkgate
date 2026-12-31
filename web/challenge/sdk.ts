/**
 * Opt-in zero-backend-code Per-Request Dynamic API Shield (`/__silkgate/sdk.js`).
 *
 * Wraps `window.fetch` and `XMLHttpRequest` for same-origin and authorized sibling-subdomain
 * API endpoints to stamp one-time `X-Silkgate-Sig` headers sealed inside `#![no_std]` WebAssembly
 * (`probe.wasm`), leaving third-party CORS requests (`S3`, `OSS`, `CDN`, analytics) untouched.
 */

import {
  type ApiHeaderMinter,
  type ResolvedApiTarget,
  createSigningSessionController,
  normalizeAllowedDomains,
  resolveSignableApiTarget,
} from "./sdk-signer";

type XhrRequestMeta = readonly [
  method: string,
  rawUrl: string | URL,
  isAsync: boolean,
];

export interface SdkScriptTagLike {
  readonly src?: string;
  getAttribute?: (name: string) => string | null;
}

export interface SdkHostWindow {
  fetch: typeof fetch;
  readonly location: { readonly href: string; readonly origin: string };
  readonly crypto: Pick<Crypto, "getRandomValues">;
  readonly sessionStorage?: Pick<Storage, "getItem" | "setItem">;
  readonly XMLHttpRequest?: { prototype: XMLHttpRequest };
  readonly document?: { readonly currentScript?: SdkScriptTagLike | null };
  addEventListener: (
    type: string,
    listener: () => void,
    options?: AddEventListenerOptions,
  ) => void;
  __sgDomains?: readonly string[];
  __silkgateSdkActive?: boolean;
  __silkgateDisableAutoInstall?: boolean;
}

const SIG_HEADER_NAME = "X-Silkgate-Sig";
const INTERNAL_PREFIX = "/__silkgate/";
const TAB_LEASE_KEY = "__sg_tab_lease";
const HUMAN_ACTIVITY_EVENTS = "pointerdown,pointermove,keydown,wheel,touchstart".split(",");

const bootCurrentScript: SdkScriptTagLike | null =
  typeof document !== "undefined"
    ? ((document.currentScript as unknown as SdkScriptTagLike | null) ?? null)
    : null;

function consumeStoredTabLease(hostWindow: SdkHostWindow): [number, number] | null {
  try {
    const storage = hostWindow.sessionStorage;
    const raw = storage?.getItem(TAB_LEASE_KEY);
    if (!raw) {
      return null;
    }
    storage?.setItem(TAB_LEASE_KEY, "");
    const [tabHex = "", seqHex = ""] = raw.split(":");
    const tabId = parseInt(tabHex, 16) >>> 0;
    const initialSequence = parseInt(seqHex, 16) >>> 0;
    if (tabId > 0 && initialSequence >= 1 && initialSequence < 0xffff_ffff) {
      return [tabId, initialSequence];
    }
  } catch {}
  return null;
}

function resolveScriptEndpointConfig(
  hostWindow: SdkHostWindow,
  scriptTag: SdkScriptTagLike | null,
): readonly [endpointBase: string, crossOriginOrigin: string | null, attrDomains: string[]] {
  const rawAttr = scriptTag?.getAttribute?.("data-domains") ?? "";
  const attrDomains = rawAttr ? rawAttr.split(",") : [];
  const rawSrc = scriptTag?.src?.trim() ?? "";
  if (!rawSrc) {
    return [INTERNAL_PREFIX, null, attrDomains];
  }
  try {
    const parsed = new URL(rawSrc, hostWindow.location.href);
    if (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.origin !== hostWindow.location.origin &&
      (!hostWindow.location.origin.startsWith("https:") || parsed.protocol === "https:")
    ) {
      return [`${parsed.origin}${INTERNAL_PREFIX}`, parsed.origin, attrDomains];
    }
  } catch {}
  return [INTERNAL_PREFIX, null, attrDomains];
}

function isCrossOriginHttpCandidate(
  rawUrl: string | URL,
  currentLocationHref: string,
  currentOrigin: string,
): boolean {
  try {
    const parsed = new URL(String(rawUrl), currentLocationHref);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      parsed.origin !== currentOrigin &&
      (!currentOrigin.startsWith("https:") || parsed.protocol === "https:")
    );
  } catch {
    return false;
  }
}

export function installDynamicApiShield(
  hostWindow: SdkHostWindow = window as unknown as SdkHostWindow,
  nowMs: () => number = Date.now,
): void {
  if (hostWindow.__silkgateSdkActive) {
    return;
  }
  hostWindow.__silkgateSdkActive = true;

  const originalFetch = hostWindow.fetch.bind(hostWindow);
  const { location } = hostWindow;
  const activeScript = hostWindow.document?.currentScript ?? bootCurrentScript;
  const [sdkEndpointBase, sdkCrossOrigin, attrDomains] = resolveScriptEndpointConfig(
    hostWindow,
    activeScript,
  );
  let sdkDomainsKnown =
    Array.isArray(hostWindow.__sgDomains) || sdkCrossOrigin !== null || attrDomains.length > 0;
  let allowedDomains = normalizeAllowedDomains([
    ...(hostWindow.__sgDomains ?? []),
    ...attrDomains,
  ]);
  const mergeDomains = (extraDomains: readonly string[]): void => {
    allowedDomains = normalizeAllowedDomains([...allowedDomains, ...extraDomains]);
  };
  const markInitSettled = (): void => {
    sdkDomainsKnown = true;
  };
  const resolveTarget = (url: string | URL): ResolvedApiTarget | null =>
    resolveSignableApiTarget(url, location.href, location.origin, allowedDomains, sdkCrossOrigin);

  const restoredLease = consumeStoredTabLease(hostWindow);
  let tabId = restoredLease ? restoredLease[0] : 0;
  if (!tabId) {
    const randomBuffer = new Uint32Array(1);
    hostWindow.crypto.getRandomValues(randomBuffer);
    tabId = (randomBuffer[0] || 1) >>> 0;
  }

  let lastHumanActiveMs = nowMs();
  const markHumanActivity = (): void => {
    lastHumanActiveMs = nowMs();
  };
  for (const eventName of HUMAN_ACTIVITY_EVENTS) {
    hostWindow.addEventListener(eventName, markHumanActivity, { passive: true, capture: true });
  }

  const [ensureMinter, peekMinter, readNextSeq, raiseNextSeq] = createSigningSessionController(
    originalFetch,
    hostWindow,
    tabId,
    restoredLease ? restoredLease[1] : 1,
    nowMs,
    () => lastHumanActiveMs,
    sdkEndpointBase,
    sdkCrossOrigin !== null,
    mergeDomains,
    markInitSettled,
  );

  hostWindow.addEventListener("pagehide", () => {
    try {
      hostWindow.sessionStorage?.setItem(
        TAB_LEASE_KEY,
        `${tabId.toString(16)}:${readNextSeq().toString(16)}`,
      );
    } catch {}
  });
  hostWindow.addEventListener("pageshow", () => {
    const resumed = consumeStoredTabLease(hostWindow);
    if (resumed && resumed[0] === tabId) {
      raiseNextSeq(resumed[1]);
    }
  });

  // Pre-warm signing material asynchronously on load so interactive XHR/fetch calls incur 0ms handshake wait.
  void ensureMinter(false);

  hostWindow.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const isRequestObj = typeof Request !== "undefined" && input instanceof Request;
    const rawUrl =
      typeof input === "string" || input instanceof URL ? input : (input as Request).url;
    let target = resolveTarget(rawUrl);
    if (
      !target &&
      !sdkDomainsKnown &&
      isCrossOriginHttpCandidate(rawUrl, location.href, location.origin)
    ) {
      await ensureMinter(false);
      target = resolveTarget(rawUrl);
    }
    if (!target) {
      return originalFetch(input, init);
    }

    const method = init?.method ?? (isRequestObj ? input.method : "GET");

    const executeSignedFetch = async (forceRefresh: boolean): Promise<Response> => {
      const minter = await ensureMinter(forceRefresh);
      if (!minter) {
        return originalFetch(input, init);
      }
      const signatureHeader = minter(method, target);
      const mergedHeaders = new Headers(
        init?.headers ?? (isRequestObj ? input.headers : undefined),
      );
      if (signatureHeader) {
        mergedHeaders.set(SIG_HEADER_NAME, signatureHeader);
      }
      return originalFetch(input, { ...init, headers: mergedHeaders });
    };

    const firstResponse = await executeSignedFetch(false);
    const canRetryOnce =
      (firstResponse.status === 403 || firstResponse.status === 401) &&
      firstResponse.headers.get("x-silkgate-sig-error") === "1" &&
      !(isRequestObj && input.bodyUsed);
    return canRetryOnce ? executeSignedFetch(true) : firstResponse;
  };

  if (!hostWindow.XMLHttpRequest) {
    return;
  }
  const xhrProto = hostWindow.XMLHttpRequest.prototype;
  const originalXhrOpen = xhrProto.open;
  const originalXhrSend = xhrProto.send;
  const xhrMetaMap = new WeakMap<XMLHttpRequest, XhrRequestMeta>();

  xhrProto.open = function (
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    asyncFlag: boolean = true,
    username?: string | null,
    password?: string | null,
  ): void {
    xhrMetaMap.set(this, [method || "GET", url, asyncFlag !== false]);
    originalXhrOpen.call(this, method, url, Boolean(asyncFlag), username ?? null, password ?? null);
  };

  xhrProto.send = function (
    this: XMLHttpRequest,
    body?: Document | XMLHttpRequestBodyInit | null,
  ): void {
    const meta = xhrMetaMap.get(this);
    if (!meta) {
      originalXhrSend.call(this, body);
      return;
    }
    const stampAndSend = (minter: ApiHeaderMinter | null, target: ResolvedApiTarget | null): void => {
      const signatureHeader = minter && target ? minter(meta[0], target) : "";
      if (signatureHeader) {
        try {
          this.setRequestHeader(SIG_HEADER_NAME, signatureHeader);
        } catch {}
      }
      originalXhrSend.call(this, body);
    };

    const immediateTarget = resolveTarget(meta[1]);
    if (!immediateTarget) {
      if (
        !sdkDomainsKnown &&
        meta[2] &&
        isCrossOriginHttpCandidate(meta[1], location.href, location.origin)
      ) {
        void ensureMinter(false).then((minter) => stampAndSend(minter, resolveTarget(meta[1])));
        return;
      }
      originalXhrSend.call(this, body);
      return;
    }

    const readyMinter = peekMinter();
    if (readyMinter || !meta[2]) {
      stampAndSend(readyMinter, immediateTarget);
      return;
    }
    void ensureMinter(false).then((minter) => stampAndSend(minter, immediateTarget));
  };
}

if (
  typeof window !== "undefined" &&
  !(window as unknown as SdkHostWindow).__silkgateDisableAutoInstall
) {
  installDynamicApiShield();
}
