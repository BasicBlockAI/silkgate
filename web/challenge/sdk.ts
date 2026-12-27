/**
 * Opt-in zero-backend-code Per-Request Dynamic API Shield (`/__silkgate/sdk.js`).
 *
 * Wraps same-origin `window.fetch` and `XMLHttpRequest` to stamp one-time `X-Silkgate-Sig`
 * headers sealed inside `#![no_std]` WebAssembly (`probe.wasm`), leaving cross-origin CORS
 * requests (`S3`, `CDN`, analytics) completely untouched.
 */

import {
  type ApiHeaderMinter,
  createSigningSessionController,
  resolveSameOriginApiTarget,
} from "./sdk-signer";

type XhrRequestMeta = readonly [method: string, target: string | null, isAsync: boolean];

export interface SdkHostWindow {
  fetch: typeof fetch;
  readonly location: { readonly href: string; readonly origin: string };
  readonly crypto: Pick<Crypto, "getRandomValues">;
  readonly sessionStorage?: Pick<Storage, "getItem" | "setItem">;
  readonly XMLHttpRequest?: { prototype: XMLHttpRequest };
  addEventListener: (
    type: string,
    listener: () => void,
    options?: AddEventListenerOptions,
  ) => void;
  __silkgateSdkActive?: boolean;
  __silkgateDisableAutoInstall?: boolean;
}

const SIG_HEADER_NAME = "X-Silkgate-Sig";
const TAB_LEASE_KEY = "__sg_tab_lease";
const HUMAN_ACTIVITY_EVENTS = "pointerdown,pointermove,keydown,wheel,touchstart".split(",");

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
  const resolveTarget = (url: string | URL): string | null =>
    resolveSameOriginApiTarget(url, location.href, location.origin);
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
    const rawUrl = typeof input === "string" || input instanceof URL ? input : (input as Request).url;
    const sameOriginTarget = resolveTarget(rawUrl);
    if (!sameOriginTarget) {
      return originalFetch(input, init);
    }

    const method = init?.method ?? (isRequestObj ? input.method : "GET");

    const executeSignedFetch = async (forceRefresh: boolean): Promise<Response> => {
      const minter = await ensureMinter(forceRefresh);
      if (!minter) {
        return originalFetch(input, init);
      }
      const signatureHex = minter(method, sameOriginTarget);
      const mergedHeaders = new Headers(
        init?.headers ?? (isRequestObj ? input.headers : undefined),
      );
      if (signatureHex) {
        mergedHeaders.set(SIG_HEADER_NAME, signatureHex);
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
    xhrMetaMap.set(this, [method || "GET", resolveTarget(url), asyncFlag !== false]);
    originalXhrOpen.call(this, method, url, Boolean(asyncFlag), username ?? null, password ?? null);
  };

  xhrProto.send = function (
    this: XMLHttpRequest,
    body?: Document | XMLHttpRequestBodyInit | null,
  ): void {
    const meta = xhrMetaMap.get(this);
    const target = meta?.[1];
    if (!meta || !target) {
      originalXhrSend.call(this, body);
      return;
    }
    const stampAndSend = (minter: ApiHeaderMinter | null): void => {
      const signatureHex = minter ? minter(meta[0], target) : "";
      if (signatureHex) {
        try {
          this.setRequestHeader(SIG_HEADER_NAME, signatureHex);
        } catch {}
      }
      originalXhrSend.call(this, body);
    };

    const readyMinter = peekMinter();
    if (readyMinter || !meta[2]) {
      stampAndSend(readyMinter);
      return;
    }
    void ensureMinter(false).then(stampAndSend);
  };
}

if (
  typeof window !== "undefined" &&
  !(window as unknown as SdkHostWindow).__silkgateDisableAutoInstall
) {
  installDynamicApiShield();
}
