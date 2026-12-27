/**
 * Post-verification navigation guard shared by Level 1 Silent (`probe.ts`) and
 * Level 2 Checkbox (`checkbox-ui.ts`) flows.
 *
 * Prevents infinite reload loops when a browser has disabled cookies (`navigator.cookieEnabled === false`)
 * or when a misconfigured upstream proxy strips `Set-Cookie` / sets `Secure` over plain HTTP.
 */

export interface RedirectHostWindow {
  readonly location: {
    readonly href: string;
    replace: (url: string) => void;
  };
  readonly navigator?: {
    readonly cookieEnabled?: boolean;
  };
  readonly sessionStorage?: Pick<Storage, "getItem" | "setItem">;
}

export function navigateAfterChallengePass(
  returnToUrl: string,
  hostWindow: RedirectHostWindow = window,
  nowMs: () => number = Date.now,
): boolean {
  if (hostWindow.navigator?.cookieEnabled === false) return false;

  const destination = returnToUrl || hostWindow.location.href;
  const currentMs = nowMs();
  let nextCount = 1;

  try {
    const rawSaved = hostWindow.sessionStorage?.getItem("__sg_nav");
    if (rawSaved) {
      const [savedTarget, savedCount, savedAtMs] = JSON.parse(rawSaved) as [string, number, number];
      const elapsedMs = currentMs - savedAtMs;
      if (savedTarget === destination && savedCount > 0 && elapsedMs >= 0 && elapsedMs <= 8_000) {
        if (savedCount >= 2) return false;
        nextCount = savedCount + 1;
      }
    }
    hostWindow.sessionStorage?.setItem(
      "__sg_nav",
      JSON.stringify([destination, nextCount, currentMs]),
    );
  } catch {
    // Private-browsing environments that block sessionStorage proceed with a standard single redirect.
  }

  hostWindow.location.replace(destination);
  return true;
}
