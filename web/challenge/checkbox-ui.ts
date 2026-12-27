/**
 * Accessible Level 2 Tactile Gate Pill inside a closed Shadow Root (Mouse, Touch, and WCAG Keyboard).
 *
 * Streams trusted full-viewport (`window`) pointer motion directly into `#![no_std]` WebAssembly
 * (`sg_cb_move` / `sg_cb_hit`) and drives smooth 4-state card choreography (`id` -> `ld` -> `ok` / `er`).
 */

import { navigateAfterChallengePass } from "./redirect-guard";
import type { ChallengeLocaleCopy, CheckboxPhysicalSample, VerifyApiResponse } from "./types";
import type { WasmProbeSealer } from "./wasm-bridge";

export type GateCardVisualState = "ld" | "id" | "ok" | "er";

const INPUT_KIND_MOUSE = 1;
const INPUT_KIND_TOUCH = 2;
const INPUT_KIND_KEYBOARD = 3;
const PASS_CONFIRM_DWELL_MS = 140;

export function focusAction(actionButton: HTMLButtonElement): void {
  try {
    actionButton.focus({ preventScroll: true });
  } catch {
    // Focus is optional in embedded browsers.
  }
}

export function mountClosedShadowCheckbox(
  actionButton: HTMLButtonElement,
  setGateState: (state: GateCardVisualState, labelText?: string) => void,
  probeSealer: WasmProbeSealer,
  copy: ChallengeLocaleCopy,
  returnToUrl: string,
  submitSample: (checkboxSample: CheckboxPhysicalSample) => Promise<VerifyApiResponse>,
): void {
  probeSealer.reset();
  setGateState("id", copy.confirm);
  focusAction(actionButton);

  const renderedAtMs = performance.now();
  let pressStartedAtMs = 0;
  let activePressKind = 0;
  let sawUntrustedPress = false;
  let isLocked = false;

  const handleViewportPointerMove = (event: PointerEvent): void => {
    if (!event.isTrusted || isLocked) return;
    for (const sample of event.getCoalescedEvents ? event.getCoalescedEvents() : [event]) {
      probeSealer.move(sample.clientX, sample.clientY);
    }
  };

  const listen = <K extends keyof GlobalEventHandlersEventMap>(
    target: EventTarget,
    eventName: K,
    handler: (event: GlobalEventHandlersEventMap[K]) => void,
    passive?: boolean,
  ): void => {
    target.addEventListener(eventName, handler as EventListener, passive ? { passive } : undefined);
  };

  listen(window, "pointermove", handleViewportPointerMove, true);

  listen(actionButton, "pointerdown", (event: PointerEvent) => {
    if (!isLocked) {
      if (!event.isTrusted) sawUntrustedPress = true;
      else {
        activePressKind = 1;
        pressStartedAtMs = performance.now();
      }
    }
  });

  const isActivationKey = (event: KeyboardEvent): boolean =>
    event.key === " " || event.key === "Enter";

  listen(actionButton, "keydown", (event: KeyboardEvent) => {
    if (!isLocked && isActivationKey(event)) {
      if (!event.isTrusted) sawUntrustedPress = true;
      else if (activePressKind !== 2) {
        activePressKind = 2;
        pressStartedAtMs = performance.now();
      }
    }
  });

  const completeInteraction = async (
    inputKind: number,
    isTrustedRelease: boolean,
    clientX: number,
    clientY: number,
    assistiveFlag: number,
  ): Promise<void> => {
    if (isLocked) return;
    isLocked = true;
    setGateState("ld", copy.verifying);

    const nowMs = performance.now();
    const reactionMs = Math.max(0, (nowMs - renderedAtMs) | 0);
    const holdMs = pressStartedAtMs > 0 ? Math.max(0, (nowMs - pressStartedAtMs) | 0) : 0;
    const rect = actionButton.getBoundingClientRect();

    const pairedBit =
      inputKind === INPUT_KIND_KEYBOARD
        ? activePressKind === 2 || assistiveFlag > 0
        : activePressKind === 1;
    const flags =
      (!sawUntrustedPress && isTrustedRelease ? 2 : 0) | (pairedBit ? 1 : 0) | assistiveFlag;

    let passed = false;
    try {
      const verifyResponse = await submitSample([
        reactionMs,
        holdMs,
        ((clientX - rect.left) * 16) | 0,
        ((clientY - rect.top) * 16) | 0,
        (rect.width * 16) | 0,
        (rect.height * 16) | 0,
        (inputKind << 8) | flags,
      ]);
      passed = verifyResponse.status === "passed" && navigator.cookieEnabled !== false;
    } catch {}

    window.removeEventListener("pointermove", handleViewportPointerMove);
    if (passed) {
      setGateState("ok");
      await new Promise((resolve) => setTimeout(resolve, PASS_CONFIRM_DWELL_MS));
      if (navigateAfterChallengePass(returnToUrl)) return;
    }
    setGateState("er", copy.failed);
  };

  listen(actionButton, "pointerup", (event: PointerEvent) => {
    void completeInteraction(
      event.pointerType === "touch" ? INPUT_KIND_TOUCH : INPUT_KIND_MOUSE,
      event.isTrusted,
      event.clientX,
      event.clientY,
      0,
    );
  });

  listen(actionButton, "keyup", (event: KeyboardEvent) => {
    if (isActivationKey(event)) {
      void completeInteraction(INPUT_KIND_KEYBOARD, event.isTrusted, 0, 0, 0);
    }
  });

  listen(actionButton, "click", (event: MouseEvent) => {
    if (event.detail === 0 && !activePressKind && !isLocked) {
      void completeInteraction(INPUT_KIND_KEYBOARD, event.isTrusted, 0, 0, 4);
    }
  });
}
