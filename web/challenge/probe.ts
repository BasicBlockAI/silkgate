/**
 * SilkGate Visitor Gate Entrypoint (`< 4 KB` gzipped HTML budget, `200 ms` zero-flash CSS reveal).
 *
 * Orchestrates closed Shadow-DOM isolation, `#![no_std]` WASM 64-byte sealed verification,
 * graceful escalation to the accessible Level 2 Tactile Gate Pill, optional support/legal footer,
 * and `location.replace` redirect.
 */

import { type GateCardVisualState, focusAction, mountClosedShadowCheckbox } from "./checkbox-ui";
import { navigateAfterChallengePass } from "./redirect-guard";
import type {
  ChallengeBoot,
  ChallengeLocaleCopy,
  CheckboxPhysicalSample,
  VerifyApiResponse,
} from "./types";
import { createWasmProbeSealer } from "./wasm-bridge";

const STATE_ICON_PATHS: Record<GateCardVisualState, string> = {
  ld: "M13 8a5 5 0 1 1-1.5-3.5",
  id: "M4.7 9.5a3.4 3.4 0 1 1 4.8-4.8M7 7l5 1.6-2 1.4-1.4 2Z",
  ok: "m4.2 8.2 2.6 2.6 5-5.2",
  er: "M12.3 8A4.3 4.3 0 1 1 11 5M12.5 3.4V6H9.9",
};

const SHADOW_CARD_TEMPLATE =
  '<style>main{--c:var(--ac);--t:#6366f120;width:min(312px,86vw);padding:16px;border:1px solid var(--bd);border-top:2.5px solid var(--c);border-radius:15px;background:var(--cd);box-shadow:0 8px 24px -8px #0004}.ok{--c:#10b981;--t:#10b98122}.er{--c:#f43f5e;--t:#f43f5e22;animation:k .2s}header,button{display:flex;align-items:center;gap:10px}header{margin-bottom:12px;font-weight:600}header svg{color:var(--ac)}header::after{content:"";margin-left:auto;width:7px;height:7px;border-radius:50%;background:var(--c);box-shadow:0 0 0 3px var(--t)}.ld header::after{animation:p 1s infinite}a,button{color:inherit}button{width:100%;padding:9px 11px;border:1px solid var(--bd);border-radius:11px;background:var(--bg);font:inherit;text-align:left;cursor:pointer}button:enabled:hover{border-color:var(--c)}button:focus-visible{outline:2px solid var(--c)}.ok button,.er button{border-color:var(--c);background:var(--t)}span{width:30px;height:30px;border-radius:8px;background:var(--t);color:var(--c);display:grid;place-items:center;flex:none}.ok span{background:var(--c);color:#fff}svg{width:16px;height:16px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}.ld span svg{animation:r .7s linear infinite}b{font:inherit}footer{margin-top:12px;padding-top:9px;overflow-wrap:anywhere;border-top:1px solid var(--bd);font-size:12px;color:var(--mu)}@keyframes r{to{rotate:1turn}}@keyframes p{50%{opacity:.3}}@keyframes k{25%{translate:-3px}75%{translate:3px}}@media(prefers-reduced-motion:reduce){*,header:after{animation:none!important}}</style><main class=ld><header><svg viewBox="0 0 16 16" aria-hidden=true><path d="M3.2 12.6V7.4a4.8 4.8 0 0 1 9.6 0v5.2M6.2 14.4c0-1.6 3.6-2.2 3.6-3.9S6.7 8.7 9 6.5"/></svg>SilkGate</header><div role=status><button role=checkbox><span aria-hidden=true><svg viewBox="0 0 16 16"><path></path></svg></span><b></b></button></div><footer></footer></main>';

void (async () => {
  const getDocNode = (id: string): HTMLElement | null => document.getElementById(id);
  const hostElement = getDocNode("sg-host");
  const bootScriptNode = getDocNode("sg-boot");
  if (!hostElement || !bootScriptNode) return;

  let boot: ChallengeBoot;
  try {
    boot = JSON.parse(bootScriptNode.textContent || "{}") as ChallengeBoot;
  } catch {
    return;
  }
  const copy = boot.copy as ChallengeLocaleCopy | undefined;
  if (!boot.token || !copy) return;

  const shadowRoot = hostElement.attachShadow({ mode: "closed" });
  shadowRoot.innerHTML = SHADOW_CARD_TEMPLATE;

  const [cardElement, actionButton, actionLabel, iconPath, footerNode] = [
    "main",
    "button",
    "b",
    "span path",
    "footer",
  ].map((selector) => shadowRoot.querySelector(selector)) as [
    HTMLElement,
    HTMLButtonElement,
    HTMLElement,
    SVGPathElement | null,
    HTMLElement | null,
  ];
  if (!iconPath || !footerNode) return;
  footerNode.textContent = copy.footer;

  const setGateState = (state: GateCardVisualState, labelText?: string): void => {
    if (state !== "ld") hostElement.className = "v";
    cardElement.className = state;
    iconPath.setAttribute("d", STATE_ICON_PATHS[state]);
    actionButton.disabled = state !== "id" && state !== "er";
    actionButton.setAttribute("aria-checked", String(state === "ok"));
    if (labelText) actionLabel.textContent = labelText;
    if (state === "er") {
      actionButton.removeAttribute("role");
      actionButton.removeAttribute("aria-checked");
      actionButton.onclick = () => location.reload();
      focusAction(actionButton);
    }
  };

  for (const [href, label, newTab] of [
    [boot.contact_email && `mailto:${boot.contact_email}`, boot.contact_email, 0],
    [boot.legal_url, boot.legal_label || copy.legalDefault, 1],
  ] as const) {
    if (href && label) {
      const linkNode = document.createElement("a");
      linkNode.href = href;
      linkNode.textContent = label;
      if (newTab) {
        linkNode.target = "_blank";
        linkNode.rel = "noopener";
      }
      footerNode.append(" · ", linkNode);
    }
  }

  const showError = (): void => setGateState("er", copy.failed);
  setGateState("ld", copy.verifying);

  try {
    const probeSealer = await createWasmProbeSealer(boot.wasm_b64, cardElement);

    const submitChallenge = async (
      challenge: ChallengeBoot,
      checkboxSample: CheckboxPhysicalSample | null,
    ): Promise<VerifyApiResponse> => {
      const response = await fetch("/__silkgate/verify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          challenge_token: challenge.token,
          sealed_proof_hex: await probeSealer(challenge, checkboxSample),
        }),
      });
      return (await response.json()) as VerifyApiResponse;
    };

    const renderCheckbox = (challenge: ChallengeBoot): void =>
      mountClosedShadowCheckbox(
        actionButton,
        setGateState,
        probeSealer,
        copy,
        boot.return_to,
        (sample) => submitChallenge(challenge, sample),
      );

    if (boot.level === 2) {
      renderCheckbox(boot);
      return;
    }

    const verifyResult = await submitChallenge(boot, null);
    if (verifyResult.status === "passed") {
      if (!navigateAfterChallengePass(boot.return_to)) showError();
    } else if (verifyResult.status === "escalate" && verifyResult.challenge) {
      renderCheckbox(verifyResult.challenge);
    } else {
      showError();
    }
  } catch {
    showError();
  }
})();
