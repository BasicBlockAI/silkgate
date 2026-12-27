/**
 * Authoritative compile-time typed Top-10 global visitor locale dictionary for the SilkGate Challenge Gate.
 *
 * Validated by `tsc --noEmit` (`satisfies Record<VisitorLocaleCode, ChallengeServerLocaleEntry>`) and
 * emitted to `web/challenge/locales.json` at build time so the Rust server negotiates `Accept-Language`
 * with zero client HTML bundle growth while keeping `.rs` source files 100% English.
 */

import type { ChallengeLocaleCopy } from "./types";

export type VisitorLocaleCode =
  | "en"
  | "zh-CN"
  | "zh-TW"
  | "ja"
  | "ko"
  | "es"
  | "fr"
  | "de"
  | "pt"
  | "ru";

export interface ChallengeServerLocaleEntry extends ChallengeLocaleCopy {
  readonly noscript: string;
}

export const VISITOR_LOCALES = {
  en: {
    verifying: "Verifying connection security…",
    confirm: "Verify you are human",
    footer: "Protected by SilkGate",
    failed: "Verification failed. Please reload.",
    legalDefault: "Legal",
    noscript: "Please enable JavaScript and WebAssembly to verify your browser.",
  },
  "zh-CN": {
    verifying: "正在安全核验连接环境…",
    confirm: "请点击确认您是真人访客",
    footer: "由 SilkGate 提供安全防护",
    failed: "安全核验未通过，请刷新重试",
    legalDefault: "法律声明",
    noscript: "请为浏览器启用 JavaScript 与 WebAssembly 以完成安全核验。",
  },
  "zh-TW": {
    verifying: "正在安全核驗連線環境…",
    confirm: "請點擊確認您是真人訪客",
    footer: "由 SilkGate 提供安全防護",
    failed: "安全核驗未通過，請重新整理再試",
    legalDefault: "法律聲明",
    noscript: "請在瀏覽器啟用 JavaScript 與 WebAssembly 以完成安全核驗。",
  },
  ja: {
    verifying: "接続のセキュリティを確認しています…",
    confirm: "人間であることを確認してください",
    footer: "SilkGate によるセキュリティ保護",
    failed: "確認に失敗しました。再読み込みしてください。",
    legalDefault: "法的情報",
    noscript: "続行するにはブラウザで JavaScript と WebAssembly を有効にしてください。",
  },
  ko: {
    verifying: "연결 보안을 확인하는 중…",
    confirm: "사람임을 확인해 주세요",
    footer: "SilkGate 보안 보호 적용 중",
    failed: "확인에 실패했습니다. 페이지를 새로고침 해 주세요.",
    legalDefault: "법적 고지",
    noscript: "계속하려면 브라우저에서 JavaScript 및 WebAssembly를 활성화해 주세요.",
  },
  es: {
    verifying: "Verificando la seguridad de la conexión…",
    confirm: "Verifica que eres humano",
    footer: "Protegido por SilkGate",
    failed: "Error de verificación. Recarga la página.",
    legalDefault: "Aviso legal",
    noscript: "Activa JavaScript y WebAssembly en tu navegador para continuar.",
  },
  fr: {
    verifying: "Vérification de la sécurité de la connexion…",
    confirm: "Vérifiez que vous êtes humain",
    footer: "Protégé par SilkGate",
    failed: "Échec de la vérification. Veuillez actualiser.",
    legalDefault: "Mentions légales",
    noscript: "Veuillez activer JavaScript et WebAssembly dans votre navigateur pour continuer.",
  },
  de: {
    verifying: "Verbindungssicherheit wird überprüft…",
    confirm: "Bestätigen Sie, dass Sie ein Mensch sind",
    footer: "Geschützt durch SilkGate",
    failed: "Überprüfung fehlgeschlagen. Bitte neu laden.",
    legalDefault: "Impressum",
    noscript: "Bitte aktivieren Sie JavaScript und WebAssembly, um fortzufahren.",
  },
  pt: {
    verifying: "Verificando a segurança da conexão…",
    confirm: "Confirme que você é humano",
    footer: "Protegido por SilkGate",
    failed: "Falha na verificação. Recarregue a página.",
    legalDefault: "Aviso legal",
    noscript: "Ative o JavaScript e o WebAssembly no navegador para continuar.",
  },
  ru: {
    verifying: "Проверка безопасности соединения…",
    confirm: "Подтвердите, что вы человек",
    footer: "Защищено SilkGate",
    failed: "Проверка не пройдена. Обновите страницу.",
    legalDefault: "Правовая информация",
    noscript: "Включите JavaScript и WebAssembly в браузере, чтобы продолжить.",
  },
} satisfies Record<VisitorLocaleCode, ChallengeServerLocaleEntry>;
