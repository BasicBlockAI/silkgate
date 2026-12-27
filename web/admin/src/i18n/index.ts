import { enMessages } from "./en";
import type { AdminLocaleMessages } from "./types";
import { zhCnMessages } from "./zh-CN";

export type SupportedLocale = "en" | "zh-CN";

const STORAGE_KEY = "sg_admin_locale";

export const LOCALES: Record<SupportedLocale, AdminLocaleMessages> = {
  en: enMessages,
  "zh-CN": zhCnMessages,
};

export function hasSavedLocalePreference(): boolean {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    return saved === "en" || saved === "zh-CN";
  } catch {
    return false;
  }
}

export function resolveInitialLocale(serverDefault?: string): SupportedLocale {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "en" || saved === "zh-CN") return saved;
  } catch {
    // Ignore restricted storage environments.
  }
  if (serverDefault === "en" || serverDefault === "zh-CN") {
    return serverDefault;
  }
  const browser = (typeof navigator !== "undefined" ? navigator.language : "en").toLowerCase();
  return browser.startsWith("zh") ? "zh-CN" : "en";
}

export function persistLocale(locale: SupportedLocale): void {
  try {
    localStorage.setItem(STORAGE_KEY, locale);
  } catch {
    // Ignore storage write errors.
  }
}
