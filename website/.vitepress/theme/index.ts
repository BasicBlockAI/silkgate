import DefaultTheme from "vitepress/theme";
import type { Theme } from "vitepress";
import SiteLayout from "./components/SiteLayout.vue";
import ArchitecturePage from "./components/ArchitecturePage.vue";
import HomeLanding from "./components/HomeLanding.vue";
import PlaygroundPage from "./components/PlaygroundPage.vue";
import "./custom.css";

const LOCALE_STORAGE_KEY = "silkgate_site_locale";

function isZhPathname(pathname: string): boolean {
  return pathname === "/zh" || pathname.startsWith("/zh/");
}

function writeSavedLocale(locale: "en" | "zh-CN"): void {
  try {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore private-mode storage restrictions.
  }
}

export default {
  extends: DefaultTheme,
  Layout: SiteLayout,
  enhanceApp({ app, router }) {
    app.component("ArchitecturePage", ArchitecturePage);
    app.component("HomeLanding", HomeLanding);
    app.component("PlaygroundPage", PlaygroundPage);

    if (typeof window === "undefined") {
      return;
    }

    // Persist menu choices before VitePress navigation or a full document reload.
    window.addEventListener(
      "click",
      (event: MouseEvent) => {
        const target = event.target as HTMLElement | null;
        const anchor = target?.closest?.("a[href]") as HTMLAnchorElement | null;
        if (!anchor) return;
        const inLangMenu = Boolean(
          anchor.closest(
            ".VPNavBarTranslations, .VPNavScreenTranslations, .VPNavBarExtra .translations",
          ),
        );
        if (!inLangMenu) {
          return;
        }
        try {
          const dest = new URL(anchor.href, window.location.origin);
          if (dest.origin === window.location.origin) {
            writeSavedLocale(isZhPathname(dest.pathname) ? "zh-CN" : "en");
          }
        } catch {
          // Ignore malformed hrefs.
        }
      },
      true,
    );

    // History navigation does not trigger a click or a before-route hook.
    router.onAfterRouteChange = () => {
      writeSavedLocale(isZhPathname(window.location.pathname) ? "zh-CN" : "en");
    };
  },
} satisfies Theme;
