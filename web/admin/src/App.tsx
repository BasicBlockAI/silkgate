import { useCallback, useEffect, useLayoutEffect, useState } from "preact/hooks";
import { adminApi, type AdminSessionStatus, getSavedAdminToken, saveAdminToken } from "./api/client";
import { Icon, Mark } from "./components/Controls";
import { Gateway } from "./components/Gateway";
import { SignIn } from "./components/SignIn";
import { LOCALES, type SupportedLocale, persistLocale, resolveInitialLocale } from "./i18n";

const THEME_KEY = "sg_admin_theme";
type Theme = "light" | "dark";

function initialTheme(): Theme {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    // Storage is optional in private browsing.
  }
  return matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function App() {
  const [locale, setLocale] = useState<SupportedLocale>(() => resolveInitialLocale());
  const [theme, setTheme] = useState<Theme>(initialTheme);
  const [session, setSession] = useState<AdminSessionStatus | null>(null);
  const [token, setToken] = useState("");
  const [offline, setOffline] = useState(false);
  const [expired, setExpired] = useState(false);
  const messages = LOCALES[locale];
  const { header } = messages;

  useLayoutEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.lang = locale;
    document.title = messages.appTitle;
  }, [theme, locale, messages]);

  const acceptSession = useCallback((status: AdminSessionStatus, candidate: string) => {
    const active = status.authenticated && status.auth_mode === "credentials_or_bearer" ? candidate : "";
    saveAdminToken(active);
    setToken(active);
    setSession(status);
    setExpired(false);
  }, []);

  const boot = useCallback(async () => {
    setOffline(false);
    const candidate = getSavedAdminToken();
    try {
      acceptSession(await adminApi.fetchSession(candidate), candidate);
    } catch {
      setOffline(true);
    }
  }, [acceptSession]);

  useEffect(() => {
    void boot();
  }, [boot]);

  const lock = useCallback((sessionExpired: boolean) => {
    saveAdminToken("");
    setToken("");
    setExpired(sessionExpired);
    setSession((current) => current && { ...current, authenticated: false });
  }, []);

  function switchTheme(next: Theme) {
    setTheme(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // The current tab still honors the selection.
    }
  }

  const preferences = (
    <div class="preferences">
      <div role="group" class="seg-group" aria-label={header.themeLabel}>
        {(["light", "dark"] as const).map((option) => {
          const name = option === "light" ? header.themeLight : header.themeDark;
          return (
            <button
              key={option}
              class="seg-btn"
              aria-pressed={theme === option}
              aria-label={name}
              title={name}
              onClick={() => switchTheme(option)}
            >
              <Icon name={option === "light" ? "sun" : "moon"} size={17} />
            </button>
          );
        })}
      </div>
      <div role="group" class="seg-group" aria-label={header.languageLabel}>
        {(["en", "zh-CN"] as const).map((option) => (
          <button
            key={option}
            class="seg-btn"
            lang={option}
            aria-pressed={locale === option}
            onClick={() => {
              setLocale(option);
              persistLocale(option);
            }}
          >
            {option === "en" ? LOCALES.en.header.languageEn : LOCALES["zh-CN"].header.languageZh}
          </button>
        ))}
      </div>
    </div>
  );

  return (
    <div class="shell">
      {session?.authenticated ? (
        <Gateway {...{ session, token, messages, preferences, lock, setLocale }} />
      ) : (
        <main class="entrance">
          <header>{preferences}</header>
          {session ? (
            <SignIn {...{ session, expired, messages }} onAuthenticated={acceptSession} />
          ) : (
            <div class="connecting" role="status">
              <Mark size={46} />
              {offline ? (
                <>
                  {messages.statusBanner.loadFailed}
                  <button class="btn" onClick={boot}>
                    {messages.ui.retry}
                  </button>
                </>
              ) : (
                header.loading
              )}
            </div>
          )}
        </main>
      )}
    </div>
  );
}
