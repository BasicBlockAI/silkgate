import { useEffect, useRef, useState } from "preact/hooks";
import { adminApi, type AdminSessionStatus, LoginRateLimitedError, UnauthorizedError } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { CopyButton, Icon, Mark } from "./Controls";
import { useCooldown } from "./useCooldown";

export const DEFAULT_USERNAME = "sgadmin";

interface SignInProps {
  messages: AdminLocaleMessages;
  session: AdminSessionStatus;
  expired: boolean;
  onAuthenticated: (session: AdminSessionStatus, token: string) => void;
}

export function SignIn({ messages, session, expired, onAuthenticated }: SignInProps) {
  const { auth, ui } = messages;
  const recoveryCommand = auth.recoveryCommand;
  const [visible, setVisible] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<"invalid" | "invalidToken" | "expired" | "offline" | null>(
    expired ? "expired" : null,
  );
  const { remaining, coolingDown, startCooldown } = useCooldown();
  const password = useRef<HTMLInputElement>(null);

  useEffect(() => password.current?.focus(), []);

  async function submit(event: SubmitEvent, bearer: boolean) {
    event.preventDefault();
    if (pending || coolingDown) return;
    // FormData also picks up password-manager fills without input events.
    const fields = new FormData(event.currentTarget as HTMLFormElement);
    const token = String(fields.get("token") ?? "").trim();
    setError(null);
    setPending(true);
    try {
      if (bearer) {
        if (!token) throw new UnauthorizedError();
      } else {
        const result = await adminApi.login(
          String(fields.get("username")).trim(),
          String(fields.get("current-password")),
        );
        if (!result.authenticated) throw new UnauthorizedError();
      }
      const status = await adminApi.fetchSession(token);
      if (!status.authenticated) throw new UnauthorizedError();
      onAuthenticated(status, token);
    } catch (failure) {
      if (failure instanceof LoginRateLimitedError) {
        startCooldown(failure.retryAfterSecs);
      } else if (failure instanceof UnauthorizedError) {
        setError(bearer ? "invalidToken" : "invalid");
        if (!bearer) password.current?.select();
      } else {
        setError("offline");
      }
    } finally {
      setPending(false);
    }
  }

  const toggle = visible ? auth.hide : auth.show;
  return (
    <section class="login-card">
      <Mark size={48} />
      <h1>{auth.promptTitle}</h1>
      <p>{auth.promptDesc}</p>
      <form method="post" onSubmit={(event) => submit(event, false)} aria-busy={pending}>
        <label>
          {auth.username}
          <span class="input-icon">
            <Icon name="user" size={18} />
            <input
              name="username"
              autoComplete="username"
              defaultValue={session.username || DEFAULT_USERNAME}
              required
              autoCapitalize="none"
              spellcheck={false}
              readOnly={pending}
            />
          </span>
        </label>
        <label for="password">{auth.password}</label>
        <div class="input-icon">
          <Icon name="lock" size={18} />
          <input
            id="password"
            name="current-password"
            ref={password}
            type={visible ? "text" : "password"}
            autoComplete="current-password"
            placeholder={auth.enterPassword}
            readOnly={pending}
            aria-invalid={error === "invalid"}
            required
          />
          <button
            type="button"
            class="icon-button"
            title={toggle}
            aria-label={toggle}
            onClick={() => setVisible(!visible)}
          >
            <Icon name={visible ? "hidden" : "eye"} size={18} />
          </button>
        </div>
        <div role="alert">
          {coolingDown && (
            <div class="notice warn">{auth.cooldown.replace("{seconds}", String(remaining))}</div>
          )}
          {error && (
            <div class="notice err">
              {error === "offline"
                ? messages.statusBanner.loadFailed
                : error === "expired"
                  ? ui.expired
                  : auth[error]}
            </div>
          )}
        </div>
        <button class="btn-primary" type="submit" disabled={pending || coolingDown}>
          {pending ? (
            <>
              <span class="spinner" />
              {auth.submitting}
            </>
          ) : (
            <>
              {auth.submit}
              <Icon name="arrow" />
            </>
          )}
        </button>
      </form>
      {session.auth_mode === "credentials_or_bearer" && (
        <details class="token-login">
          <summary>
            {auth.tokenLogin}
            <Icon name="down" />
          </summary>
          <form method="post" onSubmit={(event) => submit(event, true)}>
            <input
              type="password"
              name="token"
              autoComplete="off"
              aria-label={auth.token}
              placeholder={auth.tokenPlaceholder}
              readOnly={pending}
              required
            />
            <button type="submit" class="btn" disabled={pending || coolingDown}>
              {auth.unlockButton}
            </button>
          </form>
        </details>
      )}
      <footer>
        <p>{auth.recover}</p>
        <div class="command">
          <Icon name="terminal" />
          <code>{recoveryCommand}</code>
          <CopyButton messages={messages} value={recoveryCommand} compact />
        </div>
      </footer>
    </section>
  );
}
