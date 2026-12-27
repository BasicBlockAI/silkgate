import { useLayoutEffect, useRef, useState } from "preact/hooks";
import { adminApi, LoginRateLimitedError, UnauthorizedError } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { randomAlphanumeric } from "../utils/random";
import { Icon } from "./Controls";
import { useCooldown } from "./useCooldown";

interface PasswordProps {
  messages: AdminLocaleMessages;
  token: string;
  username: string;
  expired: () => void;
  onClose: () => void;
  onUpdated: () => void;
}

type PasswordError = "tooShort" | "tooLong" | "whitespace";

function validatePassword(value: string): PasswordError | null {
  const length = Array.from(value).length;
  if (length < 12) return "tooShort";
  if (length > 128) return "tooLong";
  return value.trim() ? null : "whitespace";
}

export function ChangePasswordDialog({ messages, token, username, expired, onClose, onUpdated }: PasswordProps) {
  const { auth, ui } = messages;
  const dialog = useRef<HTMLDialogElement>(null);
  const current = useRef<HTMLInputElement>(null);
  const next = useRef<HTMLInputElement>(null);
  const confirm = useRef<HTMLInputElement>(null);
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNext, setShowNext] = useState(false);
  const [currentError, setCurrentError] = useState<"currentRequired" | "incorrectCurrent" | null>(null);
  const [nextError, setNextError] = useState<PasswordError | null>(null);
  const [mismatch, setMismatch] = useState(false);
  const [failed, setFailed] = useState(false);
  const [pending, setPending] = useState(false);
  const { remaining, coolingDown, startCooldown } = useCooldown();

  useLayoutEffect(() => {
    const modal = dialog.current!;
    const form = modal.querySelector("form")!;
    modal.showModal();
    current.current?.focus();
    return () => {
      // The form owns the passwords, including values filled by password managers.
      form.reset();
      modal.close();
    };
  }, []);

  function validateNew(submitting = false) {
    const value = next.current!.value;
    const confirmation = confirm.current!.value;
    const issue = validatePassword(value);
    const differs = value !== confirmation;
    setNextError(submitting || value ? issue : null);
    setMismatch((submitting || Boolean(confirmation)) && differs);
    return issue ? next.current : differs ? confirm.current : null;
  }

  function generate() {
    next.current!.value = randomAlphanumeric(20);
    confirm.current!.value = "";
    setShowNext(true);
    setFailed(false);
    validateNew();
    // Changing the input type to text resets the selection in some browsers.
    requestAnimationFrame(() => next.current?.select());
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (pending || coolingDown) return;
    const password = current.current!;
    const invalid = validateNew(true);
    setCurrentError(password.value ? null : "currentRequired");
    setFailed(false);
    if (!password.value || invalid) {
      (password.value ? invalid : password)?.focus();
      return;
    }
    setPending(true);
    try {
      const result = await adminApi.changePassword(token, password.value, next.current!.value);
      if (result.updated) onUpdated();
      else setFailed(true);
    } catch (error) {
      if (error instanceof UnauthorizedError) expired();
      else if (error instanceof LoginRateLimitedError) startCooldown(error.retryAfterSecs);
      else if (error instanceof Error && error.message === "invalid_current_password") {
        setCurrentError("incorrectCurrent");
        password.select();
      } else if (error instanceof Error && ["password_too_short", "password_too_long"].includes(error.message)) {
        setNextError(error.message === "password_too_short" ? "tooShort" : "tooLong");
        next.current?.focus();
      } else setFailed(true);
    } finally {
      setPending(false);
    }
  }

  function visibilityButton(visible: boolean, toggle: (show: boolean) => void, field: string) {
    const label = visible ? auth.hide : auth.show;
    return (
      <button
        type="button"
        class="icon-button"
        title={label}
        aria-label={label}
        aria-controls={field}
        onClick={() => toggle(!visible)}
      >
        <Icon name={visible ? "hidden" : "eye"} size={18} />
      </button>
    );
  }

  return (
    <dialog
      ref={dialog}
      class="panel password-dialog"
      role="dialog"
      aria-modal="true"
      aria-labelledby="password-title"
      aria-describedby="password-info"
      onCancel={(event) => {
        event.preventDefault();
        if (!pending) onClose();
      }}
      onKeyDown={(event) => {
        if (event.key !== "Tab") return;
        const controls = event.currentTarget.querySelectorAll<HTMLElement>("button:enabled, input:not([hidden])");
        const first = controls[0];
        const last = controls[controls.length - 1];
        if (event.target === (event.shiftKey ? first : last)) {
          event.preventDefault();
          (event.shiftKey ? last : first).focus();
        }
      }}
    >
      <div class="between">
        <h2 id="password-title"><Icon name="lock" size={19} />{auth.changePassword}</h2>
        <button class="icon-button" aria-label={ui.close} onClick={onClose} disabled={pending}>
          <Icon name="close" />
        </button>
      </div>
      <p id="password-info">{auth.passwordStorage} <strong>{auth.sessionWarning}</strong></p>
      <form method="post" noValidate aria-busy={pending} onSubmit={submit} onInput={() => setFailed(false)}>
        <input hidden name="username" autoComplete="username" value={username} readOnly />
        <label for="current-password">{auth.currentPassword}</label>
        <div class="input-icon">
          <Icon name="lock" />
          <input
            ref={current}
            id="current-password"
            name="current_password"
            type={showCurrent ? "text" : "password"}
            autoComplete="current-password"
            spellcheck={false}
            autoCapitalize="none"
            required
            readOnly={pending}
            aria-invalid={!!currentError}
            aria-describedby={currentError ? "current-error" : undefined}
            onInput={() => setCurrentError(null)}
          />
          {visibilityButton(showCurrent, setShowCurrent, "current-password")}
        </div>
        {currentError && <small class="err" role="alert" id="current-error">{auth[currentError]}</small>}
        <div class="between">
          <label for="new-password">{auth.newPassword}</label>
          <button type="button" class="text-button" disabled={pending} onClick={generate}>
            <Icon name="sparkle" size={15} />{auth.generatePassword}
          </button>
        </div>
        <div class="input-icon">
          <Icon name="lock" />
          <input
            ref={next}
            id="new-password"
            name="new_password"
            type={showNext ? "text" : "password"}
            autoComplete="new-password"
            spellcheck={false}
            autoCapitalize="none"
            required
            readOnly={pending}
            aria-invalid={!!nextError}
            aria-describedby="password-hint"
            onInput={() => validateNew()}
          />
          {visibilityButton(showNext, setShowNext, "new-password")}
        </div>
        <small id="password-hint" class={nextError ? "err" : ""} aria-live="polite">
          {nextError ? auth[nextError] : auth.passwordHint}
        </small>
        <label for="confirm-password">{auth.confirmPassword}</label>
        <input
          ref={confirm}
          id="confirm-password"
          name="confirm_password"
          type="password"
          autoComplete="new-password"
          required
          readOnly={pending}
          aria-invalid={mismatch}
          aria-describedby={mismatch ? "confirm-error" : undefined}
          onInput={() => validateNew()}
        />
        {mismatch && <small class="err" role="alert" id="confirm-error">{auth.mismatch}</small>}
        {coolingDown && (
          <div class="notice warn" role="status">{auth.cooldown.replace("{seconds}", String(remaining))}</div>
        )}
        {failed && <div class="notice err" role="alert">{auth.changeFailed}</div>}
        <footer class="tools">
          <button type="button" class="btn" onClick={onClose} disabled={pending}>{auth.cancel}</button>
          <button type="submit" class="btn-primary" disabled={pending || coolingDown}>
            {pending ? auth.updating : auth.changePassword}
          </button>
        </footer>
      </form>
    </dialog>
  );
}
