import { useId } from "preact/hooks";
import type { AdminLocaleMessages } from "../i18n/types";
import { type AdvancedPolicyDraft, generateBypassToken, isValidBypassToken } from "../utils/policy-helpers";
import { CopyButton, Icon } from "./Controls";

interface BypassTokenProps {
  messages: AdminLocaleMessages;
  configured: boolean;
  draft: AdvancedPolicyDraft;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

export function BypassTokenField({ messages, configured, draft, update }: BypassTokenProps) {
  const id = useId();
  const { policyEditor: copy } = messages;
  const { bypassTokenMode: mode, bypassTokenInput: input } = draft;
  const token = input.trim();
  const invalid = mode === "set" && !isValidBypassToken(token);
  const status = {
    set: { tone: "badge-accent", label: copy.bypassPendingUpdate },
    clear: { tone: "badge-warn", label: copy.bypassPendingRemoval },
    unchanged: configured
      ? { tone: "badge-ok", label: copy.bypassConfigured }
      : { tone: "", label: copy.bypassOff },
  }[mode];
  const header = mode === "set" && !invalid ? copy.bypassHeader.replace("{token}", () => token) : "";

  function edit(value: string) {
    update({ bypassTokenMode: value ? "set" : "unchanged", bypassTokenInput: value });
  }

  return (
    <div class="bypass-field">
      <div class="setting-field">
        <div>
          <div class="setting-title">
            <label for={id}>{copy.bypassLabel}</label>
            <span class={`badge ${status.tone}`} role="status">{status.label}</span>
          </div>
          <small class="setting-caption" id={`${id}-help`}>{messages.help.advanced.bypassToken}</small>
        </div>
        <div>
          <input
            id={id}
            type="text"
            class="mono"
            autoComplete="off"
            autoCapitalize="none"
            spellcheck={false}
            placeholder={copy.bypassPlaceholder}
            value={input}
            aria-invalid={invalid}
            aria-describedby={invalid ? `${id}-error` : `${id}-help`}
            onInput={(event) => edit(event.currentTarget.value)}
          />
          {invalid && <small class="setting-caption err" id={`${id}-error`} role="alert">{copy.bypassInvalid}</small>}
          <div class="tools">
            <button type="button" class="btn small" onClick={() => edit(generateBypassToken())}>
              <Icon name="sparkle" size={14} />
              {copy.bypassGenerate}
            </button>
            {mode !== "unchanged" ? (
              <button type="button" class="btn small" onClick={() => edit("")}>{copy.bypassUndo}</button>
            ) : configured && (
              <button
                type="button"
                class="btn small err"
                onClick={() => update({ bypassTokenMode: "clear", bypassTokenInput: "" })}
              >
                {copy.bypassDisable}
              </button>
            )}
          </div>
        </div>
      </div>
      {header && (
        <div class="snippet">
          <div class="tools">
            <code>{header}</code>
            <CopyButton key={header} messages={messages} value={header} />
          </div>
          <small class="setting-caption">{copy.bypassReminder}</small>
        </div>
      )}
    </div>
  );
}
