import { useId, useRef, useState } from "preact/hooks";
import type { AdminConfigResponse, NonTargetCountryAction } from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import {
  COUNTRY_PRESETS,
  type CountryPresetId,
  canonicalizeCountryList,
  countryFlagEmoji,
  formatCountryChipLabel,
  formatCountryName,
  parseCountryTokenList,
  resolvePendingCountryInput,
  searchCountries,
} from "../utils/country-helpers";
import type { AdvancedInputErrors } from "../utils/draft";
import type { AdvancedPolicyDraft } from "../utils/policy-helpers";
import { HelpTip, Icon } from "./Controls";
import { GeoIpDownloadButton } from "./GeoIpDownloadButton";

export interface CountryPendingQueries {
  readonly target: string;
  readonly escalate: string;
  readonly deny: string;
}

export const EMPTY_COUNTRY_PENDING: CountryPendingQueries = {
  target: "",
  escalate: "",
  deny: "",
};

export function resolveUiLocale(messages: AdminLocaleMessages): "en" | "zh-CN" {
  return messages.header.languageZh === "中文" ? "zh-CN" : "en";
}

export function applyResolvedPendingCountryDraft(
  draft: AdvancedPolicyDraft,
  pending: CountryPendingQueries,
  locale: "en" | "zh-CN",
): { readonly nextAdvanced: AdvancedPolicyDraft; readonly hasInvalidPending: boolean } {
  let targetCountries = canonicalizeCountryList(draft.targetCountries);
  let escalateCountries = canonicalizeCountryList(draft.escalateCountries);
  let denyCountries = canonicalizeCountryList(draft.denyCountries);
  let hasInvalidPending = false;

  if (draft.nonTargetAction !== "none" && pending.target.trim()) {
    const resolved = resolvePendingCountryInput(pending.target, locale, targetCountries);
    if (resolved.codes.length === 0 || resolved.invalid.length > 0) {
      hasInvalidPending = true;
    } else {
      targetCountries = canonicalizeCountryList([...targetCountries, ...resolved.codes]);
      const targetSet = new Set(targetCountries);
      escalateCountries = escalateCountries.filter((code) => !targetSet.has(code));
      denyCountries = denyCountries.filter((code) => !targetSet.has(code));
    }
  }

  if (pending.escalate.trim()) {
    const resolved = resolvePendingCountryInput(pending.escalate, locale, escalateCountries);
    if (resolved.codes.length === 0 || resolved.invalid.length > 0) {
      hasInvalidPending = true;
    } else {
      escalateCountries = canonicalizeCountryList([...escalateCountries, ...resolved.codes]);
      const escalateSet = new Set(escalateCountries);
      targetCountries = targetCountries.filter((code) => !escalateSet.has(code));
      denyCountries = denyCountries.filter((code) => !escalateSet.has(code));
    }
  }

  if (pending.deny.trim()) {
    const resolved = resolvePendingCountryInput(pending.deny, locale, denyCountries);
    if (resolved.codes.length === 0 || resolved.invalid.length > 0) {
      hasInvalidPending = true;
    } else {
      denyCountries = canonicalizeCountryList([...denyCountries, ...resolved.codes]);
      const denySet = new Set(denyCountries);
      targetCountries = targetCountries.filter((code) => !denySet.has(code));
      escalateCountries = escalateCountries.filter((code) => !denySet.has(code));
    }
  }

  return {
    nextAdvanced: {
      ...draft,
      targetCountries,
      escalateCountries,
      denyCountries,
    },
    hasInvalidPending,
  };
}

interface CountryTagPickerProps {
  label: string;
  description: string;
  placeholder: string;
  removeAriaTemplate: string;
  noMatchesLabel: string;
  invalidCodeMessage: string;
  locale: "en" | "zh-CN";
  value: readonly string[];
  queryValue?: string;
  onQueryChange?: (nextQuery: string) => void;
  forceValidatePending?: boolean;
  error?: string;
  onChange: (nextCodes: string[]) => void;
}

function CountryTagPicker({
  label,
  description,
  placeholder,
  removeAriaTemplate,
  noMatchesLabel,
  invalidCodeMessage,
  locale,
  value,
  queryValue,
  onQueryChange,
  forceValidatePending = false,
  error,
  onChange,
}: CountryTagPickerProps) {
  const id = useId();
  const inputRef = useRef<HTMLInputElement>(null);
  const [localQuery, setLocalQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const [userNavigated, setUserNavigated] = useState(false);
  const [tokenError, setTokenError] = useState<string | null>(null);

  const query = queryValue ?? localQuery;
  const setQuery = (next: string) => {
    setLocalQuery(next);
    onQueryChange?.(next);
  };

  const suggestions = searchCountries(query, locale, value, 8);
  const clampedIndex = suggestions.length > 0 ? Math.min(activeIndex, suggestions.length - 1) : 0;
  const menuOpen = open && query.trim().length > 0;
  const forcedPendingInvalid =
    forceValidatePending &&
    query.trim().length > 0 &&
    (() => {
      const check = resolvePendingCountryInput(query, locale, value);
      return check.codes.length === 0 || check.invalid.length > 0;
    })();
  const activeError =
    error ?? tokenError ?? (forcedPendingInvalid ? invalidCodeMessage : undefined);
  const activeOptionCode = menuOpen ? suggestions[clampedIndex] : undefined;

  function addCodes(codesToAdd: readonly string[]) {
    if (codesToAdd.length > 0) {
      onChange(canonicalizeCountryList([...value, ...codesToAdd]));
    }
    setQuery("");
    setActiveIndex(0);
    setUserNavigated(false);
    setTokenError(null);
  }

  function removeCode(codeToRemove: string) {
    onChange(value.filter((item) => item !== codeToRemove));
    setTokenError(null);
  }

  function handleInput(rawText: string) {
    setTokenError(null);
    setUserNavigated(false);
    if (/[,;，、\r\n]/.test(rawText)) {
      const parts = rawText.split(/[,;，、\r\n]+/);
      const trailing = parts.pop() ?? "";
      const completed = parts.join(" ");
      const { valid, invalid } = parseCountryTokenList(completed);
      if (valid.length > 0) {
        onChange(canonicalizeCountryList([...value, ...valid]));
      }
      if (invalid.length > 0) {
        setTokenError(invalidCodeMessage);
      }
      setQuery(trailing);
      setOpen(trailing.trim().length > 0);
      setActiveIndex(0);
      return;
    }
    setQuery(rawText);
    setOpen(rawText.trim().length > 0);
    setActiveIndex(0);
  }

  function commitCurrentInput(rawQuery: string) {
    const trimmed = rawQuery.trim();
    if (!trimmed) return;
    const resolved = resolvePendingCountryInput(
      trimmed,
      locale,
      value,
      userNavigated,
      activeIndex,
    );
    if (resolved.codes.length > 0) {
      addCodes(resolved.codes);
      if (resolved.invalid.length > 0) {
        setTokenError(invalidCodeMessage);
      }
      setOpen(false);
      return;
    }
    setTokenError(invalidCodeMessage);
  }

  return (
    <div class="country-field">
      <div class="country-field-head">
        <span class="setting-title" id={id}>
          {label}
          {value.length > 0 && <span class="badge">{value.length}</span>}
          <HelpTip label={label} text={description} />
        </span>
      </div>
      <div
        class={`country-box${activeError ? " invalid" : ""}`}
        onClick={(event) => {
          if (event.target === event.currentTarget) inputRef.current?.focus();
        }}
      >
        {value.map((code) => {
          const chipLabel = formatCountryChipLabel(code, locale);
          return (
            <span class="country-chip" key={code}>
              <span>{chipLabel}</span>
              <button
                type="button"
                class="chip-remove"
                aria-label={removeAriaTemplate.replace("{country}", formatCountryName(code, locale))}
                onClick={() => removeCode(code)}
              >
                <Icon name="close" size={12} />
              </button>
            </span>
          );
        })}
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          class="country-search-input"
          value={query}
          placeholder={value.length === 0 ? placeholder : ""}
          aria-labelledby={id}
          aria-controls={`${id}-listbox`}
          aria-activedescendant={activeOptionCode ? `${id}-opt-${activeOptionCode}` : undefined}
          aria-describedby={activeError ? `${id}-error` : undefined}
          aria-invalid={Boolean(activeError)}
          aria-expanded={menuOpen}
          aria-autocomplete="list"
          onFocus={() => {
            if (query.trim().length > 0) setOpen(true);
          }}
          onBlur={(event) => {
            const trimmed = event.currentTarget.value.trim();
            if (trimmed) {
              const resolved = resolvePendingCountryInput(trimmed, locale, value, false, 0);
              if (resolved.codes.length > 0 && resolved.invalid.length === 0) {
                addCodes(resolved.codes);
              }
            }
            setOpen(false);
            setUserNavigated(false);
          }}
          onInput={(event) => handleInput(event.currentTarget.value)}
          onKeyDown={(event) => {
            if (event.isComposing) return;
            const currentText = event.currentTarget.value;
            if (event.key === "ArrowDown" && suggestions.length > 0) {
              event.preventDefault();
              setOpen(true);
              setUserNavigated(true);
              setActiveIndex((current) => (userNavigated ? (current + 1) % suggestions.length : 0));
            } else if (event.key === "ArrowUp" && suggestions.length > 0) {
              event.preventDefault();
              setOpen(true);
              setUserNavigated(true);
              setActiveIndex((current) =>
                userNavigated
                  ? (current - 1 + suggestions.length) % suggestions.length
                  : suggestions.length - 1,
              );
            } else if (event.key === "Enter") {
              if (currentText.trim().length > 0) {
                event.preventDefault();
                commitCurrentInput(currentText);
              }
            } else if (event.key === "Backspace" && currentText.length === 0 && value.length > 0) {
              const last = value[value.length - 1];
              if (last) removeCode(last);
            } else if (event.key === "Escape") {
              setOpen(false);
              setUserNavigated(false);
              setTokenError(null);
            }
          }}
        />
      </div>
      {menuOpen && (
        <div id={`${id}-listbox`} class="country-menu" role="listbox" aria-labelledby={id}>
          {suggestions.length > 0 ? (
            suggestions.map((code, index) => (
              <button
                id={`${id}-opt-${code}`}
                tabIndex={-1}
                type="button"
                role="option"
                key={code}
                class="country-option"
                aria-selected={index === clampedIndex}
                onMouseDown={(event) => event.preventDefault()}
                onClick={() => {
                  addCodes([code]);
                  setOpen(false);
                  inputRef.current?.focus();
                }}
              >
                <span class="country-option-name">
                  <span>{countryFlagEmoji(code)}</span>
                  <strong>{formatCountryName(code, locale)}</strong>
                </span>
                <code>{code}</code>
              </button>
            ))
          ) : (
            <div class="country-empty">{noMatchesLabel}</div>
          )}
        </div>
      )}
      {activeError && (
        <small class="setting-caption err" id={`${id}-error`} role="alert">
          {activeError}
        </small>
      )}
    </div>
  );
}

export interface CountryPolicySectionProps {
  messages: AdminLocaleMessages;
  config: AdminConfigResponse;
  draft: AdvancedPolicyDraft;
  errors: AdvancedInputErrors;
  pendingQueries?: CountryPendingQueries;
  onPendingQueriesChange?: (next: CountryPendingQueries) => void;
  forceValidatePending?: boolean;
  multiDomainActive?: boolean;
  busy?: boolean;
  updatingGeoIp?: boolean;
  onUpdateGeoIp?: () => Promise<boolean>;
  update: (patch: Partial<AdvancedPolicyDraft>) => void;
}

export function CountryPolicySection({
  messages,
  config,
  draft,
  errors,
  pendingQueries,
  onPendingQueriesChange,
  forceValidatePending = false,
  multiDomainActive = false,
  busy = false,
  updatingGeoIp = false,
  onUpdateGeoIp,
  update,
}: CountryPolicySectionProps) {
  const { policyEditor: copy } = messages;
  const help = messages.help.advanced;
  const locale = resolveUiLocale(messages);
  const pending = pendingQueries ?? EMPTY_COUNTRY_PENDING;
  const hasAnyCountryRule =
    draft.nonTargetAction !== "none" ||
    draft.targetCountries.length > 0 ||
    draft.escalateCountries.length > 0 ||
    draft.denyCountries.length > 0 ||
    Boolean(pending.target.trim() || pending.escalate.trim() || pending.deny.trim());
  const showMissingDbNotice = hasAnyCountryRule && config.geoip.country_db_loaded === false;

  const modes: readonly {
    id: NonTargetCountryAction;
    title: string;
    desc: string;
    recommended?: boolean;
  }[] = [
    { id: "none", title: copy.nonTargetNoneTitle, desc: copy.nonTargetNoneDesc },
    {
      id: "escalate",
      title: copy.nonTargetEscalateTitle,
      desc: copy.nonTargetEscalateDesc,
      recommended: true,
    },
    { id: "deny", title: copy.nonTargetDenyTitle, desc: copy.nonTargetDenyDesc },
  ];

  const presets: readonly [CountryPresetId, string][] = [
    ["cn_mainland", copy.presetCnMainland],
    ["greater_china", copy.presetGreaterChina],
    ["apac_common", copy.presetApac],
    ["na_eu_common", copy.presetNaEu],
  ];

  function applyTargetCountries(nextCodes: readonly string[]) {
    const targetCountries = canonicalizeCountryList(nextCodes);
    const targetSet = new Set(targetCountries);
    update({
      targetCountries,
      escalateCountries: draft.escalateCountries.filter((code) => !targetSet.has(code)),
      denyCountries: draft.denyCountries.filter((code) => !targetSet.has(code)),
    });
  }

  function applyEscalateCountries(nextCodes: readonly string[]) {
    const escalateCountries = canonicalizeCountryList(nextCodes);
    const escalateSet = new Set(escalateCountries);
    update({
      escalateCountries,
      targetCountries: draft.targetCountries.filter((code) => !escalateSet.has(code)),
      denyCountries: draft.denyCountries.filter((code) => !escalateSet.has(code)),
    });
  }

  function applyDenyCountries(nextCodes: readonly string[]) {
    const denyCountries = canonicalizeCountryList(nextCodes);
    const denySet = new Set(denyCountries);
    update({
      denyCountries,
      targetCountries: draft.targetCountries.filter((code) => !denySet.has(code)),
      escalateCountries: draft.escalateCountries.filter((code) => !denySet.has(code)),
    });
  }

  return (
    <section id="countries" class="panel editor" tabIndex={-1}>
      <div class="between">
        <h2>
          <Icon name="flag" size={19} />
          {copy.countrySectionTitle}
        </h2>
        {config.geoip.country_db_loaded && (
          <span class="badge badge-ok">{messages.topAsns.dbActiveBadge}</span>
        )}
      </div>
      <p>{copy.countrySectionSubtitle}</p>
      {multiDomainActive && <p>{copy.gatewayWideScopeNote}</p>}

      {showMissingDbNotice && (
        <div class="notice warn between country-db-notice" role="status">
          <span>{copy.countryDbMissingNotice}</span>
          {onUpdateGeoIp && (
            <GeoIpDownloadButton
              messages={messages}
              busy={busy}
              updatingGeoIp={updatingGeoIp}
              onUpdateGeoIp={onUpdateGeoIp}
            />
          )}
        </div>
      )}

      <div class="choices presets">
        {modes.map((option) => (
          <button
            type="button"
            key={option.id}
            class="choice"
            aria-pressed={draft.nonTargetAction === option.id}
            onClick={() => update({ nonTargetAction: option.id })}
          >
            <strong>
              {option.title}
              {option.recommended && (
                <span class="badge badge-accent">{copy.presetRecommendedBadge}</span>
              )}
            </strong>
            <span>{option.desc}</span>
          </button>
        ))}
      </div>

      {draft.nonTargetAction !== "none" && (
        <div class="country-target-panel">
          <div class="country-presets" role="group" aria-label={copy.countryPresetsLabel}>
            <small>{copy.countryPresetsLabel}</small>
            {presets.map(([presetId, presetLabel]) => {
              const codes = COUNTRY_PRESETS[presetId];
              const active =
                draft.targetCountries.length === codes.length &&
                codes.every((code) => draft.targetCountries.includes(code));
              return (
                <button
                  type="button"
                  key={presetId}
                  class="btn small"
                  aria-pressed={active}
                  onClick={() => applyTargetCountries(codes)}
                >
                  {presetLabel}
                </button>
              );
            })}
            {draft.targetCountries.length > 0 && (
              <button
                type="button"
                class="btn small"
                onClick={() => applyTargetCountries([])}
              >
                {copy.presetClear}
              </button>
            )}
          </div>
          <CountryTagPicker
            label={copy.targetCountriesLabel}
            description={help.targetCountries}
            placeholder={copy.countryPickerPlaceholder}
            removeAriaTemplate={copy.countryRemoveAria}
            noMatchesLabel={copy.countryNoMatches}
            invalidCodeMessage={messages.errors.invalidCountryCode}
            locale={locale}
            value={draft.targetCountries}
            queryValue={pendingQueries?.target}
            onQueryChange={
              onPendingQueriesChange
                ? (target) => onPendingQueriesChange({ ...pending, target })
                : undefined
            }
            forceValidatePending={forceValidatePending}
            error={errors.targetCountries ? messages.errors[errors.targetCountries] : undefined}
            onChange={applyTargetCountries}
          />
          {draft.nonTargetAction === "deny" && (
            <div class="notice warn" role="status">
              {copy.nonTargetDenySeoNotice}
            </div>
          )}
        </div>
      )}

      <details
        class="sub-disclosure country-overrides-disclosure"
        open={
          draft.escalateCountries.length > 0 ||
          draft.denyCountries.length > 0 ||
          Boolean(pending.escalate.trim() || pending.deny.trim())
        }
      >
        <summary>
          <span>
            {copy.countryOverridesDisclosureTitle}
            {draft.escalateCountries.length + draft.denyCountries.length > 0 && (
              <span class="badge badge-accent">
                {draft.escalateCountries.length + draft.denyCountries.length}
              </span>
            )}
          </span>
          <Icon name="down" size={14} />
        </summary>
        <div class="country-overrides-grid">
          <CountryTagPicker
            label={copy.escalateCountriesLabel}
            description={help.escalateCountries}
            placeholder={copy.countryPickerPlaceholder}
            removeAriaTemplate={copy.countryRemoveAria}
            noMatchesLabel={copy.countryNoMatches}
            invalidCodeMessage={messages.errors.invalidCountryCode}
            locale={locale}
            value={draft.escalateCountries}
            queryValue={pendingQueries?.escalate}
            onQueryChange={
              onPendingQueriesChange
                ? (escalate) => onPendingQueriesChange({ ...pending, escalate })
                : undefined
            }
            forceValidatePending={forceValidatePending}
            onChange={applyEscalateCountries}
          />
          <CountryTagPicker
            label={copy.denyCountriesLabel}
            description={help.denyCountries}
            placeholder={copy.countryPickerPlaceholder}
            removeAriaTemplate={copy.countryRemoveAria}
            noMatchesLabel={copy.countryNoMatches}
            invalidCodeMessage={messages.errors.invalidCountryCode}
            locale={locale}
            value={draft.denyCountries}
            queryValue={pendingQueries?.deny}
            onQueryChange={
              onPendingQueriesChange
                ? (deny) => onPendingQueriesChange({ ...pending, deny })
                : undefined
            }
            forceValidatePending={forceValidatePending}
            onChange={applyDenyCountries}
          />
        </div>
      </details>
    </section>
  );
}
