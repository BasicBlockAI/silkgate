import type { GeoIpView, NonTargetCountryAction } from "../api/types";

const PACKED_ISO_3166_ALPHA2 =
  "ADAEAFAGAIALAMAOAQARASATAUAWAXAZ" +
  "BABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZ" +
  "CACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ" +
  "DEDJDKDMDODZ" +
  "ECEEEGEHERESET" +
  "FIFJFKFMFOFR" +
  "GAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGY" +
  "HKHMHNHRHTHU" +
  "IDIEILIMINIOIQIRISIT" +
  "JEJMJOJP" +
  "KEKGKHKIKMKNKPKRKWKYKZ" +
  "LALBLCLILKLRLSLTLULVLY" +
  "MAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZ" +
  "NANCNENFNGNINLNONPNRNUNZ" +
  "OM" +
  "PAPEPFPGPHPKPLPMPNPRPSPTPWPY" +
  "QA" +
  "RERORSRURW" +
  "SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZ" +
  "TCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ" +
  "UAUGUMUSUYUZ" +
  "VAVCVEVGVIVNVU" +
  "WFWS" +
  "XK" +
  "YEYT" +
  "ZAZMZW";

export const ISO_COUNTRY_CODES: readonly string[] = Array.from(
  { length: PACKED_ISO_3166_ALPHA2.length / 2 },
  (_, idx) => PACKED_ISO_3166_ALPHA2.slice(idx * 2, idx * 2 + 2),
);

const ISO_COUNTRY_SET: ReadonlySet<string> = new Set(ISO_COUNTRY_CODES);

export type CountryPresetId = "cn_mainland" | "greater_china" | "apac_common" | "na_eu_common";

export const COUNTRY_PRESETS: Record<CountryPresetId, readonly string[]> = {
  cn_mainland: ["CN"],
  greater_china: ["CN", "HK", "MO", "TW"],
  apac_common: ["AU", "CN", "HK", "ID", "JP", "KR", "MO", "MY", "NZ", "PH", "SG", "TH", "TW", "VN"],
  na_eu_common: ["AT", "BE", "CA", "CH", "DE", "DK", "ES", "FI", "FR", "GB", "IE", "IT", "NL", "NO", "PL", "PT", "SE", "US"],
};

export type CountryEffectiveStatus = "denied" | "escalated" | "target" | "default";

const displayNamesCache = new Map<string, Intl.DisplayNames | null>();

function getRegionDisplayNames(locale: string): Intl.DisplayNames | null {
  if (displayNamesCache.has(locale)) {
    return displayNamesCache.get(locale) ?? null;
  }
  try {
    const formatter =
      typeof Intl !== "undefined" && typeof Intl.DisplayNames === "function"
        ? new Intl.DisplayNames([locale], { type: "region" })
        : null;
    displayNamesCache.set(locale, formatter);
    return formatter;
  } catch {
    displayNamesCache.set(locale, null);
    return null;
  }
}

/**
 * Normalizes and validates a 2-letter ISO 3166-1 alpha-2 country code (`"cn"` -> `"CN"`),
 * returning `null` for invalid or unknown codes (including `"UK"`, `"ZZ"`, `"XX"`).
 */
export function normalizeCountryCode(raw: string): string | null {
  const clean = raw.trim().toUpperCase();
  if (clean.length !== 2 || !ISO_COUNTRY_SET.has(clean)) {
    return null;
  }
  return clean;
}

/**
 * Deduplicates, validates, and sorts an array of country codes in canonical ISO order.
 */
export function canonicalizeCountryList(codes: readonly string[] | undefined): string[] {
  if (!codes || codes.length === 0) return [];
  const unique = new Set<string>();
  for (const item of codes) {
    const normalized = normalizeCountryCode(item);
    if (normalized) unique.add(normalized);
  }
  return Array.from(unique).sort();
}

/**
 * Parses a comma-, space-, or newline-separated string of ISO country codes.
 */
export function parseCountryTokenList(raw: string): {
  readonly valid: string[];
  readonly invalid: string[];
} {
  const tokens = raw
    .split(/[\s,;，、]+/)
    .map((part) => part.trim())
    .filter(Boolean);
  const validSet = new Set<string>();
  const invalid: string[] = [];
  for (const token of tokens) {
    const normalized = normalizeCountryCode(token);
    if (normalized) {
      validSet.add(normalized);
    } else {
      invalid.push(token.toUpperCase());
    }
  }
  return { valid: Array.from(validSet).sort(), invalid };
}

/**
 * Converts a 2-letter uppercase ISO country code (`"CN"`, `"DE"`) into its Unicode flag emoji.
 */
export function countryFlagEmoji(code: string): string {
  const normalized = normalizeCountryCode(code);
  if (!normalized) return "";
  return String.fromCodePoint(
    0x1f1e6 + (normalized.charCodeAt(0) - 65),
    0x1f1e6 + (normalized.charCodeAt(1) - 65),
  );
}

/**
 * Formats a localized human-readable country/region name using browser `Intl.DisplayNames` (`0 KiB` bundle table).
 */
export function formatCountryName(code: string, locale: "en" | "zh-CN"): string {
  const normalized = normalizeCountryCode(code);
  if (!normalized) return code.trim().toUpperCase();
  const formatter = getRegionDisplayNames(locale);
  const label = formatter?.of(normalized);
  return label && label !== normalized ? label : normalized;
}

/**
 * Formats a compact flag + localized name + ISO code chip text (`"🇨🇳 中国 · CN"` or `"🇨🇳 China · CN"`).
 */
export function formatCountryChipLabel(code: string, locale: "en" | "zh-CN"): string {
  const normalized = normalizeCountryCode(code);
  if (!normalized) return code;
  const flag = countryFlagEmoji(normalized);
  const name = formatCountryName(normalized, locale);
  return name === normalized ? `${flag} ${normalized}` : `${flag} ${name} · ${normalized}`;
}

/**
 * Searches all 250 ISO 3166-1 alpha-2 countries by ISO code, active-locale name, or English name.
 */
export function searchCountries(
  rawQuery: string,
  locale: "en" | "zh-CN",
  exclude: readonly string[] = [],
  limit = 8,
): string[] {
  const needle = rawQuery.trim().toLowerCase();
  if (!needle) return [];
  const excludedSet = new Set(exclude.map((c) => c.toUpperCase()));
  const exactCodeMatches: string[] = [];
  const prefixMatches: string[] = [];
  const substringMatches: string[] = [];

  for (const code of ISO_COUNTRY_CODES) {
    if (excludedSet.has(code)) continue;
    const lowerCode = code.toLowerCase();
    const localName = formatCountryName(code, locale).toLowerCase();
    const enName = locale === "en" ? localName : formatCountryName(code, "en").toLowerCase();
    const isUkAlias = code === "GB" && needle === "uk";

    if (isUkAlias || lowerCode === needle || localName === needle || enName === needle) {
      exactCodeMatches.push(code);
    } else if (
      lowerCode.startsWith(needle) ||
      localName.startsWith(needle) ||
      enName.startsWith(needle)
    ) {
      prefixMatches.push(code);
    } else if (localName.includes(needle) || enName.includes(needle)) {
      substringMatches.push(code);
    }
  }

  return [...exactCodeMatches, ...prefixMatches, ...substringMatches].slice(0, limit);
}

/**
 * Resolves free-form country combobox text on Enter or Save:
 * - Prioritizes exact 2-letter ISO codes (plus `"UK"` -> `"GB"`) unless the user explicitly arrow-navigated the dropdown,
 *   so re-entering an already-selected code (`"DE"`) is an idempotent no-op instead of picking a fuzzy neighbor (`"DK"`).
 * - Accepts multi-word country names containing spaces (`"United States"`, `"Hong Kong"`) via localized search.
 * - Supports comma-, semicolon-, or whitespace-separated batch ISO lists (`"CN, HK, TW"` or `"CN HK"`).
 */
export function resolvePendingCountryInput(
  rawQuery: string,
  locale: "en" | "zh-CN",
  exclude: readonly string[] = [],
  userNavigated = false,
  activeIndex = 0,
): { readonly codes: string[]; readonly invalid: string[] } {
  const trimmed = rawQuery.trim();
  if (!trimmed) {
    return { codes: [], invalid: [] };
  }

  if (!userNavigated) {
    const directCode = trimmed.toLowerCase() === "uk" ? "GB" : normalizeCountryCode(trimmed);
    if (directCode) {
      return { codes: [directCode], invalid: [] };
    }
  }

  if (/[,;，、\r\n]/.test(trimmed)) {
    const parsed = parseCountryTokenList(trimmed);
    return { codes: parsed.valid, invalid: parsed.invalid };
  }

  if (/\s/.test(trimmed)) {
    const batch = parseCountryTokenList(trimmed);
    if (batch.valid.length >= 2 && batch.invalid.length === 0) {
      return { codes: batch.valid, invalid: [] };
    }
  }

  const suggestions = searchCountries(trimmed, locale, userNavigated ? exclude : [], 8);
  if (suggestions.length > 0) {
    const idx = userNavigated ? Math.min(activeIndex, suggestions.length - 1) : 0;
    const chosen = suggestions[idx];
    return chosen ? { codes: [chosen], invalid: [] } : { codes: [], invalid: [trimmed] };
  }

  return { codes: [], invalid: [trimmed] };
}

export type CountryExplicitOverride = "deny" | "escalate" | "target" | null;

/**
 * Returns which explicit country list (`deny_countries`, `escalate_countries`, or active `target_countries`)
 * contains `rawCode`, or `null` when `rawCode` is only inheriting the default or `non_target_action` fallback.
 */
export function resolveExplicitCountryOverride(
  rawCode: string,
  geoip: Pick<
    GeoIpView,
    "target_countries" | "non_target_action" | "escalate_countries" | "deny_countries"
  >,
): CountryExplicitOverride {
  const code = normalizeCountryCode(rawCode);
  if (!code) return null;
  if ((geoip.deny_countries ?? []).includes(code)) return "deny";
  if ((geoip.escalate_countries ?? []).includes(code)) return "escalate";
  if ((geoip.non_target_action ?? "none") !== "none" && (geoip.target_countries ?? []).includes(code)) {
    return "target";
  }
  return null;
}

/**
 * Resolves the effective `[geoip]` country rule status for a given 2-letter ISO code.
 */
export function resolveEffectiveCountryStatus(
  rawCode: string,
  geoip: Pick<
    GeoIpView,
    "target_countries" | "non_target_action" | "escalate_countries" | "deny_countries"
  >,
): CountryEffectiveStatus {
  const code = normalizeCountryCode(rawCode);
  if (!code) return "default";
  const denyList = geoip.deny_countries ?? [];
  const escalateList = geoip.escalate_countries ?? [];
  const targetList = geoip.target_countries ?? [];
  const nonTargetAction: NonTargetCountryAction = geoip.non_target_action ?? "none";

  if (denyList.includes(code)) return "denied";
  if (escalateList.includes(code)) return "escalated";
  if (nonTargetAction !== "none" && targetList.length > 0) {
    if (targetList.includes(code)) return "target";
    return nonTargetAction === "deny" ? "denied" : "escalated";
  }
  return "default";
}
