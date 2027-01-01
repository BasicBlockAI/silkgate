import type {
  AdminConfigPatch,
  AdminConfigResponse,
  AdminLoginResponse,
  AdminSessionStatus,
  AlertTestRequest,
  AlertTestResponse,
  AsnRuleMode,
  AuditLogQueryParams,
  AuditLogQueryResponse,
  CountryRuleMode,
  EmailTestRequest,
  EmailTestResponse,
  InterceptRecord,
  IpRuleMode,
  MetricsSnapshot,
  OriginAgentDiscoveryReport,
  OriginDiscoveryDraftTarget,
  RawTomlApplyResponse,
  RawTomlReadResponse,
  RawTomlValidateResponse,
} from "./types";

export * from "./types";

export class UnauthorizedError extends Error {}

export class LoginRateLimitedError extends Error {
  readonly retryAfterSecs: number;

  constructor(retryAfterSecs: number) {
    super(`admin_login_rate_limited (${retryAfterSecs}s)`);
    this.retryAfterSecs = retryAfterSecs;
  }
}

const TOKEN_STORAGE_KEY = "sg_admin_bearer";

export function getSavedAdminToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || "";
  } catch {
    return "";
  }
}

export function saveAdminToken(token: string): void {
  try {
    const trimmed = token.trim();
    if (trimmed) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage failures.
  }
}

function resolveRelativeApiPath(endpoint: string): string {
  const clean = endpoint.replace(/^\/+/, "");
  return `./${clean}`;
}

export function buildAuditLogQueryString(params: AuditLogQueryParams, format?: "csv" | "jsonl"): string {
  const search = new URLSearchParams();
  if (params.from && params.from > 0) search.set("from", String(Math.floor(params.from)));
  if (params.to && params.to > 0) search.set("to", String(Math.floor(params.to)));
  if (params.site?.trim()) search.set("site", params.site.trim());
  if (params.host?.trim()) search.set("host", params.host.trim());
  if (params.action && params.action !== "all") search.set("action", params.action);
  if (params.status && params.status !== "all") search.set("status", params.status);
  if (params.q?.trim()) search.set("q", params.q.trim());
  if (params.limit && params.limit > 0) search.set("limit", String(params.limit));
  if (format) search.set("format", format);
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

export interface AuditLogExportResult {
  readonly content: string;
  readonly truncated: boolean;
  readonly incomplete?: boolean;
  readonly count: number;
}

async function apiExportFetch(path: string, token: string): Promise<AuditLogExportResult> {
  const headers = new Headers();
  headers.set("x-silkgate-admin", "1");
  if (token) {
    headers.set("authorization", `Bearer ${token}`);
  }
  const res = await fetch(resolveRelativeApiPath(path), {
    credentials: "same-origin",
    headers,
  });
  if (res.status === 401) {
    throw new UnauthorizedError();
  }
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  const truncated = (res.headers.get("x-silkgate-truncated") || "").toLowerCase() === "true";
  const incomplete = (res.headers.get("x-silkgate-incomplete") || "").toLowerCase() === "true";
  const count = Number.parseInt(res.headers.get("x-silkgate-count") || "0", 10) || 0;
  const content = await res.text();
  return { content, truncated, incomplete, count };
}

async function apiFetch<T>(path: string, token: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers || {});
  headers.set("accept", "application/json");
  headers.set("x-silkgate-admin", "1");
  if (init?.body) {
    headers.set("content-type", "application/json");
  }
  if (token) {
    headers.set("authorization", `Bearer ${token}`);
  }
  const res = await fetch(resolveRelativeApiPath(path), {
    ...init,
    credentials: "same-origin",
    headers,
  });
  if (res.status === 429) {
    let retrySecs = Number(res.headers.get("retry-after") || "60") || 60;
    try {
      const rateJson = (await res.json()) as { readonly retry_after_secs?: number };
      if (typeof rateJson?.retry_after_secs === "number" && rateJson.retry_after_secs > 0) {
        retrySecs = rateJson.retry_after_secs;
      }
    } catch {
      // Fall back to Retry-After header.
    }
    throw new LoginRateLimitedError(retrySecs);
  }
  if (!res.ok) {
    let serverDetail = "";
    try {
      const errJson = (await res.json()) as { readonly error?: string };
      if (errJson && typeof errJson.error === "string") {
        serverDetail = errJson.error;
      }
    } catch {
      // Fall back to HTTP status string when error body is not JSON.
    }
    if (res.status === 401 && !(path === "api/auth/password" && serverDetail === "invalid_current_password")) {
      throw new UnauthorizedError();
    }
    throw new Error(serverDetail || `HTTP ${res.status}`);
  }
  return (await res.json()) as T;
}

export const adminApi = {
  fetchSession: (token = "") => apiFetch<AdminSessionStatus>("api/auth/session", token),
  login: (username: string, password: string) =>
    apiFetch<AdminLoginResponse>("api/auth/login", "", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  changePassword: (token: string, currentPassword: string, newPassword: string) =>
    apiFetch<{ readonly updated: boolean; readonly username: string }>("api/auth/password", token, {
      method: "POST",
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    }),
  logout: () =>
    apiFetch<{ readonly authenticated: boolean }>("api/auth/logout", "", {
      method: "POST",
    }),
  fetchMetrics: (token: string) => apiFetch<MetricsSnapshot>("api/metrics", token),
  resetMetrics: (token: string) =>
    apiFetch<MetricsSnapshot>("api/metrics/reset", token, {
      method: "POST",
    }),
  fetchConfig: (token: string) => apiFetch<AdminConfigResponse>("api/config", token),
  fetchIntercepts: (token: string) =>
    apiFetch<{ readonly items: readonly InterceptRecord[]; readonly config_revision?: number }>(
      "api/intercepts",
      token,
    ),
  fetchAuditLogs: (token: string, params: AuditLogQueryParams = {}) =>
    apiFetch<AuditLogQueryResponse>(`api/logs${buildAuditLogQueryString(params)}`, token),
  exportAuditLogs: (token: string, format: "csv" | "jsonl", params: AuditLogQueryParams = {}) =>
    apiExportFetch(`api/logs/export${buildAuditLogQueryString(params, format)}`, token),
  updateConfig: (token: string, patch: AdminConfigPatch) =>
    apiFetch<AdminConfigResponse>("api/config", token, {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  allowlistPath: (token: string, pattern: string, host?: string) =>
    apiFetch<AdminConfigResponse>("api/routes/allowlist", token, {
      method: "POST",
      body: JSON.stringify(host ? { pattern, host } : { pattern }),
    }),
  updateGeoIp: (token: string) =>
    apiFetch<AdminConfigResponse>("api/geoip/update", token, {
      method: "POST",
    }),
  setAsnRule: (token: string, asn: number, mode: AsnRuleMode) =>
    apiFetch<AdminConfigResponse>("api/geoip/asn-rule", token, {
      method: "POST",
      body: JSON.stringify({ asn, mode }),
    }),
  setCountryRule: (token: string, country: string, mode: CountryRuleMode) =>
    apiFetch<AdminConfigResponse>("api/geoip/country-rule", token, {
      method: "POST",
      body: JSON.stringify({ country, mode }),
    }),
  setIpRule: (token: string, ip: string, mode: IpRuleMode) =>
    apiFetch<AdminConfigResponse>("api/security/ip-rule", token, {
      method: "POST",
      body: JSON.stringify({ ip, mode }),
    }),
  syncBotFeeds: (token: string) =>
    apiFetch<AdminConfigResponse>("api/bots/feeds/sync", token, {
      method: "POST",
    }),
  retryAcme: (token: string) =>
    apiFetch<AdminConfigResponse>("api/tls/acme/retry", token, {
      method: "POST",
    }),
  testAlert: (token: string, payload: AlertTestRequest = {}) =>
    apiFetch<AlertTestResponse>("api/alerts/test", token, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  testEmail: (token: string, payload: EmailTestRequest = {}) =>
    apiFetch<EmailTestResponse>("api/alerts/email/test", token, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  discoverOrigin: (token: string, host?: string, draftTarget?: OriginDiscoveryDraftTarget) => {
    const hasPayload = host !== undefined || draftTarget !== undefined;
    return apiFetch<OriginAgentDiscoveryReport>(
      "api/bots/discover-origin",
      token,
      hasPayload
        ? {
            method: "POST",
            body: JSON.stringify({
              ...(host !== undefined ? { host } : {}),
              ...(draftTarget ?? {}),
            }),
          }
        : { method: "POST" },
    );
  },
  fetchRawToml: (token: string) => apiFetch<RawTomlReadResponse>("api/config/toml", token),
  validateRawToml: (token: string, toml: string) =>
    apiFetch<RawTomlValidateResponse>("api/config/validate", token, {
      method: "POST",
      body: JSON.stringify({ toml }),
    }),
  applyRawToml: (token: string, toml: string) =>
    apiFetch<RawTomlApplyResponse>("api/config/toml", token, {
      method: "PUT",
      body: JSON.stringify({ toml }),
    }),
};
