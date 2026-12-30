import { useEffect, useRef, useState } from "preact/hooks";
import {
  UnauthorizedError,
  adminApi,
  type AdminConfigResponse,
  type AuditLogActionFilter,
  type AuditLogQueryParams,
  type AuditLogQueryResponse,
  type AuditLogRow,
} from "../api/client";
import type { AdminLocaleMessages } from "../i18n/types";
import { downloadFile } from "../utils/download";
import { formatInterceptNetworkTag, hasMultiDomainPolicy } from "../utils/policy-helpers";
import { collectTrendDomains, formatByteSize } from "../utils/trend-helpers";
import { CopyButton, Icon } from "./Controls";
import type { TrendWindowSelection } from "./TrafficTrendsCard";

interface AuditLogsPanelProps {
  readonly token: string;
  readonly config: AdminConfigResponse;
  readonly messages: AdminLocaleMessages;
  readonly initialWindow?: TrendWindowSelection | null;
  readonly onClearWindow?: () => void;
  readonly onConfigureLogging: () => void;
  readonly expired: () => void;
}

type QuickTimePreset = "all" | "15m" | "1h" | "24h";

function activeDocumentLocale(): string | undefined {
  return typeof document !== "undefined" ? document.documentElement.lang || undefined : undefined;
}

function formatLogTimestamp(unixSec: number): string {
  try {
    return new Intl.DateTimeFormat(activeDocumentLocale(), {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hour12: false,
    }).format(new Date(unixSec * 1000));
  } catch {
    return String(unixSec);
  }
}

function formatWindowChipRange(fromUnix: number, toUnix: number): string {
  try {
    const fmt = new Intl.DateTimeFormat(activeDocumentLocale(), {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
    return `${fmt.format(new Date(fromUnix * 1000))} – ${fmt.format(new Date((toUnix + 1) * 1000))}`;
  } catch {
    return `${fromUnix}–${toUnix}`;
  }
}

function statusBadgeTone(status: number | null | undefined, action: string): string {
  if (status && status >= 500) return "err";
  if (status === 403 || status === 429 || action.includes("deny") || action.includes("403")) return "err";
  if (action.startsWith("challenge_") || action.startsWith("observe_")) return "warn";
  if (status && status >= 200 && status < 400) return "ok";
  return "accent";
}

export function AuditLogsPanel({
  token,
  config,
  messages,
  initialWindow,
  onClearWindow,
  onConfigureLogging,
  expired,
}: AuditLogsPanelProps) {
  const { auditLogs: copy, intercepts: labels, ui } = messages;
  const [action, setAction] = useState<AuditLogActionFilter>("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [domainFilter, setDomainFilter] = useState(initialWindow?.host ?? "");
  const [timePreset, setTimePreset] = useState<QuickTimePreset>("all");
  const [customWindow, setCustomWindow] = useState<TrendWindowSelection | null>(initialWindow ?? null);
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [reloadTick, setReloadTick] = useState(0);
  const [loading, setLoading] = useState(true);
  const [exportingFormat, setExportingFormat] = useState<"csv" | "jsonl" | null>(null);
  const [errorText, setErrorText] = useState("");
  const [data, setData] = useState<AuditLogQueryResponse | null>(null);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setCustomWindow(initialWindow ?? null);
    if (initialWindow?.host !== undefined) {
      setDomainFilter(initialWindow.host);
    }
  }, [initialWindow]);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedQuery(query), 180);
    return () => clearTimeout(timer);
  }, [query]);

  function buildParams(limit = 150): AuditLogQueryParams {
    const nowSec = Math.floor(Date.now() / 1000);
    let from: number | undefined;
    let to: number | undefined;
    if (customWindow) {
      from = customWindow.from;
      to = customWindow.to;
    } else if (timePreset === "15m") {
      from = nowSec - 900;
    } else if (timePreset === "1h") {
      from = nowSec - 3600;
    } else if (timePreset === "24h") {
      from = nowSec - 86400;
    }
    return {
      ...(from ? { from } : {}),
      ...(to ? { to } : {}),
      ...(domainFilter ? { host: domainFilter } : {}),
      ...(action !== "all" ? { action } : {}),
      ...(statusFilter !== "all" ? { status: statusFilter } : {}),
      ...(debouncedQuery.trim() ? { q: debouncedQuery.trim() } : {}),
      limit,
    };
  }

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setErrorText("");
    adminApi
      .fetchAuditLogs(token, buildParams(150))
      .then((res) => {
        if (!cancelled) {
          setData(res);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof UnauthorizedError) {
          expired();
          return;
        }
        setErrorText(err instanceof Error ? err.message : messages.statusBanner.loadFailed);
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [token, action, statusFilter, domainFilter, timePreset, customWindow, debouncedQuery, reloadTick]);

  async function handleExport(format: "csv" | "jsonl") {
    if (exportingFormat) return;
    setExportingFormat(format);
    try {
      const content = await adminApi.exportAuditLogs(token, format, buildParams(5000));
      const stamp = new Date().toISOString().slice(0, 19).replace(/[-:]/g, "").replace("T", "-");
      const mime = format === "csv" ? "text/csv;charset=utf-8" : "application/x-ndjson;charset=utf-8";
      downloadFile(`silkgate-audit-${stamp}.${format}`, content, mime);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        expired();
      } else {
        setErrorText(err instanceof Error ? err.message : messages.statusBanner.loadFailed);
      }
    } finally {
      setExportingFormat(null);
    }
  }

  const domainOptions = collectTrendDomains(undefined, config.sites, domainFilter);
  const showDomainFilter =
    hasMultiDomainPolicy(config.sites, config.routes) ||
    domainOptions.length > 0 ||
    Boolean(domainFilter);

  const actionFilters: readonly [AuditLogActionFilter, string][] = [
    ["all", copy.filterAll],
    ["passed", copy.filterPassed],
    ["challenged", copy.filterChallenged],
    ["blocked", copy.filterBlocked],
    ["error", copy.filterError],
  ];

  const scopeBadge =
    data?.scope === "all"
      ? copy.scopeBadgeAll
      : data?.scope === "blocked"
        ? copy.scopeBadgeBlocked
        : copy.scopeBadgeSecurity;
  const detailBadge =
    data?.detail === "forensic"
      ? copy.detailBadgeForensic
      : data?.detail === "minimal"
        ? copy.detailBadgeMinimal
        : copy.detailBadgeStandard;

  if (!loading && data && !data.enabled && data.files_count === 0) {
    return (
      <section class="panel inspector audit-disabled">
        <div class="empty">
          <Icon name="file" size={28} />
          <strong>{copy.disabledTitle}</strong>
          <p>{copy.disabledDesc}</p>
          <button type="button" class="btn-primary" onClick={onConfigureLogging}>
            <Icon name="studio" size={15} />
            {copy.configureButton}
          </button>
        </div>
      </section>
    );
  }

  const items = data?.items ?? [];

  return (
    <section class="panel inspector audit-panel">
      <div class="stream-toolbar audit-toolbar">
        <div class="seg-group" role="group" aria-label={copy.title}>
          {actionFilters.map(([id, label]) => (
            <button
              key={id}
              type="button"
              class="seg-btn"
              aria-pressed={action === id}
              onClick={() => setAction(id)}
            >
              {label}
            </button>
          ))}
        </div>

        <select
          class="audit-select"
          aria-label={copy.colStatus}
          value={statusFilter}
          onChange={(event) => setStatusFilter(event.currentTarget.value)}
        >
          <option value="all">{copy.statusAll}</option>
          <option value="2xx">2xx</option>
          <option value="4xx">4xx</option>
          <option value="5xx">5xx</option>
          <option value="403">403</option>
          <option value="429">429</option>
          <option value="502">502</option>
        </select>

        {showDomainFilter && (
          <select
            class="domain-filter"
            aria-label={labels.domainFilterLabel}
            value={domainFilter}
            onChange={(event) => setDomainFilter(event.currentTarget.value)}
          >
            <option value="">{labels.domainFilterAll}</option>
            {domainOptions.map((host) => (
              <option key={host} value={host}>
                {host}
              </option>
            ))}
          </select>
        )}

        {customWindow ? (
          <button
            type="button"
            class="btn small window-chip"
            title={copy.clearWindow}
            onClick={() => {
              setCustomWindow(null);
              onClearWindow?.();
            }}
          >
            <Icon name="clock" size={13} />
            {copy.windowChip.replace("{range}", formatWindowChipRange(customWindow.from, customWindow.to))}
            <Icon name="close" size={13} />
          </button>
        ) : (
          <select
            class="audit-select"
            aria-label={labels.colTime}
            value={timePreset}
            onChange={(event) => setTimePreset(event.currentTarget.value as QuickTimePreset)}
          >
            <option value="all">{copy.timeAll}</option>
            <option value="15m">{copy.time15m}</option>
            <option value="1h">{copy.time1h}</option>
            <option value="24h">{copy.time24h}</option>
          </select>
        )}

        <div class="input-icon">
          <Icon name="search" />
          <input
            type="search"
            ref={searchRef}
            value={query}
            aria-label={copy.searchPlaceholder}
            placeholder={copy.searchPlaceholder}
            onInput={(event) => setQuery(event.currentTarget.value)}
            onKeyDown={(event) => {
              if (event.key === "Escape" && !event.isComposing) {
                event.preventDefault();
                setQuery("");
              }
            }}
          />
          {query && (
            <button
              type="button"
              class="icon-button"
              aria-label={ui.clear}
              onClick={() => {
                setQuery("");
                searchRef.current?.focus();
              }}
            >
              <Icon name="close" />
            </button>
          )}
        </div>

        <div class="tools">
          <button
            type="button"
            class="btn"
            aria-label={messages.header.refresh}
            title={messages.header.refresh}
            onClick={() => setReloadTick((val) => val + 1)}
          >
            <Icon name="refresh" />
          </button>
          <button
            type="button"
            class="btn"
            disabled={!items.length || Boolean(exportingFormat)}
            onClick={() => void handleExport("csv")}
          >
            <Icon name="download" />
            {exportingFormat === "csv" ? copy.exporting : copy.exportCsv}
          </button>
          <button
            type="button"
            class="btn"
            disabled={!items.length || Boolean(exportingFormat)}
            onClick={() => void handleExport("jsonl")}
          >
            <Icon name="file" />
            {exportingFormat === "jsonl" ? copy.exporting : copy.exportJsonl}
          </button>
        </div>
      </div>

      {data && (
        <div class="audit-meta-bar">
          <div class="tools audit-meta-info">
            <span class="badge">{scopeBadge}</span>
            <span class="badge">{detailBadge}</span>
            <small class="truncate">
              <code title={data.file_path}>{data.file_path}</code> ·{" "}
              {copy.diskUsage
                .replace("{used}", formatByteSize(data.total_disk_bytes))
                .replace("{files}", String(data.files_count))}
              {data.max_disk_bytes > 0 && (
                <> ({copy.diskCap.replace("{max}", formatByteSize(data.max_disk_bytes))})</>
              )}
            </small>
          </div>
          <button type="button" class="text-button" onClick={onConfigureLogging}>
            {data.enabled ? copy.policyLink : copy.configureButton}
            <Icon name="arrow" />
          </button>
        </div>
      )}

      {errorText && (
        <div class="notice err audit-inline-notice" role="alert">
          {errorText}
        </div>
      )}
      {data?.truncated && (
        <p class="remedy-hint warn">
          {copy.truncatedNotice.replace("{count}", String(items.length))}
        </p>
      )}

      {loading && !data ? (
        <div class="empty">
          <span class="spinner" />
          {copy.loading}
        </div>
      ) : items.length === 0 ? (
        <div class="empty">
          <Icon name="search" size={24} />
          {copy.empty}
        </div>
      ) : (
        <div class="event-list audit-list">
          <div class="event-grid column-names audit-grid">
            <span>{labels.colTime}</span>
            <span>{copy.colStatus}</span>
            <span>{labels.colMethodPath}</span>
            <span>{labels.colNetwork}</span>
            <span>{copy.colDuration}</span>
            <span>{labels.colAction}</span>
            <span />
          </div>
          {items.map((row: AuditLogRow, index: number) => {
            const rowKey = `${row.ts}-${row.request_id || row.id || index}-${row.path || ""}`;
            const open = expandedKey === rowKey;
            const tone = statusBadgeTone(row.status, row.action);
            const actionLabel = labels.actions[row.action] || row.action;
            const categoryLabel = (row.category && labels.categories[row.category]) || row.category || "—";
            const reasonLabel = (row.reason && labels.reasons[row.reason]) || row.reason || "—";
            const netTag = formatInterceptNetworkTag({
              country: row.country,
              asn: row.asn,
              as_org: row.as_org,
            });

            return (
              <article key={rowKey} class="event" data-open={open}>
                <div class="event-grid audit-grid">
                  <button
                    type="button"
                    class="event-summary audit-summary"
                    aria-expanded={open}
                    onClick={() => setExpandedKey(open ? null : rowKey)}
                  >
                    <time>{formatLogTimestamp(row.ts)}</time>
                    <span>
                      <span class={`badge badge-${tone}`}>{row.status ?? "—"}</span>
                    </span>
                    <span class="request">
                      {row.method && <b>{row.method}</b>}
                      {row.host && <span class="host-tag">{row.host}</span>}
                      <code>{row.path || "/"}</code>
                    </span>
                    <span class="source">
                      <span>{row.ip}</span>
                      {row.datacenter && <span class="badge">{ui.datacenter}</span>}
                      {netTag !== "-" && <small class="truncate">{netTag}</small>}
                    </span>
                    <span class="audit-latency">
                      {row.duration_ms !== null && row.duration_ms !== undefined
                        ? `${row.duration_ms} ms`
                        : "—"}
                    </span>
                    <span class={`badge badge-${tone} outcome`}>{actionLabel}</span>
                    <Icon name="down" size={15} />
                  </button>
                </div>
                {open && (
                  <dl class="forensics">
                    <div>
                      <dt>{labels.colIp}</dt>
                      <dd>
                        <code>{row.ip}</code>
                        <CopyButton value={row.ip} messages={messages} compact />
                        <button
                          type="button"
                          class="btn small"
                          onClick={() => {
                            setQuery(row.ip);
                            setExpandedKey(null);
                          }}
                        >
                          {labels.filterIp}
                        </button>
                      </dd>
                    </div>
                    <div>
                      <dt>{labels.colCategory}</dt>
                      <dd>{categoryLabel}</dd>
                    </div>
                    <div>
                      <dt>{labels.colReason}</dt>
                      <dd>{reasonLabel}</dd>
                    </div>
                    {row.request_id && (
                      <div>
                        <dt>{copy.fieldRequestId}</dt>
                        <dd>
                          <code>{row.request_id}</code>
                          <CopyButton value={row.request_id} messages={messages} compact />
                        </dd>
                      </div>
                    )}
                    {row.session_tag && (
                      <div>
                        <dt>{copy.fieldSessionTag}</dt>
                        <dd>
                          <code>{row.session_tag}</code>
                          <button
                            type="button"
                            class="btn small"
                            onClick={() => {
                              setAction("all");
                              setStatusFilter("all");
                              setQuery(row.session_tag ?? "");
                              setExpandedKey(null);
                            }}
                          >
                            {copy.traceSession}
                          </button>
                        </dd>
                      </div>
                    )}
                    {row.upstream_target && (
                      <div>
                        <dt>{copy.fieldUpstream}</dt>
                        <dd>
                          <code>
                            {row.upstream_target}
                            {row.upstream_status ? ` (HTTP ${row.upstream_status})` : ""}
                          </code>
                        </dd>
                      </div>
                    )}
                    {(row.duration_ms !== undefined || row.upstream_ms !== undefined) && (
                      <div>
                        <dt>{copy.fieldTiming}</dt>
                        <dd>
                          <code>
                            {row.duration_ms ?? 0} ms / {row.upstream_ms ?? "—"} ms
                          </code>
                        </dd>
                      </div>
                    )}
                    {(row.bytes_in !== undefined || row.bytes_out !== undefined) && (
                      <div>
                        <dt>{copy.fieldBytes}</dt>
                        <dd>
                          <code>
                            {formatByteSize(row.bytes_in)} / {formatByteSize(row.bytes_out)}
                          </code>
                        </dd>
                      </div>
                    )}
                    {(row.proto || row.tls_tier) && (
                      <div>
                        <dt>{copy.fieldProto}</dt>
                        <dd>
                          <code>
                            {[row.proto, row.tls_tier].filter(Boolean).join(" · ")}
                          </code>
                        </dd>
                      </div>
                    )}
                    {row.query && (
                      <div class="agent">
                        <dt>{copy.fieldQuery}</dt>
                        <dd>
                          <code>?{row.query}</code>
                        </dd>
                      </div>
                    )}
                    {row.referer && (
                      <div class="agent">
                        <dt>{copy.fieldReferer}</dt>
                        <dd>
                          <code>{row.referer}</code>
                        </dd>
                      </div>
                    )}
                    {row.verify_detail && (
                      <div class="forensic-diagnosis">
                        <dt>{labels.colVerifyDetail}</dt>
                        <dd>
                          <span>{labels.verifyDetails[row.verify_detail] || row.verify_detail}</span>
                          <code>{row.verify_detail}</code>
                        </dd>
                      </div>
                    )}
                    {row.ua && (
                      <div class="agent">
                        <dt>{ui.userAgent}</dt>
                        <dd>
                          <code>{row.ua}</code>
                        </dd>
                      </div>
                    )}
                  </dl>
                )}
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
