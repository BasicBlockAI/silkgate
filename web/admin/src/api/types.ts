export type BotPolicyAction = "allow" | "challenge" | "deny";
export type BotCategoryField = "seo_engines" | "ai_search" | "ai_coding" | "ai_training";
export type RouteGateLevel = "exempt" | "silent" | "checkbox";
export type AsnRuleMode = "clear" | "escalate" | "deny";
export type CountryRuleMode = "clear" | "escalate" | "deny" | "target";
export type NonTargetCountryAction = "none" | "escalate" | "deny";
export type IpRuleMode = "clear" | "allow" | "deny";
export type ProtectionMode = "enforce" | "observe";
export type GearboxSensitivity = "relaxed" | "balanced" | "strict";
export type GearboxGear = "normal" | "escalated";
export type RemoteFeedTarget =
  | "oai_search_bot"
  | "perplexity_bot"
  | "duck_duck_bot"
  | "googlebot"
  | "bingbot"
  | "applebot"
  | "verified_bots";

export interface RemoteBotFeedConfig {
  readonly name: string;
  readonly url: string;
  readonly target: RemoteFeedTarget;
}

export interface BotFeedsStatusView {
  readonly configured_feeds: number;
  readonly synced_prefixes: number;
  readonly last_sync_unix: number;
  readonly last_error: string | null;
}

export interface GearboxConfig {
  readonly enabled: boolean;
  readonly sensitivity: GearboxSensitivity;
}

export interface GearboxTelemetrySnapshot {
  readonly enabled: boolean;
  readonly active_gear: GearboxGear;
  readonly origin_stress_pct: number;
  readonly baseline_latency_ms: number;
  readonly fast_latency_ms: number;
  readonly fast_error_rate_bps: number;
  readonly auto_escalations_total: number;
}

export interface CrawlerBucketCounts {
  readonly allowed: number;
  readonly challenged: number;
  readonly denied: number;
}

export interface RouteTelemetryItem {
  readonly path: string;
  readonly hits: number;
  readonly avg_latency_ms: number;
  readonly max_latency_ms: number;
}

export interface AsnTelemetryItem {
  readonly asn: number;
  readonly as_org: string;
  readonly country: string;
  readonly is_datacenter: boolean;
  readonly allowed: number;
  readonly challenged: number;
  readonly denied: number;
}

export interface CountryTelemetryItem {
  readonly country: string;
  readonly allowed: number;
  readonly challenged: number;
  readonly denied: number;
}

export interface TrendBucketPoint {
  readonly ts: number;
  readonly passed?: number;
  readonly challenged?: number;
  readonly blocked?: number;
  readonly upstream_errors?: number;
  readonly top_target?: string | null;
  readonly top_source?: string | null;
}

export interface SiteTrendSeriesView {
  readonly minutes_24h?: readonly TrendBucketPoint[];
  readonly hours_7d?: readonly TrendBucketPoint[];
}

export interface TrendsSnapshot {
  readonly now_unix: number;
  readonly minutes_24h?: readonly TrendBucketPoint[];
  readonly hours_7d?: readonly TrendBucketPoint[];
  readonly sites?: Readonly<Record<string, SiteTrendSeriesView>>;
}

export interface MetricsSnapshot {
  readonly event_logs_dropped_total?: number;
  readonly cumulative_since_unix?: number;
  readonly human_passed_total: number;
  readonly exempt_passed_total: number;
  readonly silent_challenges_issued: number;
  readonly checkbox_challenges_issued: number;
  readonly silent_challenges_solved: number;
  readonly checkbox_challenges_solved: number;
  readonly challenges_escalated: number;
  readonly datacenter_escalations_total: number;
  readonly country_escalations_total?: number;
  readonly challenges_rejected: number;
  readonly cookie_exports_blocked: number;
  readonly replays_or_pools_blocked: number;
  readonly dynamic_sigs_blocked: number;
  readonly session_rate_limited_total: number;
  readonly upstream_errors_total: number;
  readonly recent_60s_passed: number;
  readonly recent_60s_intercepted: number;
  readonly verified_seo: CrawlerBucketCounts;
  readonly social_preview: CrawlerBucketCounts;
  readonly ai_search: CrawlerBucketCounts;
  readonly ai_coding: CrawlerBucketCounts;
  readonly ai_training: CrawlerBucketCounts;
  readonly spoofed_seo: CrawlerBucketCounts;
  readonly top_routes: readonly RouteTelemetryItem[];
  readonly top_asns: readonly AsnTelemetryItem[];
  readonly top_countries?: readonly CountryTelemetryItem[];
  readonly gearbox: GearboxTelemetrySnapshot;
  readonly trends?: TrendsSnapshot;
}

export interface SiteRule {
  readonly host: string;
  readonly target: string;
  readonly preserve_host?: boolean | null;
  readonly target_host?: string | null;
  readonly target_sni?: string | null;
  readonly cert_file?: string | null;
  readonly key_file?: string | null;
}

export interface SiteView extends SiteRule {
  readonly has_custom_tls?: boolean;
}

export interface RouteRule {
  readonly host?: string | null;
  readonly pattern: string;
  readonly level: RouteGateLevel;
  readonly session_rpm?: number | null;
  readonly require_dynamic_sig?: boolean;
}

export interface BotsConfig {
  readonly seo_engines: BotPolicyAction;
  readonly social_previews: BotPolicyAction;
  readonly social_preview_rpm: number;
  readonly ai_search: BotPolicyAction;
  readonly ai_coding: BotPolicyAction;
  readonly ai_coding_rpm: number;
  readonly ai_training: BotPolicyAction;
  readonly spoofed_bots: BotPolicyAction;
  readonly emit_content_signals?: boolean;
  readonly verified_bot_cidrs: readonly string[];
  readonly auto_sync_official_feeds: boolean;
  readonly feed_refresh_secs: number;
  readonly feeds_cache_file?: string;
  readonly remote_feeds: readonly RemoteBotFeedConfig[];
}

export interface ChallengePageConfig {
  readonly contact_email?: string | null;
  readonly legal_url?: string | null;
  readonly legal_label?: string | null;
}

export interface SecurityConfig {
  readonly protection_mode: ProtectionMode;
  readonly bypass_token_configured?: boolean;
  readonly cookie_name: string;
  readonly cookie_domain: string | null;
  readonly auto_inject_sdk?: boolean;
  readonly api_sig_domains?: readonly string[];
  readonly cookie_ttl_secs: number;
  readonly spa_grace_secs: number;
  readonly strict_ip_binding: boolean;
  readonly exempt_static_assets?: boolean;
  readonly verify_rate_limit_per_min: number;
  readonly allow_ips: readonly string[];
  readonly deny_ips: readonly string[];
}

export interface GeoIpView {
  readonly asn_db_file: string;
  readonly country_db_file: string;
  readonly asn_db_loaded: boolean;
  readonly country_db_loaded: boolean;
  readonly escalate_datacenter_asn: boolean;
  readonly escalate_asns: readonly number[];
  readonly deny_asns: readonly number[];
  readonly target_countries?: readonly string[];
  readonly non_target_action?: NonTargetCountryAction;
  readonly escalate_countries?: readonly string[];
  readonly deny_countries?: readonly string[];
}

export interface GeoIpPolicyPatch {
  readonly escalate_datacenter_asn: boolean;
  readonly escalate_asns: readonly number[];
  readonly deny_asns: readonly number[];
  readonly target_countries?: readonly string[];
  readonly non_target_action?: NonTargetCountryAction;
  readonly escalate_countries?: readonly string[];
  readonly deny_countries?: readonly string[];
}

export interface TopologyDiagnosticsView {
  readonly untrusted_private_proxy_hits: number;
  readonly untrusted_private_proxy_ip: string | null;
  readonly untrusted_cdn_suspected: boolean;
  readonly untrusted_cdn_hits: number;
  readonly untrusted_cdn_sample_ip: string | null;
  readonly missing_forwarded_proto_hits: number;
  readonly trusted_proxies: readonly string[];
  readonly trust_cloudflare_ips?: boolean;
  readonly real_ip_header?: string | null;
}

export type AcmeDomainState = "pending" | "issuing" | "valid" | "retry_scheduled";

export interface AcmeDomainStatusView {
  readonly domain: string;
  readonly state: AcmeDomainState;
  readonly expires_at_unix: number;
  readonly next_retry_unix: number;
  readonly last_error?: string | null;
}

export interface AcmeStatusView {
  readonly enabled: boolean;
  readonly directory_url: string;
  readonly http_redirect_active: boolean;
  readonly http_redirect_addr?: string | null;
  readonly domains: readonly AcmeDomainStatusView[];
  readonly skipped_wildcards?: readonly string[];
}

export interface TlsView {
  readonly cert_file?: string | null;
  readonly key_file?: string | null;
  readonly has_manual_tls?: boolean;
  readonly acme_enabled: boolean;
  readonly acme_email?: string | null;
  readonly acme_domains?: readonly string[];
  readonly acme_directory_url?: string | null;
  readonly http_redirect_bind?: string | null;
}

export interface TlsPolicyPatch {
  readonly cert_file?: string;
  readonly key_file?: string;
  readonly acme_enabled?: boolean;
  readonly acme_email?: string;
  readonly acme_domains?: readonly string[];
  readonly acme_directory_url?: string;
  readonly http_redirect_bind?: string;
}

export type EventLogMode = "off" | "file" | "stdout";
export type LogScope = "blocked" | "security" | "all";
export type LogDetail = "minimal" | "standard" | "forensic";
export type WebhookFormat =
  | "auto"
  | "generic"
  | "feishu"
  | "dingtalk"
  | "wecom"
  | "slack"
  | "discord"
  | "telegram";
export type ResolvedWebhookFormat = Exclude<WebhookFormat, "auto">;
export type AlertLocaleChoice = "auto" | "en" | "zh-CN";
export type SmtpTlsMode = "implicit_tls" | "starttls" | "none";
export type CustomAlertSignal =
  | "origin_5xx"
  | "blocked_403"
  | "api_abuse"
  | "rate_limit_429"
  | "dynamic_sig_403"
  | "challenge_spike";
export type AlertChannelTarget = "all" | "webhook" | "email";

export interface CustomAlertRuleConfig {
  readonly name: string;
  readonly enabled?: boolean;
  readonly signal: CustomAlertSignal;
  readonly host?: string | null;
  readonly path?: string | null;
  readonly window_secs: number;
  readonly threshold: number;
  readonly cooldown_secs?: number | null;
  readonly channels?: AlertChannelTarget;
}

export interface EmailAlertsView {
  readonly enabled: boolean;
  readonly smtp_host?: string | null;
  readonly smtp_port: number;
  readonly tls: SmtpTlsMode;
  readonly username?: string | null;
  readonly password_configured?: boolean;
  readonly from?: string | null;
  readonly from_name?: string | null;
  readonly to: readonly string[];
}

export interface EmailAlertPolicyPatch {
  readonly enabled?: boolean;
  readonly smtp_host?: string;
  readonly smtp_port?: number;
  readonly tls?: SmtpTlsMode;
  readonly username?: string;
  readonly password?: string;
  readonly from?: string;
  readonly from_name?: string;
  readonly to?: readonly string[];
}

export interface AlertsPolicyPatch {
  readonly enabled?: boolean;
  readonly webhook_enabled?: boolean;
  readonly webhook_url?: string;
  readonly secret?: string;
  readonly format?: WebhookFormat;
  readonly locale?: AlertLocaleChoice;
  readonly cooldown_secs?: number;
  readonly origin_5xx_per_min?: number;
  readonly blocked_403_per_min?: number;
  readonly api_abuse_per_min?: number;
  readonly admin_login_failed_per_min?: number;
  readonly block_spike_per_min?: number;
  readonly cert_expiry_days?: number;
  readonly notify_resolved?: boolean;
  readonly email?: EmailAlertPolicyPatch;
  readonly rules?: readonly CustomAlertRuleConfig[];
}

export interface AlertsView {
  readonly enabled: boolean;
  readonly webhook_enabled?: boolean;
  readonly webhook_url?: string | null;
  readonly secret_configured?: boolean;
  readonly format: WebhookFormat;
  readonly locale: AlertLocaleChoice;
  readonly cooldown_secs: number;
  readonly origin_5xx_per_min: number;
  readonly blocked_403_per_min?: number;
  readonly api_abuse_per_min?: number;
  readonly admin_login_failed_per_min?: number;
  readonly block_spike_per_min?: number;
  readonly cert_expiry_days: number;
  readonly notify_resolved: boolean;
  readonly email?: EmailAlertsView;
  readonly rules?: readonly CustomAlertRuleConfig[];
}

export interface AlertsStatusView {
  readonly resolved_format: ResolvedWebhookFormat;
  readonly active_incidents: number;
  readonly total_sent: number;
  readonly total_failed: number;
  readonly email_sent?: number;
  readonly email_failed?: number;
  readonly last_sent_unix: number;
  readonly last_event?: string | null;
  readonly last_error?: string | null;
  readonly last_email_error?: string | null;
}

export interface AlertTestRequest {
  readonly webhook_url?: string;
  readonly secret?: string;
  readonly use_saved_secret?: boolean;
  readonly format?: WebhookFormat;
  readonly locale?: AlertLocaleChoice;
}

export interface AlertTestResponse {
  readonly delivered: boolean;
  readonly resolved_format: ResolvedWebhookFormat;
  readonly sent_at_unix: number;
}

export interface EmailTestRequest {
  readonly smtp_host?: string;
  readonly smtp_port?: number;
  readonly tls?: SmtpTlsMode;
  readonly username?: string;
  readonly password?: string;
  readonly use_saved_password?: boolean;
  readonly from?: string;
  readonly from_name?: string;
  readonly to?: readonly string[];
  readonly locale?: AlertLocaleChoice;
}

export interface EmailTestResponse {
  readonly delivered: boolean;
  readonly recipients: number;
  readonly sent_at_unix: number;
}

export const DEFAULT_EMAIL_ALERTS = {
  enabled: false,
  smtp_host: "",
  smtp_port: 465,
  tls: "implicit_tls" as SmtpTlsMode,
  username: "",
  password_configured: false,
  from: "",
  from_name: "",
  to: [] as readonly string[],
};

export const DEFAULT_ALERTS = {
  enabled: false,
  webhook_enabled: true,
  webhook_url: "",
  secret_configured: false,
  format: "auto" as WebhookFormat,
  locale: "auto" as AlertLocaleChoice,
  cooldown_secs: 900,
  origin_5xx_per_min: 10,
  blocked_403_per_min: 60,
  api_abuse_per_min: 30,
  admin_login_failed_per_min: 5,
  block_spike_per_min: 0,
  cert_expiry_days: 14,
  notify_resolved: true,
};

export interface LoggingPolicyPatch {
  readonly event_log: EventLogMode;
  readonly scope?: LogScope;
  readonly detail?: LogDetail;
  readonly max_file_size_mb: number;
  readonly max_files?: number;
  readonly compress_rotated?: boolean;
  readonly exclude_health_checks?: boolean;
  readonly exclude_static_assets?: boolean;
  readonly redact_sensitive_query?: boolean;
  readonly propagate_request_id?: boolean;
  readonly exclude_paths?: readonly string[];
}

export interface LoggingView extends LoggingPolicyPatch {
  readonly file: string;
}

export const DEFAULT_LOGGING: Required<LoggingView> = {
  event_log: "off",
  scope: "security",
  detail: "standard",
  file: "./data/events.jsonl",
  max_file_size_mb: 10,
  max_files: 5,
  compress_rotated: true,
  exclude_health_checks: true,
  exclude_static_assets: false,
  redact_sensitive_query: true,
  propagate_request_id: false,
  exclude_paths: [],
};

export type AuditLogActionFilter = "all" | "passed" | "challenged" | "blocked" | "error";

export interface AuditLogQueryParams {
  readonly from?: number;
  readonly to?: number;
  readonly host?: string;
  readonly site?: string;
  readonly action?: AuditLogActionFilter;
  readonly status?: string;
  readonly q?: string;
  readonly limit?: number;
}

export interface AuditLogRow {
  readonly ts: number;
  readonly kind: string;
  readonly id?: number | null;
  readonly request_id?: string;
  readonly ip: string;
  readonly country?: string;
  readonly asn?: number | null;
  readonly as_org?: string;
  readonly datacenter?: boolean;
  readonly host?: string;
  readonly site?: string;
  readonly method?: string;
  readonly path?: string;
  readonly query?: string;
  readonly status?: number | null;
  readonly upstream_status?: number | null;
  readonly upstream_target?: string;
  readonly action: string;
  readonly category?: string;
  readonly reason?: string;
  readonly verify_detail?: string | null;
  readonly duration_ms?: number | null;
  readonly upstream_ms?: number | null;
  readonly bytes_in?: number | null;
  readonly bytes_out?: number | null;
  readonly ua?: string;
  readonly referer?: string;
  readonly proto?: string;
  readonly tls_tier?: string;
  readonly session_tag?: string;
}

export interface AuditLogQueryResponse {
  readonly enabled: boolean;
  readonly event_log: EventLogMode;
  readonly scope: LogScope;
  readonly detail: LogDetail;
  readonly file_path: string;
  readonly files_count: number;
  readonly total_disk_bytes: number;
  readonly max_disk_bytes: number;
  readonly truncated: boolean;
  readonly incomplete?: boolean;
  readonly items: readonly AuditLogRow[];
}

export interface AdminConfigResponse {
  readonly config_revision?: number;
  readonly proxy_bind: string;
  readonly upstream_target: string;
  readonly expose_identity_headers: boolean;
  readonly default_locale: string;
  readonly auth_required: boolean;
  readonly admin_username: string;
  readonly admin_entry_path: string | null;
  readonly tls?: TlsView;
  readonly acme_status?: AcmeStatusView;
  readonly security: SecurityConfig;
  readonly challenge: ChallengePageConfig;
  readonly bots: BotsConfig;
  readonly bot_feeds_status: BotFeedsStatusView;
  readonly geoip: GeoIpView;
  readonly diagnostics?: TopologyDiagnosticsView;
  readonly logging?: LoggingView;
  readonly alerts?: AlertsView;
  readonly alerts_status?: AlertsStatusView;
  readonly gearbox: GearboxConfig;
  readonly sites?: readonly SiteView[];
  readonly routes: readonly RouteRule[];
}

export interface AdminConfigPatch {
  readonly upstream_target?: string;
  readonly sites?: readonly SiteRule[];
  readonly protection_mode?: ProtectionMode;
  readonly bypass_token?: string;
  readonly logging?: LoggingPolicyPatch;
  readonly alerts?: AlertsPolicyPatch;
  readonly expose_identity_headers?: boolean;
  readonly trusted_proxies?: readonly string[];
  readonly trust_cloudflare_ips?: boolean;
  readonly real_ip_header?: string;
  readonly tls?: TlsPolicyPatch;
  readonly cookie_ttl_secs?: number;
  readonly cookie_domain?: string;
  readonly auto_inject_sdk?: boolean;
  readonly api_sig_domains?: readonly string[];
  readonly strict_ip_binding?: boolean;
  readonly exempt_static_assets?: boolean;
  readonly verify_rate_limit_per_min?: number;
  readonly allow_ips?: readonly string[];
  readonly deny_ips?: readonly string[];
  readonly challenge?: ChallengePageConfig;
  readonly bots?: BotsConfig;
  readonly geoip?: GeoIpPolicyPatch;
  readonly gearbox?: GearboxConfig;
  readonly routes?: readonly RouteRule[];
}

export interface InterceptRecord {
  readonly id: number;
  readonly timestamp_unix: number;
  readonly client_ip: string;
  readonly asn: number | null;
  readonly as_org: string;
  readonly country: string;
  readonly is_datacenter: boolean;
  readonly host?: string;
  readonly method: string;
  readonly path: string;
  readonly user_agent: string;
  readonly category: string;
  readonly reason: string;
  readonly action: string;
  readonly verify_detail?: string | null;
}

export interface TomlValidationSummary {
  readonly upstream_target: string;
  readonly protection_mode: ProtectionMode;
  readonly sites_count?: number;
  readonly routes_count: number;
  readonly dynamic_sig_routes_count: number;
  readonly allow_ips_count: number;
  readonly deny_ips_count: number;
}

export interface RawTomlReadResponse {
  readonly toml: string;
  readonly backing_path: string | null;
}

export interface RawTomlValidateResponse {
  readonly valid: boolean;
  readonly summary?: TomlValidationSummary;
  readonly error?: string;
}

export interface RawTomlApplyResponse {
  readonly config: AdminConfigResponse;
  readonly toml: string;
}

export type AdminAuthMode = "none" | "credentials" | "credentials_or_bearer";

export interface AdminSessionStatus {
  readonly authenticated: boolean;
  readonly auth_required: boolean;
  readonly username: string;
  readonly auth_mode: AdminAuthMode;
  readonly entry_path: string | null;
}

export interface BotPolicyConflict {
  readonly field: BotCategoryField;
  readonly gateway_action: BotPolicyAction;
  readonly robots_action: BotPolicyAction;
  readonly source_hint: string;
}

export interface OriginDiscoveryDraftTarget {
  readonly target: string;
  readonly preserve_host?: boolean | null;
  readonly target_host?: string | null;
  readonly target_sni?: string | null;
}

export interface OriginAgentDiscoveryReport {
  readonly scanned_host?: string | null;
  readonly discovered_files: readonly string[];
  readonly missing_exempt_routes: readonly string[];
  readonly bot_conflicts: readonly BotPolicyConflict[];
  readonly content_signal_preview: string;
}

export interface AdminLoginResponse {
  readonly authenticated: boolean;
  readonly username: string;
}
