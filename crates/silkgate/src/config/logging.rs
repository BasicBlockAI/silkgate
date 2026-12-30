//! Opt-in non-blocking `JSONL` request audit & security event stream configuration (`[logging]`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::schema::ConfigError;
use crate::core::route_policy::{RouteGateLevel, RouteRule};

/// Default local rotating `JSONL` audit/security event stream file path (`./data/events.jsonl`).
pub const DEFAULT_EVENT_LOG_FILE: &str = "./data/events.jsonl";

/// Default per-file rotation size cap in MiB (`10 MiB`).
pub const DEFAULT_EVENT_LOG_MAX_SIZE_MB: u32 = 10;

/// Maximum per-file rotation size cap in MiB (`1,024 MiB`; `0` disables internal size rotation for external `logrotate`).
pub const MAX_EVENT_LOG_FILE_SIZE_MB: u32 = 1_024;

/// Default number of rotated history files retained on disk (`5` backups: `.1` .. `.5`).
pub const DEFAULT_EVENT_LOG_MAX_FILES: u32 = 5;

/// Maximum number of rotated history files retained on disk (`30` backups).
pub const MAX_EVENT_LOG_MAX_FILES: u32 = 30;

/// Maximum number of excluded path patterns in `[logging] exclude_paths`.
pub const MAX_LOGGING_EXCLUDE_PATHS: usize = 64;

/// Output sink mode for structured `JSONL` request audit & security events (`[logging] event_log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventLogMode {
    /// Disabled (default): spawns zero background threads and allocates zero queue memory (`0 ns`).
    #[default]
    Off,
    /// Appends micro-batched `JSONL` records to a size-capped self-rotating `0600` file (with optional `.gz` history).
    File,
    /// Writes micro-batched `JSONL` records to standard output on an isolated OS thread.
    Stdout,
}

impl EventLogMode {
    /// Canonical TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::File => "file",
            Self::Stdout => "stdout",
        }
    }

    /// Parses an environment variable / CLI string (`"off" | "file" | "stdout"`).
    #[must_use]
    pub fn parse_flexible(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "false" | "0" => Some(Self::Off),
            "file" => Some(Self::File),
            "stdout" => Some(Self::Stdout),
            _ => None,
        }
    }
}

/// Which traffic classes are written when `event_log != "off"` (`[logging] scope`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogScope {
    /// Logs only hard blocks (`403`, `429`), failed challenge verifications, and `5xx` upstream errors.
    Blocked,
    /// Logs all intercepts, issued challenges, verification resolutions, and `5xx` upstream errors (default).
    #[default]
    Security,
    /// Full compliance access log: records 100% of requests (passed humans, exempted routes, bots, challenges, and blocks).
    All,
}

impl LogScope {
    /// Canonical TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Security => "security",
            Self::All => "all",
        }
    }

    /// Parses an environment variable string (`"blocked" | "security" | "all"`).
    #[must_use]
    pub fn parse_flexible(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "blocked" | "deny" | "errors" => Some(Self::Blocked),
            "security" | "events" | "intercepts" => Some(Self::Security),
            "all" | "access" | "full" | "compliance" => Some(Self::All),
            _ => None,
        }
    }
}

/// Per-record field verbosity written to `JSONL` output (`[logging] detail`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogDetail {
    /// Privacy-minimal fields: timestamp, client IP, host, method, path (no query), action, status, and duration.
    Minimal,
    /// Standard operational fields: adds `User-Agent`, GeoIP/ASN, upstream status/latency/target, bytes in/out, and forensic reason (default).
    #[default]
    Standard,
    /// Full compliance & forensic fields: adds `request_id`, query string (optionally redacted), `Referer`, protocol/TLS tier, and keyed `session_tag`.
    Forensic,
}

impl LogDetail {
    /// Canonical TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Standard => "standard",
            Self::Forensic => "forensic",
        }
    }

    /// Parses an environment variable string (`"minimal" | "standard" | "forensic"`).
    #[must_use]
    pub fn parse_flexible(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "minimal" | "compact" | "min" => Some(Self::Minimal),
            "standard" | "normal" | "default" => Some(Self::Standard),
            "forensic" | "full" | "verbose" => Some(Self::Forensic),
            _ => None,
        }
    }
}

/// Non-blocking request audit & security `JSONL` stream settings (`[logging]`).
#[expect(
    clippy::struct_excessive_bools,
    reason = "Flat [logging] TOML configuration table exposing independent operator toggle switches"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Sink destination (`"off"` by default; `"file"` or `"stdout"`).
    #[serde(default)]
    pub event_log: EventLogMode,
    /// Recorded request scope when active (`"blocked" | "security" | "all"`, default `"security"`).
    #[serde(default)]
    pub scope: LogScope,
    /// Field verbosity per log record (`"minimal" | "standard" | "forensic"`, default `"standard"`).
    #[serde(default)]
    pub detail: LogDetail,
    /// Rotating `0600` output file path used when `event_log = "file"` (`./data/events.jsonl` by default).
    #[serde(default = "default_event_log_file")]
    pub file: PathBuf,
    /// Per-file size cap in MiB (`0..=1024`, default `10`; `0` disables internal size rotation for external `logrotate`).
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u32,
    /// Number of rotated history files retained (`1..=30`, default `5`).
    #[serde(default = "default_max_files")]
    pub max_files: u32,
    /// Compress rotated history files (`.1.gz` .. `.N.gz`) asynchronously on background rotation (`true` by default).
    #[serde(default = "default_true")]
    pub compress_rotated: bool,
    /// Skip `/__silkgate/healthz` and `X-Silkgate-Bypass` synthetic probes on normal passes (`true` by default).
    #[serde(default = "default_true")]
    pub exclude_health_checks: bool,
    /// Skip passed static media subresource requests (`.png`, `.js`, `.css`, `.woff2`) in `scope = "all"` (`false` by default).
    #[serde(default)]
    pub exclude_static_assets: bool,
    /// Automatically mask sensitive query parameter values (`token`, `key`, `secret`, `password`, `code`, `jwt`, `sig`) to `[REDACTED]` (`true` by default).
    #[serde(default = "default_true")]
    pub redact_sensitive_query: bool,
    /// Stamp and forward `X-Request-Id` upstream and on responses for 1:1 backend log correlation (`false` by default).
    #[serde(default)]
    pub propagate_request_id: bool,
    /// Optional URL path patterns (`/healthz`, `/internal/ping/*`) excluded from `scope = "all"` normal pass logs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            event_log: EventLogMode::Off,
            scope: LogScope::Security,
            detail: LogDetail::Standard,
            file: default_event_log_file(),
            max_file_size_mb: DEFAULT_EVENT_LOG_MAX_SIZE_MB,
            max_files: DEFAULT_EVENT_LOG_MAX_FILES,
            compress_rotated: true,
            exclude_health_checks: true,
            exclude_static_assets: false,
            redact_sensitive_query: true,
            propagate_request_id: false,
            exclude_paths: Vec::new(),
        }
    }
}

impl LoggingConfig {
    /// Validates `[logging]` bounds, retention counts, and path exclusion patterns.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `file` is empty, numeric bounds are exceeded, or an excluded path pattern is invalid.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.file.as_os_str().is_empty()
            || self.file.to_str().is_some_and(|raw| raw.trim().is_empty())
        {
            return Err(ConfigError::Validation(
                "`logging.file` must not be empty".to_owned(),
            ));
        }
        if self.max_file_size_mb > MAX_EVENT_LOG_FILE_SIZE_MB {
            return Err(ConfigError::Validation(format!(
                "`logging.max_file_size_mb` must be between 0 and {MAX_EVENT_LOG_FILE_SIZE_MB} MiB (0 = external logrotate)"
            )));
        }
        if !(1..=MAX_EVENT_LOG_MAX_FILES).contains(&self.max_files) {
            return Err(ConfigError::Validation(format!(
                "`logging.max_files` must be between 1 and {MAX_EVENT_LOG_MAX_FILES}"
            )));
        }
        if self.exclude_paths.len() > MAX_LOGGING_EXCLUDE_PATHS {
            return Err(ConfigError::Validation(format!(
                "`logging.exclude_paths` supports at most {MAX_LOGGING_EXCLUDE_PATHS} patterns"
            )));
        }
        for pattern in &self.exclude_paths {
            let trimmed = pattern.trim();
            if !trimmed.starts_with('/')
                || trimmed.len() > 1_024
                || trimmed
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace())
            {
                return Err(ConfigError::Validation(format!(
                    "`logging.exclude_paths` entry `{pattern}` must begin with `/`, be <= 1024 bytes, and contain no whitespace or control characters"
                )));
            }
            if let Some(star_pos) = trimmed.find('*')
                && star_pos + 1 != trimmed.len()
            {
                return Err(ConfigError::Validation(format!(
                    "`logging.exclude_paths` entry `{pattern}` allows `*` only at the end"
                )));
            }
        }
        Ok(())
    }

    /// Evaluates whether `request_path` matches any configured `exclude_paths` pattern.
    #[must_use]
    pub fn is_path_excluded(&self, request_path: &str) -> bool {
        if self.exclude_paths.is_empty() {
            return false;
        }
        self.exclude_paths.iter().any(|pattern| {
            let trimmed = pattern.trim();
            !trimmed.is_empty()
                && RouteRule::new(trimmed, RouteGateLevel::Exempt).matches_path(request_path)
        })
    }
}

/// Control-plane hot-reload patch for `[logging]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingPolicyPatch {
    /// Updated event stream destination (`"off" | "file" | "stdout"`).
    pub event_log: EventLogMode,
    /// Optional updated request scope (`"blocked" | "security" | "all"`).
    #[serde(default)]
    pub scope: Option<LogScope>,
    /// Optional updated field verbosity (`"minimal" | "standard" | "forensic"`).
    #[serde(default)]
    pub detail: Option<LogDetail>,
    /// Optional updated file path for `event_log = "file"`.
    #[serde(default)]
    pub file: Option<String>,
    /// Updated per-file rotation threshold in MiB (`0..=1024`).
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u32,
    /// Optional updated rotated history file count (`1..=30`).
    #[serde(default)]
    pub max_files: Option<u32>,
    /// Optional updated `.gz` archive compression flag.
    #[serde(default)]
    pub compress_rotated: Option<bool>,
    /// Optional updated health-check/bypass exclusion flag.
    #[serde(default)]
    pub exclude_health_checks: Option<bool>,
    /// Optional updated static-asset pass exclusion flag.
    #[serde(default)]
    pub exclude_static_assets: Option<bool>,
    /// Optional updated sensitive URL query redaction flag.
    #[serde(default)]
    pub redact_sensitive_query: Option<bool>,
    /// Optional updated `X-Request-Id` propagation flag.
    #[serde(default)]
    pub propagate_request_id: Option<bool>,
    /// Optional updated path exclusion list.
    #[serde(default)]
    pub exclude_paths: Option<Vec<String>>,
}

impl Default for LoggingPolicyPatch {
    fn default() -> Self {
        Self {
            event_log: EventLogMode::Off,
            scope: None,
            detail: None,
            file: None,
            max_file_size_mb: DEFAULT_EVENT_LOG_MAX_SIZE_MB,
            max_files: None,
            compress_rotated: None,
            exclude_health_checks: None,
            exclude_static_assets: None,
            redact_sensitive_query: None,
            propagate_request_id: None,
            exclude_paths: None,
        }
    }
}

fn default_event_log_file() -> PathBuf {
    PathBuf::from(DEFAULT_EVENT_LOG_FILE)
}

const fn default_max_file_size_mb() -> u32 {
    DEFAULT_EVENT_LOG_MAX_SIZE_MB
}

const fn default_max_files() -> u32 {
    DEFAULT_EVENT_LOG_MAX_FILES
}

const fn default_true() -> bool {
    true
}
