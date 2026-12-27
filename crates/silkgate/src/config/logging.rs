//! Opt-in non-blocking `JSONL` security and verification event stream configuration (`[logging]`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::schema::ConfigError;

/// Default local rotating `JSONL` security event stream file path (`./data/events.jsonl`).
pub const DEFAULT_EVENT_LOG_FILE: &str = "./data/events.jsonl";

/// Default per-file size cap in MiB (`10 MiB`, rotated once to `.1` -> `<= 20 MiB` total disk).
pub const DEFAULT_EVENT_LOG_MAX_SIZE_MB: u32 = 10;

/// Output sink mode for structured `JSONL` security & probe forensic events (`[logging] event_log`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventLogMode {
    /// Disabled (default): spawns zero background threads and allocates zero queue memory (`0 ns`).
    #[default]
    Off,
    /// Appends micro-batched `JSONL` records (`64 KiB` batches) to a size-capped self-rotating `0600` file.
    File,
    /// Writes micro-batched `JSONL` records (`64 KiB` batches) to standard output on an isolated OS thread.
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

/// Non-blocking security & verification `JSONL` event stream settings (`[logging]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingConfig {
    /// Sink destination (`"off"` by default; `"file"` or `"stdout"`).
    #[serde(default)]
    pub event_log: EventLogMode,
    /// Rotating `0600` output file path used when `event_log = "file"` (`./data/events.jsonl` by default).
    #[serde(default = "default_event_log_file")]
    pub file: PathBuf,
    /// Rotation size cap per file in MiB (`1..=100`, default `10` -> `<= 20 MiB` total disk with `.1` backup).
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u32,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            event_log: EventLogMode::Off,
            file: default_event_log_file(),
            max_file_size_mb: DEFAULT_EVENT_LOG_MAX_SIZE_MB,
        }
    }
}

impl LoggingConfig {
    /// Validates `[logging]` bounds and target path non-emptiness.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if `file` is empty or `max_file_size_mb` is outside `1..=100`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.file.as_os_str().is_empty() {
            return Err(ConfigError::Validation(
                "`logging.file` must not be empty".to_owned(),
            ));
        }
        if !(1..=100).contains(&self.max_file_size_mb) {
            return Err(ConfigError::Validation(
                "`logging.max_file_size_mb` must be between 1 and 100 MiB".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Control-plane hot-reload patch for `[logging]` (`logging.file` remains immutable over HTTP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingPolicyPatch {
    /// Updated event stream mode (`"off" | "file" | "stdout"`).
    pub event_log: EventLogMode,
    /// Updated per-file rotation threshold in MiB (`1..=100`).
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u32,
}

fn default_event_log_file() -> PathBuf {
    PathBuf::from(DEFAULT_EVENT_LOG_FILE)
}

const fn default_max_file_size_mb() -> u32 {
    DEFAULT_EVENT_LOG_MAX_SIZE_MB
}
