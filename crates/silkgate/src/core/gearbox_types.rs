//! Data models and sensitivity thresholds for the Origin-Aware Auto-Gearbox.

use serde::{Deserialize, Serialize};

/// Sensitivity preset governing dimensionless Dual-EWMA ratios (zero hardcoded site-specific RPS/ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GearboxSensitivity {
    /// Conservative (`5.0x` baseline latency or `10%` origin `5xx`, `4.0x` new-flow surge).
    Relaxed,
    /// Recommended balanced preset (`3.0x` baseline latency or `5%` origin `5xx`, `3.0x` new-flow surge).
    #[default]
    Balanced,
    /// Aggressive origin protection (`2.0x` baseline latency or `2%` origin `5xx`, `2.0x` new-flow surge).
    Strict,
}

impl GearboxSensitivity {
    /// Canonical TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Relaxed => "relaxed",
            Self::Balanced => "balanced",
            Self::Strict => "strict",
        }
    }

    pub(super) const fn latency_multiplier_pct(self) -> u64 {
        match self {
            Self::Relaxed => 500,
            Self::Balanced => 300,
            Self::Strict => 200,
        }
    }

    pub(super) const fn error_threshold_bps(self) -> u64 {
        match self {
            Self::Relaxed => 1_000,
            Self::Balanced => 500,
            Self::Strict => 200,
        }
    }

    pub(super) const fn new_surge_multiplier_pct(self) -> u64 {
        match self {
            Self::Relaxed => 400,
            Self::Balanced => 300,
            Self::Strict => 200,
        }
    }
}

/// Active transmission gear of the Origin-Aware Auto-Gearbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GearboxGear {
    /// `D1` Normal: routes operate at their configured level (`Silent` stays `< 15ms` silent).
    #[default]
    Normal,
    /// `D2` Flood Shield: unverified `Silent` routes temporarily escalate to Level 2 `Checkbox`.
    Escalated,
}

impl GearboxGear {
    pub(super) const fn to_u8(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Escalated => 1,
        }
    }

    pub(super) const fn from_u8(raw: u8) -> Self {
        if raw == 1 {
            Self::Escalated
        } else {
            Self::Normal
        }
    }
}

/// Read-only telemetry snapshot exposed via `GET /api/metrics`, Prometheus, and `silkgate top`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GearboxTelemetrySnapshot {
    /// Whether the operator has opted into `[gearbox] enabled = true`.
    pub enabled: bool,
    /// Current active gear (`"normal"` or `"escalated"`).
    pub active_gear: GearboxGear,
    /// Dimensionless origin stress percentage (`100` = overload threshold `S_origin == 1.0`).
    pub origin_stress_pct: u64,
    /// Learned steady-state origin baseline latency in milliseconds (`>= 25 ms` noise floor).
    pub baseline_latency_ms: u64,
    /// Trailing 10-second average non-streaming origin latency in milliseconds.
    pub fast_latency_ms: u64,
    /// Trailing 10-second origin `5xx`/connect error rate in basis points (`100` = `1.0%`).
    pub fast_error_rate_bps: u64,
    /// Cumulative `D1 -> D2` automatic escalation transitions.
    pub auto_escalations_total: u64,
}
