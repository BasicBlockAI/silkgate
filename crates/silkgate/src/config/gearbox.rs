//! Experimental opt-in Origin-Aware Auto-Gearbox configuration (`[gearbox]`, disabled by default).

use serde::{Deserialize, Serialize};

use crate::core::gearbox::GearboxSensitivity;

/// Experimental opt-in Origin-Aware Auto-Gearbox configuration (`[gearbox]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GearboxConfig {
    /// Opt-in activation toggle (`false` by default; experimental feature).
    #[serde(default)]
    pub enabled: bool,
    /// Dual-EWMA ratio sensitivity preset (`"relaxed"` | `"balanced"` | `"strict"`).
    #[serde(default)]
    pub sensitivity: GearboxSensitivity,
}
