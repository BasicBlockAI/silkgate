//! Offline ASN / `GeoIP` database paths and cloud-datacenter escalation configuration (`[geoip]`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Offline ASN & country MMDB settings and cloud-datacenter escalation policy (`[geoip]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpConfig {
    /// Local filesystem path to an ASN `.mmdb` file (`silkgate-asn.mmdb` or `GeoLite2-ASN.mmdb`).
    ///
    /// Missing files are ignored gracefully so zero-config deployments boot without external downloads.
    #[serde(default = "default_asn_db_file")]
    pub asn_db_file: PathBuf,
    /// Local filesystem path to a Country `.mmdb` file (`silkgate-country.mmdb` or `GeoLite2-Country.mmdb`).
    #[serde(default = "default_country_db_file")]
    pub country_db_file: PathBuf,
    /// Automatically escalate `silent` routes one tier up to `checkbox` for cloud/VPS datacenter ASNs.
    #[serde(default = "default_true")]
    pub escalate_datacenter_asn: bool,
    /// Additional operator-specified ASNs forced to escalate from `silent` to `checkbox`.
    #[serde(default)]
    pub escalate_asns: Vec<u32>,
    /// Operator-specified ASNs blocked immediately with `HTTP 403 Forbidden`.
    #[serde(default)]
    pub deny_asns: Vec<u32>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            asn_db_file: default_asn_db_file(),
            country_db_file: default_country_db_file(),
            escalate_datacenter_asn: true,
            escalate_asns: Vec::new(),
            deny_asns: Vec::new(),
        }
    }
}

/// Safe control-plane mutation view for `[geoip]` (excludes filesystem paths to prevent arbitrary file reads).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeoIpPolicyPatch {
    /// Whether known cloud/VPS datacenter ASNs automatically escalate `silent -> checkbox`.
    pub escalate_datacenter_asn: bool,
    /// Custom ASNs forced to escalate `silent -> checkbox`.
    #[serde(default)]
    pub escalate_asns: Vec<u32>,
    /// Custom ASNs blocked immediately with `HTTP 403 Forbidden`.
    #[serde(default)]
    pub deny_asns: Vec<u32>,
}

/// 1-click operator action applied to a specific ASN from the Web Admin console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AsnRuleMode {
    /// Remove any custom override for this ASN.
    Clear,
    /// Force `silent -> checkbox` escalation for this ASN.
    Escalate,
    /// Immediately block this ASN with `HTTP 403 Forbidden`.
    Deny,
}

const fn default_true() -> bool {
    true
}

fn default_asn_db_file() -> PathBuf {
    PathBuf::from("./data/silkgate-asn.mmdb")
}

fn default_country_db_file() -> PathBuf {
    PathBuf::from("./data/silkgate-country.mmdb")
}
