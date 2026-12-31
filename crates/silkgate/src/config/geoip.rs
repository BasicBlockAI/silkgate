//! Offline ASN / `GeoIP` database paths, cloud-datacenter escalation, and ISO country policy (`[geoip]`).

use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use silkgate_proto::GateLevel;

use crate::core::asn::IpNetworkIdentity;
use crate::core::country::{
    CountryCode, GeoIpPolicyInput, NonTargetCountryAction, is_private_or_local_ip,
};

/// Offline ASN & country MMDB settings, cloud-datacenter escalation, and country policy (`[geoip]`).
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
    /// Primary visitor countries (`ISO 3166-1 alpha-2`, e.g. `["CN", "HK", "MO", "TW"]`) keeping
    /// default route verification when `non_target_action` is `"escalate"` or `"deny"`.
    #[serde(default)]
    pub target_countries: Vec<CountryCode>,
    /// Action taken for recognized countries outside `target_countries` (`"none"`, `"escalate"`, or `"deny"`).
    #[serde(default)]
    pub non_target_action: NonTargetCountryAction,
    /// Specific countries (`ISO 3166-1 alpha-2`) forced to escalate from `silent` to `checkbox`.
    #[serde(default)]
    pub escalate_countries: Vec<CountryCode>,
    /// Specific countries (`ISO 3166-1 alpha-2`) blocked immediately with `HTTP 403 Forbidden`.
    #[serde(default)]
    pub deny_countries: Vec<CountryCode>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            asn_db_file: default_asn_db_file(),
            country_db_file: default_country_db_file(),
            escalate_datacenter_asn: true,
            escalate_asns: Vec::new(),
            deny_asns: Vec::new(),
            target_countries: Vec::new(),
            non_target_action: NonTargetCountryAction::None,
            escalate_countries: Vec::new(),
            deny_countries: Vec::new(),
        }
    }
}

impl GeoIpConfig {
    /// Sorts and deduplicates configured ASN and ISO country lists into canonical order.
    pub fn canonicalize_lists(&mut self) {
        self.escalate_asns.sort_unstable();
        self.escalate_asns.dedup();
        self.deny_asns.sort_unstable();
        self.deny_asns.dedup();
        self.target_countries.sort_unstable();
        self.target_countries.dedup();
        self.escalate_countries.sort_unstable();
        self.escalate_countries.dedup();
        self.deny_countries.sort_unstable();
        self.deny_countries.dedup();
    }

    /// Returns `true` when any country rule could issue a hard `HTTP 403` denial.
    #[must_use]
    pub fn has_country_deny_policy(&self) -> bool {
        !self.deny_countries.is_empty()
            || (self.non_target_action == NonTargetCountryAction::Deny
                && !self.target_countries.is_empty())
    }

    /// Returns `true` when any country escalation or block rule is active.
    #[must_use]
    pub fn has_any_country_policy(&self) -> bool {
        !self.deny_countries.is_empty()
            || !self.escalate_countries.is_empty()
            || (self.non_target_action != NonTargetCountryAction::None
                && !self.target_countries.is_empty())
    }

    /// Builds a zero-allocation borrowed [`GeoIpPolicyInput`] for hot-path gate evaluation.
    #[must_use]
    #[inline]
    pub fn policy_input<'a>(
        &'a self,
        route_level: GateLevel,
        identity: &'a IpNetworkIdentity,
    ) -> GeoIpPolicyInput<'a> {
        self.policy_input_with_context(route_level, identity, false)
    }

    /// Builds a zero-allocation borrowed [`GeoIpPolicyInput`] carrying client-IP and `.mmdb` readiness context.
    #[must_use]
    #[inline]
    pub fn policy_input_for_client<'a>(
        &'a self,
        route_level: GateLevel,
        identity: &'a IpNetworkIdentity,
        client_ip: IpAddr,
        country_db_loaded: bool,
    ) -> GeoIpPolicyInput<'a> {
        let unattributed_public_client = country_db_loaded && !is_private_or_local_ip(client_ip);
        self.policy_input_with_context(route_level, identity, unattributed_public_client)
    }

    #[must_use]
    #[inline]
    fn policy_input_with_context<'a>(
        &'a self,
        route_level: GateLevel,
        identity: &'a IpNetworkIdentity,
        unattributed_public_client: bool,
    ) -> GeoIpPolicyInput<'a> {
        GeoIpPolicyInput {
            route_level,
            identity,
            escalate_datacenter_asn: self.escalate_datacenter_asn,
            escalate_asns: &self.escalate_asns,
            deny_asns: &self.deny_asns,
            target_countries: &self.target_countries,
            non_target_action: self.non_target_action,
            escalate_countries: &self.escalate_countries,
            deny_countries: &self.deny_countries,
            unattributed_public_client,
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
    /// Optional replacement for `geoip.target_countries` (`None` preserves current value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_countries: Option<Vec<CountryCode>>,
    /// Optional replacement for `geoip.non_target_action` (`None` preserves current value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub non_target_action: Option<NonTargetCountryAction>,
    /// Optional replacement for `geoip.escalate_countries` (`None` preserves current value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalate_countries: Option<Vec<CountryCode>>,
    /// Optional replacement for `geoip.deny_countries` (`None` preserves current value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_countries: Option<Vec<CountryCode>>,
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

/// 1-click operator action applied to an ISO 3166-1 alpha-2 country from the Web Admin console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CountryRuleMode {
    /// Remove explicit `escalate_countries` / `deny_countries` overrides for this country.
    Clear,
    /// Force `silent -> checkbox` escalation for this country.
    Escalate,
    /// Immediately block this country with `HTTP 403 Forbidden`.
    Deny,
    /// Include this country in `target_countries` (removing any `escalate`/`deny` overrides).
    Target,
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
