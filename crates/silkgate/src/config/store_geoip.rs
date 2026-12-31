//! 1-click `GeoIP` ASN and ISO country rule hot-reload mutations on [`ConfigStore`].

use std::sync::Arc;

use super::geoip::{AsnRuleMode, CountryRuleMode, GeoIpPolicyPatch};
use super::schema::{ConfigError, SilkGateConfig};
use super::store::{AdminConfigPatch, ConfigStore};
use crate::core::country::{CountryCode, NonTargetCountryAction};

impl ConfigStore {
    /// Applies a 1-click ASN rule override (`escalate`, `deny`, or `clear`) and hot-reloads `silkgate.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `asn` is reserved/private or disk persistence fails.
    pub fn upsert_asn_rule(
        &self,
        asn: u32,
        mode: AsnRuleMode,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        self.apply_patch_locked(move |current| {
            let mut escalate_asns: Vec<u32> = current
                .geoip
                .escalate_asns
                .iter()
                .copied()
                .filter(|&item| item != asn)
                .collect();
            let mut deny_asns: Vec<u32> = current
                .geoip
                .deny_asns
                .iter()
                .copied()
                .filter(|&item| item != asn)
                .collect();

            match mode {
                AsnRuleMode::Clear => {}
                AsnRuleMode::Escalate => escalate_asns.push(asn),
                AsnRuleMode::Deny => deny_asns.push(asn),
            }
            escalate_asns.sort_unstable();
            escalate_asns.dedup();
            deny_asns.sort_unstable();
            deny_asns.dedup();

            Some(AdminConfigPatch {
                geoip: Some(GeoIpPolicyPatch {
                    escalate_datacenter_asn: current.geoip.escalate_datacenter_asn,
                    escalate_asns,
                    deny_asns,
                    target_countries: None,
                    non_target_action: None,
                    escalate_countries: None,
                    deny_countries: None,
                }),
                ..AdminConfigPatch::default()
            })
        })
    }

    /// Applies a 1-click ISO country rule (`escalate`, `deny`, `target`, or `clear`) and hot-reloads `silkgate.toml`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `raw_country` is not a valid ISO 3166-1 alpha-2 code, if removing
    /// the sole `target_countries` entry would leave `non_target_action` active with an empty target set,
    /// or if disk persistence fails.
    pub fn upsert_country_rule(
        &self,
        raw_country: &str,
        mode: CountryRuleMode,
    ) -> Result<Arc<SilkGateConfig>, ConfigError> {
        let country = CountryCode::parse(raw_country).map_err(ConfigError::Validation)?;
        self.try_apply_patch_locked(move |current| {
            let mut target_countries: Vec<CountryCode> = current.geoip.target_countries.clone();
            let mut escalate_countries: Vec<CountryCode> = current
                .geoip
                .escalate_countries
                .iter()
                .copied()
                .filter(|&item| item != country)
                .collect();
            let mut deny_countries: Vec<CountryCode> = current
                .geoip
                .deny_countries
                .iter()
                .copied()
                .filter(|&item| item != country)
                .collect();

            match mode {
                CountryRuleMode::Clear => {
                    target_countries.retain(|&item| item != country);
                }
                CountryRuleMode::Target => {
                    target_countries.push(country);
                }
                CountryRuleMode::Escalate => {
                    target_countries.retain(|&item| item != country);
                    escalate_countries.push(country);
                }
                CountryRuleMode::Deny => {
                    target_countries.retain(|&item| item != country);
                    deny_countries.push(country);
                }
            }

            if current.geoip.non_target_action != NonTargetCountryAction::None
                && target_countries.is_empty()
            {
                return Err(ConfigError::Validation(format!(
                    "cannot remove `{country}` because it is the only country in `geoip.target_countries` while `geoip.non_target_action` is `{}`",
                    current.geoip.non_target_action.as_str()
                )));
            }

            target_countries.sort_unstable();
            target_countries.dedup();
            escalate_countries.sort_unstable();
            escalate_countries.dedup();
            deny_countries.sort_unstable();
            deny_countries.dedup();

            Ok(Some(AdminConfigPatch {
                geoip: Some(GeoIpPolicyPatch {
                    escalate_datacenter_asn: current.geoip.escalate_datacenter_asn,
                    escalate_asns: current.geoip.escalate_asns.clone(),
                    deny_asns: current.geoip.deny_asns.clone(),
                    target_countries: Some(target_countries),
                    non_target_action: Some(current.geoip.non_target_action),
                    escalate_countries: Some(escalate_countries),
                    deny_countries: Some(deny_countries),
                }),
                ..AdminConfigPatch::default()
            }))
        })
    }
}
