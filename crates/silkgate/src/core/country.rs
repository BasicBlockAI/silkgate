//! Validated ISO 3166-1 alpha-2 country codes, regional `GeoIP` policy evaluation, and telemetry types.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use silkgate_proto::GateLevel;

use super::asn::IpNetworkIdentity;

/// Complete sorted table of 249 official ISO 3166-1 alpha-2 codes plus `XK` (Kosovo).
pub const ISO_3166_ALPHA2: &[[u8; 2]; 250] = &[
    *b"AD", *b"AE", *b"AF", *b"AG", *b"AI", *b"AL", *b"AM", *b"AO", *b"AQ", *b"AR", *b"AS", *b"AT",
    *b"AU", *b"AW", *b"AX", *b"AZ", *b"BA", *b"BB", *b"BD", *b"BE", *b"BF", *b"BG", *b"BH", *b"BI",
    *b"BJ", *b"BL", *b"BM", *b"BN", *b"BO", *b"BQ", *b"BR", *b"BS", *b"BT", *b"BV", *b"BW", *b"BY",
    *b"BZ", *b"CA", *b"CC", *b"CD", *b"CF", *b"CG", *b"CH", *b"CI", *b"CK", *b"CL", *b"CM", *b"CN",
    *b"CO", *b"CR", *b"CU", *b"CV", *b"CW", *b"CX", *b"CY", *b"CZ", *b"DE", *b"DJ", *b"DK", *b"DM",
    *b"DO", *b"DZ", *b"EC", *b"EE", *b"EG", *b"EH", *b"ER", *b"ES", *b"ET", *b"FI", *b"FJ", *b"FK",
    *b"FM", *b"FO", *b"FR", *b"GA", *b"GB", *b"GD", *b"GE", *b"GF", *b"GG", *b"GH", *b"GI", *b"GL",
    *b"GM", *b"GN", *b"GP", *b"GQ", *b"GR", *b"GS", *b"GT", *b"GU", *b"GW", *b"GY", *b"HK", *b"HM",
    *b"HN", *b"HR", *b"HT", *b"HU", *b"ID", *b"IE", *b"IL", *b"IM", *b"IN", *b"IO", *b"IQ", *b"IR",
    *b"IS", *b"IT", *b"JE", *b"JM", *b"JO", *b"JP", *b"KE", *b"KG", *b"KH", *b"KI", *b"KM", *b"KN",
    *b"KP", *b"KR", *b"KW", *b"KY", *b"KZ", *b"LA", *b"LB", *b"LC", *b"LI", *b"LK", *b"LR", *b"LS",
    *b"LT", *b"LU", *b"LV", *b"LY", *b"MA", *b"MC", *b"MD", *b"ME", *b"MF", *b"MG", *b"MH", *b"MK",
    *b"ML", *b"MM", *b"MN", *b"MO", *b"MP", *b"MQ", *b"MR", *b"MS", *b"MT", *b"MU", *b"MV", *b"MW",
    *b"MX", *b"MY", *b"MZ", *b"NA", *b"NC", *b"NE", *b"NF", *b"NG", *b"NI", *b"NL", *b"NO", *b"NP",
    *b"NR", *b"NU", *b"NZ", *b"OM", *b"PA", *b"PE", *b"PF", *b"PG", *b"PH", *b"PK", *b"PL", *b"PM",
    *b"PN", *b"PR", *b"PS", *b"PT", *b"PW", *b"PY", *b"QA", *b"RE", *b"RO", *b"RS", *b"RU", *b"RW",
    *b"SA", *b"SB", *b"SC", *b"SD", *b"SE", *b"SG", *b"SH", *b"SI", *b"SJ", *b"SK", *b"SL", *b"SM",
    *b"SN", *b"SO", *b"SR", *b"SS", *b"ST", *b"SV", *b"SX", *b"SY", *b"SZ", *b"TC", *b"TD", *b"TF",
    *b"TG", *b"TH", *b"TJ", *b"TK", *b"TL", *b"TM", *b"TN", *b"TO", *b"TR", *b"TT", *b"TV", *b"TW",
    *b"TZ", *b"UA", *b"UG", *b"UM", *b"US", *b"UY", *b"UZ", *b"VA", *b"VC", *b"VE", *b"VG", *b"VI",
    *b"VN", *b"VU", *b"WF", *b"WS", *b"XK", *b"YE", *b"YT", *b"ZA", *b"ZM", *b"ZW",
];

const _: () = {
    let mut remaining: &[[u8; 2]] = ISO_3166_ALPHA2;
    while let Some((&current, rest)) = remaining.split_first() {
        let [c0, c1] = current;
        assert!(
            c0.is_ascii_uppercase() && c1.is_ascii_uppercase(),
            "ISO_3166_ALPHA2 entries must be uppercase ASCII"
        );
        if let Some(&next) = rest.first() {
            assert!(
                u16::from_be_bytes(current) < u16::from_be_bytes(next),
                "ISO_3166_ALPHA2 must remain strictly sorted for binary_search"
            );
        }
        remaining = rest;
    }
};

/// Validated 2-letter uppercase ISO 3166-1 alpha-2 country or territory code (`"CN"`, `"US"`, `"DE"`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    /// Parses and validates a 2-letter ISO 3166-1 alpha-2 country code (case-insensitive, trimmed).
    ///
    /// # Errors
    ///
    /// Returns a descriptive English validation message if `raw` is not a recognized ISO 3166-1 alpha-2 code.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let &[first, second] = trimmed.as_bytes() else {
            return Err(format!(
                "invalid ISO 3166-1 alpha-2 country code `{trimmed}` (expected 2 letters such as `CN` or `US`)"
            ));
        };
        let upper = [first.to_ascii_uppercase(), second.to_ascii_uppercase()];
        if upper == *b"UK" {
            return Err(
                "unknown ISO 3166-1 country code `UK` (use `GB` for United Kingdom)".to_owned(),
            );
        }
        if upper == *b"ZZ" || upper == *b"XX" {
            return Err(format!(
                "country code `{}` denotes unknown geography and cannot be used in country rules",
                trimmed.to_ascii_uppercase()
            ));
        }
        if ISO_3166_ALPHA2.binary_search(&upper).is_err() {
            return Err(format!(
                "unrecognized ISO 3166-1 alpha-2 country code `{}`",
                trimmed.to_ascii_uppercase()
            ));
        }
        Ok(Self(upper))
    }

    /// Fast hot-path lookup conversion from an already-normalized 2-letter uppercase string (`IpNetworkIdentity::country_code`).
    #[must_use]
    #[inline]
    pub fn from_normalized_ascii(code: &str) -> Option<Self> {
        let &[first, second] = code.as_bytes() else {
            return None;
        };
        let pair = [first, second];
        ISO_3166_ALPHA2
            .binary_search(&pair)
            .ok()
            .map(|_| Self(pair))
    }

    /// Borrows the 2-letter uppercase ASCII representation (`"CN"`, `"DE"`).
    #[must_use]
    #[inline]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }
}

impl fmt::Debug for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CountryCode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl Serialize for CountryCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CountryCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Policy applied to visitors from recognized countries outside `geoip.target_countries`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NonTargetCountryAction {
    /// Do not apply a regional target filter (default global behavior).
    #[default]
    None,
    /// Escalate `silent` routes to the Level 2 one-click `Checkbox` for non-target countries.
    Escalate,
    /// Block requests from non-target countries immediately with `HTTP 403 Forbidden`.
    Deny,
}

impl NonTargetCountryAction {
    /// Canonical lowercase TOML / JSON wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Escalate => "escalate",
            Self::Deny => "deny",
        }
    }
}

/// Aggregated per-country traffic summary exposed via `GET /api/metrics`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryTelemetryItem {
    /// 2-letter uppercase ISO 3166-1 alpha-2 country code (`"CN"`, `"US"`).
    pub country: String,
    /// Requests forwarded to upstream origin.
    pub allowed: u64,
    /// Requests challenged (`Silent` or `Checkbox`).
    pub challenged: u64,
    /// Requests denied (`HTTP 403`).
    pub denied: u64,
}

/// Borrowed `[geoip]` policy parameters and resolved client network identity for [`evaluate_geoip_policy`].
#[derive(Debug, Clone, Copy)]
pub struct GeoIpPolicyInput<'a> {
    /// Matched route verification tier.
    pub route_level: GateLevel,
    /// Client ASN & ISO country metadata resolved from offline `.mmdb` databases.
    pub identity: &'a IpNetworkIdentity,
    /// Whether known cloud/VPS datacenter ASNs escalate `silent -> checkbox`.
    pub escalate_datacenter_asn: bool,
    /// Operator-configured ASNs forced to escalate `silent -> checkbox`.
    pub escalate_asns: &'a [u32],
    /// Operator-configured ASNs blocked with `HTTP 403`.
    pub deny_asns: &'a [u32],
    /// Primary target countries that retain `silent` zero-click verification when `non_target_action != None`.
    pub target_countries: &'a [CountryCode],
    /// Action taken for recognized countries outside `target_countries`.
    pub non_target_action: NonTargetCountryAction,
    /// Specific countries forced to escalate `silent -> checkbox`.
    pub escalate_countries: &'a [CountryCode],
    /// Specific countries blocked immediately with `HTTP 403`.
    pub deny_countries: &'a [CountryCode],
    /// `true` only when a Country `.mmdb` database is actively loaded AND the client IP is a
    /// globally routable public internet address (excluding loopback, RFC 1918 private LAN,
    /// link-local, IPv6 ULA, and `100.64.0.0/10` CGNAT/Tailscale ranges).
    pub unattributed_public_client: bool,
}

/// Returns `true` when `ip` is loopback, private LAN, link-local, CGNAT (`100.64.0.0/10`),
/// IPv6 ULA (`fc00::/7`), unspecified, broadcast, or multicast—addresses that naturally carry
/// no ISO country entry in public `GeoIP` databases.
#[must_use]
pub const fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_local_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_local_ipv4(mapped);
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

const fn is_private_or_local_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let [first, second, ..] = v4.octets();
    let is_cgnat = first == 100 && (second & 0xC0) == 64;
    let is_benchmark = first == 198 && (second == 18 || second == 19);
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || is_cgnat
        || is_benchmark
}

/// Disposition returned by [`evaluate_geoip_policy`] across combined ASN, cloud-datacenter, and country rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpDisposition {
    /// Keep the route's configured protection tier unchanged.
    PassThrough,
    /// Escalate a `Silent` route to `Checkbox` due to `escalate_asns` or `escalate_datacenter_asn`.
    EscalateByAsnOrDatacenter,
    /// Escalate a `Silent` route to `Checkbox` (and require `Checkbox` cookie assurance) due to a country rule.
    EscalateByCountry {
        /// `true` when triggered by `non_target_action = "escalate"`, `false` when matched in `escalate_countries`.
        is_non_target: bool,
    },
    /// Reject immediately with `HTTP 403 Forbidden` due to `deny_asns`.
    DenyByAsn,
    /// Reject immediately with `HTTP 403 Forbidden` due to `deny_countries` or `non_target_action = "deny"`.
    DenyByCountry {
        /// `true` when triggered by `non_target_action = "deny"`, `false` when matched in `deny_countries`.
        is_non_target: bool,
    },
}

impl GeoIpDisposition {
    /// Returns `true` when the request must be blocked with `HTTP 403` (`DenyByAsn` or `DenyByCountry`).
    #[must_use]
    #[inline]
    pub const fn is_deny(self) -> bool {
        matches!(self, Self::DenyByAsn | Self::DenyByCountry { .. })
    }

    /// Returns `true` when a `Silent` challenge must step up to `Checkbox`.
    #[must_use]
    #[inline]
    pub const fn is_escalate(self) -> bool {
        matches!(
            self,
            Self::EscalateByAsnOrDatacenter | Self::EscalateByCountry { .. }
        )
    }

    /// Returns `true` when an existing `Silent` pass cookie must step up once to `Checkbox` assurance.
    #[must_use]
    #[inline]
    pub const fn requires_country_checkbox(self) -> bool {
        matches!(self, Self::EscalateByCountry { .. })
    }

    /// Returns `(category, reason)` labels when this disposition is a `403` policy denial.
    #[must_use]
    #[inline]
    pub const fn deny_category_and_reason(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::DenyByAsn => Some(("asn_policy", "asn_denied")),
            Self::DenyByCountry {
                is_non_target: false,
            } => Some(("geoip_policy", "country_denied")),
            Self::DenyByCountry {
                is_non_target: true,
            } => Some(("geoip_policy", "non_target_country_denied")),
            Self::PassThrough
            | Self::EscalateByAsnOrDatacenter
            | Self::EscalateByCountry { .. } => None,
        }
    }

    /// Returns the forensic reason code when this disposition escalates `Silent -> Checkbox`.
    #[must_use]
    #[inline]
    pub const fn escalation_reason(self) -> Option<&'static str> {
        match self {
            Self::EscalateByAsnOrDatacenter => Some("datacenter_asn_escalated"),
            Self::EscalateByCountry {
                is_non_target: false,
            } => Some("country_escalated"),
            Self::EscalateByCountry {
                is_non_target: true,
            } => Some("non_target_country_escalated"),
            Self::PassThrough | Self::DenyByAsn | Self::DenyByCountry { .. } => None,
        }
    }
}

/// Evaluates combined `[geoip]` ASN, cloud-datacenter, and country policy for a non-exempt route.
///
/// Precedence (specific overrides before regional fallback):
/// 1. `deny_asns` -> [`GeoIpDisposition::DenyByAsn`]
/// 2. `deny_countries` -> [`GeoIpDisposition::DenyByCountry`] (`is_non_target = false`)
/// 3. `escalate_countries` -> [`GeoIpDisposition::EscalateByCountry`] (`is_non_target = false`) on `Silent` routes
///    (or [`GeoIpDisposition::PassThrough`] on `Checkbox` routes, overriding `non_target_action = "deny"`)
/// 4. Regional non-target fallback (when `target_countries` is non-empty and excludes the resolved country):
///    - `non_target_action == Deny` -> [`GeoIpDisposition::DenyByCountry`] (`is_non_target = true`)
///    - `non_target_action == Escalate` (on `Silent` routes) -> [`GeoIpDisposition::EscalateByCountry`] (`is_non_target = true`)
///    - When a Country `.mmdb` is loaded, regional target whitelist mode is active (`target_countries` non-empty
///      and `non_target_action != None`), and a public internet IP yields no recognized country (`None` / `"ZZ"`),
///      `Silent` routes step up safely to `Checkbox` ([`GeoIpDisposition::EscalateByCountry`]) without `403` false positives,
///      while unloaded databases, private/LAN/CGNAT IPs, and blacklist-only policies fail open cleanly.
/// 5. On `Silent` routes: `escalate_asns` or `escalate_datacenter_asn` -> [`GeoIpDisposition::EscalateByAsnOrDatacenter`]
#[must_use]
pub fn evaluate_geoip_policy(input: GeoIpPolicyInput<'_>) -> GeoIpDisposition {
    if input.route_level == GateLevel::Exempt {
        return GeoIpDisposition::PassThrough;
    }

    if let Some(asn) = input.identity.asn
        && input.deny_asns.contains(&asn)
    {
        return GeoIpDisposition::DenyByAsn;
    }

    let resolved_country = CountryCode::from_normalized_ascii(&input.identity.country_code);
    if let Some(country) = resolved_country {
        if input.deny_countries.contains(&country) {
            return GeoIpDisposition::DenyByCountry {
                is_non_target: false,
            };
        }
        if input.escalate_countries.contains(&country) {
            return if input.route_level == GateLevel::Silent {
                GeoIpDisposition::EscalateByCountry {
                    is_non_target: false,
                }
            } else {
                GeoIpDisposition::PassThrough
            };
        }
        if !input.target_countries.is_empty() && !input.target_countries.contains(&country) {
            match input.non_target_action {
                NonTargetCountryAction::Deny => {
                    return GeoIpDisposition::DenyByCountry {
                        is_non_target: true,
                    };
                }
                NonTargetCountryAction::Escalate if input.route_level == GateLevel::Silent => {
                    return GeoIpDisposition::EscalateByCountry {
                        is_non_target: true,
                    };
                }
                NonTargetCountryAction::None | NonTargetCountryAction::Escalate => {}
            }
        }
    } else if input.unattributed_public_client
        && !input.target_countries.is_empty()
        && input.non_target_action != NonTargetCountryAction::None
    {
        return if input.route_level == GateLevel::Silent {
            GeoIpDisposition::EscalateByCountry {
                is_non_target: true,
            }
        } else {
            GeoIpDisposition::PassThrough
        };
    }

    if input.route_level == GateLevel::Silent
        && let Some(asn) = input.identity.asn
        && (input.escalate_asns.contains(&asn)
            || (input.escalate_datacenter_asn && input.identity.is_datacenter))
    {
        return GeoIpDisposition::EscalateByAsnOrDatacenter;
    }

    GeoIpDisposition::PassThrough
}
