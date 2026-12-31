//! Pure deterministic cloud/datacenter ASN classification, escalation policy, and telemetry types.

use serde::{Deserialize, Serialize};
use silkgate_proto::GateLevel;

/// Sorted global cloud, VPS, colocation, and server-hosting ASNs used for zero-false-positive
/// `Silent -> Checkbox` automatic escalation when `geoip.escalate_datacenter_asn = true`.
const KNOWN_DATACENTER_ASNS: &[u32] = &[
    7_506,   // GMO Internet / ConoHa
    8_075,   // Microsoft Azure
    8_560,   // IONOS SE
    9_009,   // M247 Europe SRL
    9_370,   // SAKURA Internet
    12_876,  // Scaleway / Online S.A.S.
    13_335,  // Cloudflare (Workers / Warp egress)
    14_061,  // DigitalOcean
    14_618,  // Amazon AWS (US-East)
    15_169,  // Google Cloud / Google LLC
    16_265,  // Leaseweb Network
    16_276,  // OVHcloud
    16_509,  // Amazon AWS
    19_994,  // Rackspace Hosting
    20_473,  // The Constant Company / Vultr / Choopa
    21_859,  // Zenlayer
    24_940,  // Hetzner Online GmbH
    28_753,  // Leaseweb Deutschland
    29_802,  // HVC-AS / Hivelocity
    30_083,  // HEG US / GoDaddy VPS
    30_633,  // Leaseweb USA
    31_898,  // Oracle Cloud Infrastructure
    32_244,  // Liquid Web
    33_070,  // Rackspace
    35_916,  // Multacom Corporation
    36_007,  // Kamatera
    36_351,  // SoftLayer / IBM Cloud
    36_352,  // ColoCrossing
    37_963,  // Alibaba Cloud (China)
    38_365,  // Baidu AI Cloud
    39_572,  // DataWeb Global Group
    40_021,  // Contabo Inc.
    40_509,  // Fly.io
    40_676,  // Psychz Networks
    44_477,  // Stark Industries Solutions / PQ Hosting
    45_090,  // Tencent Cloud Computing
    45_102,  // Alibaba Cloud (International)
    46_606,  // Unified Layer / Bluehost
    47_583,  // Hostinger International
    49_505,  // Selectel
    49_981,  // WorldStream
    51_167,  // Contabo GmbH
    53_667,  // FranTech Solutions / BuyVM
    55_990,  // Huawei Cloud Service
    59_253,  // Leaseweb Asia Pacific
    60_068,  // Datacamp Limited / CDN77
    60_781,  // Leaseweb Netherlands
    62_240,  // Clouvider
    63_949,  // Akamai Connected Cloud / Linode
    132_203, // Tencent Building / Tencent Cloud
    135_377, // UCloud Information Technology
    136_907, // Huawei Cloud
    137_409, // G-Core Labs
    138_699, // Volcengine / ByteDance Cloud
    197_540, // Netcup GmbH
    199_524, // G-Core Labs S.A.
    202_053, // UpCloud
    204_730, // Serverius Holding
    211_252, // Delis LLC / Aeza Hosting
    213_230, // Hetzner Cloud
    396_356, // Latitude.sh / Maxihost
    396_982, // Google Cloud Platform
];

const _: () = {
    let mut remaining = KNOWN_DATACENTER_ASNS;
    while let Some((&current, rest)) = remaining.split_first() {
        if let Some(&next) = rest.first() {
            assert!(
                current < next,
                "KNOWN_DATACENTER_ASNS must remain strictly sorted for binary_search"
            );
        }
        remaining = rest;
    }
};

/// Resolved autonomous system and ISO country metadata for a client IP address.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpNetworkIdentity {
    /// Autonomous System Number (`AS24940` -> `Some(24940)`), if matched in the offline MMDB.
    pub asn: Option<u32>,
    /// Sanitized organization name (`<= 48` characters, empty when unknown).
    pub as_org: String,
    /// Uppercase 2-letter ISO-3166 country code (`"DE"`, `"CN"`, `"US"`, empty when unknown).
    pub country_code: String,
    /// Whether the IP belongs to a known cloud, VPS, or server-hosting datacenter ASN.
    pub is_datacenter: bool,
}

impl IpNetworkIdentity {
    /// Normalizes raw MMDB lookup fields and computes [`Self::is_datacenter`].
    #[must_use]
    pub fn from_raw(asn: Option<u32>, as_org: Option<&str>, country_code: Option<&str>) -> Self {
        let normalized_org = as_org
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map_or_else(String::new, |text| text.chars().take(48).collect());
        let normalized_country = country_code
            .map(str::trim)
            .and_then(|code| {
                if code.eq_ignore_ascii_case("UK") {
                    Some(String::from("GB"))
                } else {
                    super::country::CountryCode::parse(code)
                        .ok()
                        .map(|valid| valid.as_str().to_owned())
                }
            })
            .unwrap_or_default();
        let is_datacenter = asn.is_some_and(|number| {
            is_known_datacenter_asn(
                number,
                (!normalized_org.is_empty()).then_some(normalized_org.as_str()),
            )
        });

        Self {
            asn,
            as_org: normalized_org,
            country_code: normalized_country,
            is_datacenter,
        }
    }
}

/// Action instructed by the `[geoip]` ASN policy evaluator before issuing a visitor challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsnDisposition {
    /// Keep the route's configured protection tier unchanged.
    PassThrough,
    /// Escalate a `Silent` route one tier up to the Level 2 `Checkbox` (`0%` false-positive risk).
    EscalateToCheckbox,
    /// Reject immediately with `HTTP 403 Forbidden` (`geoip.deny_asns` match).
    Deny403,
}

/// Traffic outcome bucket recorded per ASN for the Web Admin Top-ASN Microscope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsnTrafficOutcome {
    /// Request forwarded to origin (valid pass cookie or allowed crawler).
    Allowed,
    /// Request routed to a Silent WASM or Level 2 Checkbox challenge.
    Challenged,
    /// Request blocked with `HTTP 403 Forbidden`.
    Denied,
}

/// Aggregated per-ASN traffic summary exposed via `GET /api/metrics` and `silkgate top`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnTelemetryItem {
    /// Autonomous System Number (`u32`).
    pub asn: u32,
    /// Organization label from the offline ASN database.
    pub as_org: String,
    /// Most recently observed 2-letter ISO country code for this ASN.
    pub country: String,
    /// True if classified as a cloud datacenter / VPS hosting network.
    pub is_datacenter: bool,
    /// Requests forwarded to upstream origin.
    pub allowed: u64,
    /// Requests challenged (`Silent` or `Checkbox`).
    pub challenged: u64,
    /// Requests denied (`HTTP 403`).
    pub denied: u64,
}

/// Returns `true` if `asn` is reserved or designated for private use (RFC 6996 / IANA).
#[must_use]
pub const fn is_private_or_reserved_asn(asn: u32) -> bool {
    asn == 0 || asn == 23_456 || (asn >= 64_496 && asn <= 65_551) || asn >= 4_200_000_000
}

/// Classifies whether `(asn, as_org)` belongs to a cloud datacenter, VPS, or server-hosting provider.
#[must_use]
pub fn is_known_datacenter_asn(asn: u32, as_org: Option<&str>) -> bool {
    if KNOWN_DATACENTER_ASNS.binary_search(&asn).is_ok() {
        return true;
    }
    as_org.is_some_and(is_unambiguous_hosting_org)
}

fn is_unambiguous_hosting_org(org: &str) -> bool {
    let lower = org.to_ascii_lowercase();
    let residential_markers = [
        "telecom",
        "telecommunications",
        "mobile",
        "broadband",
        "wireless",
        "cellular",
        "unicom",
        "chinanet",
        "comcast",
        "verizon",
        "vodafone",
        "charter",
        "university",
    ];
    if residential_markers
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return false;
    }

    let hosting_markers = [
        "datacenter",
        "data center",
        "cloud hosting",
        "server hosting",
        "dedicated server",
        "vps",
        "colocation",
    ];
    hosting_markers.iter().any(|marker| lower.contains(marker))
}

/// Evaluates `[geoip]` ASN escalation and emergency block rules for a non-exempt route.
#[must_use]
pub fn evaluate_asn_policy(
    route_level: GateLevel,
    identity: &IpNetworkIdentity,
    escalate_datacenter_asn: bool,
    escalate_asns: &[u32],
    deny_asns: &[u32],
) -> AsnDisposition {
    if route_level == GateLevel::Exempt {
        return AsnDisposition::PassThrough;
    }
    let Some(asn) = identity.asn else {
        return AsnDisposition::PassThrough;
    };
    if deny_asns.contains(&asn) {
        return AsnDisposition::Deny403;
    }
    if route_level == GateLevel::Silent
        && (escalate_asns.contains(&asn) || (escalate_datacenter_asn && identity.is_datacenter))
    {
        return AsnDisposition::EscalateToCheckbox;
    }
    AsnDisposition::PassThrough
}
