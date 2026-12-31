//! Coalesced flat `O(log N)` IP interval sets and anti-poisoning multi-format crawler CIDR feed parser.

use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::bots::VerifiedCrawlerIdentity;

/// Maximum CIDR prefixes accepted from a single remote crawler feed (`16,384`).
pub const MAX_PREFIXES_PER_FEED: usize = 16_384;

/// Minimum allowed IPv4 prefix length from remote feeds (`/12`) to block `0.0.0.0/0` poisoning.
pub const MIN_REMOTE_IPV4_PREFIX_LEN: u8 = 12;

/// Minimum allowed IPv6 prefix length from remote feeds (`/24`) to block `::/0` poisoning.
pub const MIN_REMOTE_IPV6_PREFIX_LEN: u8 = 24;

/// Crawler identity scope to which a remote CIDR feed grants cryptographic/network verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteFeedTarget {
    /// Authenticates `OAI-SearchBot` exclusively.
    OaiSearchBot,
    /// Authenticates `PerplexityBot` exclusively.
    PerplexityBot,
    /// Authenticates `DuckDuckBot` and `DuckAssistBot` exclusively.
    DuckDuckBot,
    /// Authenticates `Googlebot` exclusively.
    Googlebot,
    /// Authenticates `Bingbot` exclusively.
    Bingbot,
    /// Authenticates `Applebot` exclusively.
    Applebot,
    /// Authenticates Cloudflare public origin-pull proxy CIDRs (`trusted_proxies` extension, never a crawler bypass).
    CloudflareProxy,
    /// Authenticates any known [`VerifiedCrawlerIdentity`] (dynamic `verified_bot_cidrs` pool).
    #[default]
    VerifiedBots,
}

impl RemoteFeedTarget {
    /// Canonical `snake_case` TOML/JSON identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OaiSearchBot => "oai_search_bot",
            Self::PerplexityBot => "perplexity_bot",
            Self::DuckDuckBot => "duck_duck_bot",
            Self::Googlebot => "googlebot",
            Self::Bingbot => "bingbot",
            Self::Applebot => "applebot",
            Self::CloudflareProxy => "cloudflare_proxy",
            Self::VerifiedBots => "verified_bots",
        }
    }

    /// Checks whether this target applies to `identity`.
    #[must_use]
    pub const fn matches_identity(self, identity: VerifiedCrawlerIdentity) -> bool {
        match self {
            Self::OaiSearchBot => matches!(identity, VerifiedCrawlerIdentity::OaiSearchBot),
            Self::PerplexityBot => matches!(identity, VerifiedCrawlerIdentity::PerplexityBot),
            Self::DuckDuckBot => matches!(
                identity,
                VerifiedCrawlerIdentity::DuckDuckBot | VerifiedCrawlerIdentity::DuckAssistBot
            ),
            Self::Googlebot => matches!(identity, VerifiedCrawlerIdentity::Googlebot),
            Self::Bingbot => matches!(identity, VerifiedCrawlerIdentity::Bingbot),
            Self::Applebot => matches!(identity, VerifiedCrawlerIdentity::Applebot),
            Self::CloudflareProxy => false,
            Self::VerifiedBots => true,
        }
    }
}

/// Errors returned when parsing or validating a remote crawler CIDR feed document.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FeedParseError {
    /// Payload was not valid UTF-8 text.
    #[error("remote feed is not valid UTF-8")]
    InvalidUtf8,
    /// Payload exceeded `MAX_PREFIXES_PER_FEED`.
    #[error("remote feed exceeded maximum prefix cap ({MAX_PREFIXES_PER_FEED})")]
    TooManyPrefixes,
    /// Feed contained a dangerous overly broad or non-public prefix (`0.0.0.0/0`, RFC 1918, etc.).
    #[error("remote feed rejected due to unsafe or overly broad prefix `{0}`")]
    UnsafePrefix(String),
    /// Feed contained malformed syntax or yielded zero valid public prefixes.
    #[error("remote feed yielded zero valid public CIDR prefixes")]
    EmptyOrMalformed,
}

/// Cache-line-packed, coalesced disjoint IPv4 & IPv6 interval set supporting `O(log N)` (`~15 ns`) lookups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SortedIpSet {
    v4_ranges: Box<[(u32, u32)]>,
    v6_ranges: Box<[(u128, u128)]>,
}

impl SortedIpSet {
    /// Compiles and coalesces arbitrary [`IpNet`] prefixes into minimal disjoint sorted intervals.
    #[must_use]
    pub fn from_nets<I>(nets: I) -> Self
    where
        I: IntoIterator<Item = IpNet>,
    {
        let mut raw_v4: Vec<(u32, u32)> = Vec::new();
        let mut raw_v6: Vec<(u128, u128)> = Vec::new();

        for net in nets {
            match net {
                IpNet::V4(v4_net) => {
                    raw_v4.push((u32::from(v4_net.network()), u32::from(v4_net.broadcast())));
                }
                IpNet::V6(v6_net) => {
                    raw_v6.push((u128::from(v6_net.network()), u128::from(v6_net.broadcast())));
                }
            }
        }

        Self {
            v4_ranges: coalesce_v4(raw_v4).into_boxed_slice(),
            v6_ranges: coalesce_v6(raw_v6).into_boxed_slice(),
        }
    }

    /// Checks IP membership in `O(log N)` binary comparisons with zero heap allocations.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                let target = u32::from(v4);
                let upper = self
                    .v4_ranges
                    .partition_point(|&(start, _)| start <= target);
                upper
                    .checked_sub(1)
                    .and_then(|idx| self.v4_ranges.get(idx))
                    .is_some_and(|&(start, end)| target >= start && target <= end)
            }
            IpAddr::V6(v6) => {
                let target = u128::from(v6);
                let upper = self
                    .v6_ranges
                    .partition_point(|&(start, _)| start <= target);
                upper
                    .checked_sub(1)
                    .and_then(|idx| self.v6_ranges.get(idx))
                    .is_some_and(|&(start, end)| target >= start && target <= end)
            }
        }
    }

    /// Total coalesced IPv4 + IPv6 interval count.
    #[must_use]
    pub fn interval_count(&self) -> usize {
        self.v4_ranges.len().saturating_add(self.v6_ranges.len())
    }
}

fn coalesce_v4(mut intervals: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    intervals.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

fn coalesce_v6(mut intervals: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    intervals.sort_unstable_by_key(|&(start, _)| start);
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
            continue;
        }
        merged.push((start, end));
    }
    merged
}

const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

#[derive(Deserialize)]
struct StandardPrefixesDoc {
    #[serde(default)]
    prefixes: Vec<PrefixEntry>,
    #[serde(default)]
    ipv4_prefixes: Vec<PrefixEntry>,
    #[serde(default)]
    ipv6_prefixes: Vec<PrefixEntry>,
    #[serde(default)]
    ip_ranges: Vec<String>,
    #[serde(default)]
    cidrs: Vec<String>,
}

#[derive(Deserialize)]
struct PrefixEntry {
    #[serde(rename = "ipv4Prefix", alias = "ipv4_prefix")]
    ipv4: Option<String>,
    #[serde(rename = "ipv6Prefix", alias = "ipv6_prefix")]
    ipv6: Option<String>,
    #[serde(rename = "ip_prefix", alias = "ipPrefix")]
    any_family: Option<String>,
}

/// Auto-detects and validates a remote crawler CIDR feed across RFC/OpenAI/Perplexity JSON,
/// JSON string arrays, and plaintext CIDR/IP line lists while enforcing anti-poisoning locks.
///
/// # Errors
///
/// Returns [`FeedParseError`] if any prefix violates minimum prefix-length or public-address guards,
/// exceeds [`MAX_PREFIXES_PER_FEED`], or yields zero valid prefixes.
pub fn parse_and_validate_cidr_feed(raw_bytes: &[u8]) -> Result<Vec<IpNet>, FeedParseError> {
    let text = std::str::from_utf8(raw_bytes).map_err(|_| FeedParseError::InvalidUtf8)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(FeedParseError::EmptyOrMalformed);
    }

    let candidate_tokens: Vec<String> = if trimmed.starts_with('{') {
        let parsed: StandardPrefixesDoc =
            serde_json::from_str(trimmed).map_err(|_| FeedParseError::EmptyOrMalformed)?;
        let mut tokens = Vec::new();
        for entry in parsed
            .prefixes
            .into_iter()
            .chain(parsed.ipv4_prefixes)
            .chain(parsed.ipv6_prefixes)
        {
            if let Some(v4) = entry.ipv4 {
                tokens.push(v4);
            }
            if let Some(v6) = entry.ipv6 {
                tokens.push(v6);
            }
            if let Some(any) = entry.any_family {
                tokens.push(any);
            }
        }
        tokens.extend(parsed.ip_ranges);
        tokens.extend(parsed.cidrs);
        tokens
    } else if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<String>>(trimmed)
            .map_err(|_| FeedParseError::EmptyOrMalformed)?
    } else {
        trimmed
            .lines()
            .filter_map(|line| {
                let without_comment = line.split('#').next().unwrap_or("").trim();
                (!without_comment.is_empty()).then(|| without_comment.to_owned())
            })
            .collect()
    };

    if candidate_tokens.len() > MAX_PREFIXES_PER_FEED {
        return Err(FeedParseError::TooManyPrefixes);
    }

    let mut validated = Vec::with_capacity(candidate_tokens.len());
    for raw_token in candidate_tokens {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }
        let net = parse_cidr_or_single_ip(token).ok_or(FeedParseError::EmptyOrMalformed)?;
        if !is_safe_remote_public_prefix(&net) {
            return Err(FeedParseError::UnsafePrefix(token.to_owned()));
        }
        validated.push(net.trunc());
    }

    if validated.is_empty() {
        return Err(FeedParseError::EmptyOrMalformed);
    }
    Ok(validated)
}

fn parse_cidr_or_single_ip(token: &str) -> Option<IpNet> {
    if let Ok(net) = IpNet::from_str(token) {
        return Some(net);
    }
    match IpAddr::from_str(token).ok()? {
        IpAddr::V4(v4) => Ipv4Net::new(v4, 32).ok().map(IpNet::V4),
        IpAddr::V6(v6) => Ipv6Net::new(v6, 128).ok().map(IpNet::V6),
    }
}

const RESERVED_IPV4_INTERVALS: &[(Ipv4Addr, Ipv4Addr)] = &[
    (Ipv4Addr::UNSPECIFIED, Ipv4Addr::new(0, 255, 255, 255)),
    (Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)),
    (
        Ipv4Addr::new(100, 64, 0, 0),
        Ipv4Addr::new(100, 127, 255, 255),
    ),
    (
        Ipv4Addr::new(127, 0, 0, 0),
        Ipv4Addr::new(127, 255, 255, 255),
    ),
    (
        Ipv4Addr::new(169, 254, 0, 0),
        Ipv4Addr::new(169, 254, 255, 255),
    ),
    (
        Ipv4Addr::new(172, 16, 0, 0),
        Ipv4Addr::new(172, 31, 255, 255),
    ),
    (
        Ipv4Addr::new(192, 168, 0, 0),
        Ipv4Addr::new(192, 168, 255, 255),
    ),
    (Ipv4Addr::new(224, 0, 0, 0), Ipv4Addr::BROADCAST),
];

const RESERVED_IPV6_INTERVALS: &[(u128, u128)] = &[
    (0, 1), // `::/128` unspecified & `::1/128` loopback
    (
        0x0000_0000_0000_0000_0000_ffff_0000_0000,
        0x0000_0000_0000_0000_0000_ffff_ffff_ffff,
    ), // `::ffff:0:0/96` IPv4-mapped
    (
        0xfc00_0000_0000_0000_0000_0000_0000_0000,
        0xfdff_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ), // `fc00::/7` Unique Local
    (
        0xfe80_0000_0000_0000_0000_0000_0000_0000,
        0xfebf_ffff_ffff_ffff_ffff_ffff_ffff_ffff,
    ), // `fe80::/10` Link-Local
    (0xff00_0000_0000_0000_0000_0000_0000_0000, u128::MAX), // `ff00::/8` Multicast
];

/// Returns `true` when `ip` is a globally routable public unicast address (unwrapping IPv4-mapped
/// IPv6 `::ffff:x.x.x.x` before rejecting loopback, RFC 1918 private, CGNAT, link-local / cloud
/// IMDS `169.254.0.0/16`, IPv6 ULA `fc00::/7`, multicast, unspecified, and broadcast addresses).
#[must_use]
pub fn is_safe_remote_public_ip(ip: IpAddr) -> bool {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            RESERVED_IPV4_INTERVALS
                .iter()
                .all(|&(r_lo, r_hi)| addr < u32::from(r_lo) || addr > u32::from(r_hi))
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            RESERVED_IPV6_INTERVALS
                .iter()
                .all(|&(r_lo, r_hi)| addr < r_lo || addr > r_hi)
        }
    }
}

/// Enforces anti-poisoning locks: rejects `< /12` IPv4, `< /24` IPv6, and any prefix interval
/// overlapping private (`RFC 1918`, including supernet wrapping like `192.160.0.0/12`), loopback,
/// link-local (`169.254.0.0/16` supernet `169.240.0.0/12`), CGNAT, multicast, or IPv4-mapped ranges.
#[must_use]
pub fn is_safe_remote_public_prefix(net: &IpNet) -> bool {
    match net {
        IpNet::V4(v4_net) => {
            if v4_net.prefix_len() < MIN_REMOTE_IPV4_PREFIX_LEN {
                return false;
            }
            let lo = u32::from(v4_net.network());
            let hi = u32::from(v4_net.broadcast());
            RESERVED_IPV4_INTERVALS
                .iter()
                .all(|&(r_lo, r_hi)| hi < u32::from(r_lo) || lo > u32::from(r_hi))
        }
        IpNet::V6(v6_net) => {
            if v6_net.prefix_len() < MIN_REMOTE_IPV6_PREFIX_LEN {
                return false;
            }
            let lo = u128::from(v6_net.network());
            let hi = u128::from(v6_net.broadcast());
            RESERVED_IPV6_INTERVALS
                .iter()
                .all(|&(r_lo, r_hi)| hi < r_lo || lo > r_hi)
        }
    }
}
