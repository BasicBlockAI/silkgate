//! Built-in official public CDN origin-pull CIDR snapshots (`Cloudflare`) and `O(log N)` lookup helpers.
//!
//! Used when `server.trust_cloudflare_ips = true` so deployments behind Cloudflare (with or without
//! an intermediate local Nginx hop) resolve true visitor IPs in `0 ms` offline without pasting 22 CIDRs,
//! while still allowing optional background `ETag/304` refresh via `BotFeedManager`.

use std::str::FromStr;
use std::sync::OnceLock;

use ipnet::IpNet;

use super::bot_feeds::SortedIpSet;

/// Official Cloudflare IPv4 edge CIDR list endpoint (`text/plain`).
pub const CLOUDFLARE_IPS_V4_URL: &str = "https://www.cloudflare.com/ips-v4";

/// Official Cloudflare IPv6 edge CIDR list endpoint (`text/plain`).
pub const CLOUDFLARE_IPS_V6_URL: &str = "https://www.cloudflare.com/ips-v6";

/// Authoritative Cloudflare public IPv4 (`15`) and IPv6 (`7`) origin-pull prefixes.
pub const CLOUDFLARE_OFFICIAL_CIDRS: &[&str] = &[
    // IPv4 (`https://www.cloudflare.com/ips-v4`)
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    // IPv6 (`https://www.cloudflare.com/ips-v6`)
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Returns the immutable, coalesced `O(log N)` (`~12 ns`) interval set of built-in Cloudflare edge CIDRs.
#[must_use]
pub fn cloudflare_builtin_ip_set() -> &'static SortedIpSet {
    static SET: OnceLock<SortedIpSet> = OnceLock::new();
    SET.get_or_init(|| {
        let nets: Vec<IpNet> = CLOUDFLARE_OFFICIAL_CIDRS
            .iter()
            .filter_map(|raw| IpNet::from_str(raw).ok())
            .collect();
        SortedIpSet::from_nets(nets)
    })
}
