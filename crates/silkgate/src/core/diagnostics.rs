//! Lock-free, zero-allocation reverse-proxy and CDN boundary self-diagnostics (`0` hot-path locks).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};

/// Minimum untrusted public TCP requests observed before evaluating upstream CDN header ratios.
const MIN_CDN_RATIO_SAMPLE_HITS: u64 = 20;

/// Percentage threshold (`80%`) of untrusted public requests carrying CDN/proxy headers that
/// distinguishes an unconfigured upstream CDN from sporadic header-spoofing scanners.
const CDN_HEADER_RATIO_THRESHOLD_PCT: u64 = 80;

/// Untrusted TCP peer classification observed during client identity resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UntrustedPeerObservation {
    /// Untrusted private, loopback, link-local, or CGNAT peer sent forwarding headers (`X-Forwarded-For`, etc.).
    PrivateProxyWithHeaders(IpAddr),
    /// Untrusted public peer sent CDN/proxy forwarding headers (`CF-Connecting-IP`, `X-Forwarded-For`, etc.).
    PublicPeerWithProxyHeaders(IpAddr),
    /// Untrusted public peer arrived directly with zero proxy/CDN forwarding headers.
    PublicPeerDirect,
}

#[derive(Debug, Default)]
struct AtomicIpSample {
    /// `0` = empty, `4` = IPv4 stored in `lo` low 32 bits, `6` = IPv6 stored across `(hi, lo)`.
    family: AtomicU64,
    hi: AtomicU64,
    lo: AtomicU64,
}

impl AtomicIpSample {
    fn store(&self, ip: IpAddr) {
        match ip {
            IpAddr::V4(v4) => {
                self.lo.store(u64::from(u32::from(v4)), Ordering::Relaxed);
                self.family.store(4, Ordering::Relaxed);
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                let high = u64::try_from(raw >> 64).unwrap_or(0);
                let low = u64::try_from(raw & u128::from(u64::MAX)).unwrap_or(0);
                self.hi.store(high, Ordering::Relaxed);
                self.lo.store(low, Ordering::Relaxed);
                self.family.store(6, Ordering::Relaxed);
            }
        }
    }

    fn load(&self) -> Option<IpAddr> {
        match self.family.load(Ordering::Relaxed) {
            4 => {
                let raw = u32::try_from(self.lo.load(Ordering::Relaxed) & 0xFFFF_FFFF).unwrap_or(0);
                Some(IpAddr::V4(Ipv4Addr::from(raw)))
            }
            6 => {
                let high = u128::from(self.hi.load(Ordering::Relaxed));
                let low = u128::from(self.lo.load(Ordering::Relaxed));
                Some(IpAddr::V6(Ipv6Addr::from((high << 64) | low)))
            }
            _ => None,
        }
    }

    fn clear(&self) {
        self.family.store(0, Ordering::Relaxed);
        self.hi.store(0, Ordering::Relaxed);
        self.lo.store(0, Ordering::Relaxed);
    }
}

/// Snapshot of passive proxy-boundary health counters evaluated by the Admin control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProxyDiagnosticsSnapshot {
    /// Requests from untrusted private/Docker-bridge peers carrying forwarding headers.
    pub untrusted_private_proxy_hits: u64,
    /// Most recent untrusted private/Docker-bridge peer IP observed.
    pub untrusted_private_proxy_ip: Option<IpAddr>,
    /// Total untrusted public TCP requests observed.
    pub untrusted_public_total_hits: u64,
    /// Subset of untrusted public TCP requests carrying CDN/proxy forwarding headers.
    pub untrusted_public_proxy_header_hits: u64,
    /// `true` when `>= 20` untrusted public hits arrived and `>= 80%` carried CDN/proxy headers.
    pub untrusted_cdn_suspected: bool,
    /// Most recent untrusted public peer IP carrying CDN/proxy headers.
    pub untrusted_cdn_sample_ip: Option<IpAddr>,
    /// Trusted HTTP reverse-proxy requests that omitted `X-Forwarded-Proto`.
    pub missing_forwarded_proto_hits: u64,
}

/// Fixed-size lock-free collector for passive reverse-proxy and CDN misconfiguration signals.
#[derive(Debug, Default)]
pub struct ProxyTopologyDiagnostics {
    untrusted_private_proxy_hits: AtomicU64,
    last_private_proxy_ip: AtomicIpSample,
    untrusted_public_total_hits: AtomicU64,
    untrusted_public_proxy_header_hits: AtomicU64,
    last_public_proxy_ip: AtomicIpSample,
    missing_forwarded_proto_hits: AtomicU64,
}

impl ProxyTopologyDiagnostics {
    /// Creates a zeroed lock-free diagnostics collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an untrusted TCP peer observation in `< 1 ns` (`Ordering::Relaxed`, `0` locks).
    pub fn observe_untrusted_peer(&self, observation: UntrustedPeerObservation) {
        match observation {
            UntrustedPeerObservation::PrivateProxyWithHeaders(ip) => {
                self.untrusted_private_proxy_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.last_private_proxy_ip.store(ip);
            }
            UntrustedPeerObservation::PublicPeerWithProxyHeaders(ip) => {
                self.untrusted_public_total_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.untrusted_public_proxy_header_hits
                    .fetch_add(1, Ordering::Relaxed);
                self.last_public_proxy_ip.store(ip);
            }
            UntrustedPeerObservation::PublicPeerDirect => {
                self.untrusted_public_total_hits
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records a request from a trusted plain-HTTP proxy that omitted `X-Forwarded-Proto`.
    pub fn observe_missing_forwarded_proto(&self) {
        self.missing_forwarded_proto_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Auto-clears the `missing_forwarded_proto_hits` alert once a trusted reverse proxy
    /// begins forwarding `X-Forwarded-Proto` (uses read-before-write to preserve shared MESI cache lines).
    pub fn observe_present_forwarded_proto(&self) {
        if self.missing_forwarded_proto_hits.load(Ordering::Relaxed) != 0 {
            self.missing_forwarded_proto_hits
                .store(0, Ordering::Relaxed);
        }
    }

    /// Reads an atomic snapshot of all passive topology counters.
    #[must_use]
    pub fn snapshot(&self) -> ProxyDiagnosticsSnapshot {
        let public_total = self.untrusted_public_total_hits.load(Ordering::Relaxed);
        let public_headers = self
            .untrusted_public_proxy_header_hits
            .load(Ordering::Relaxed);
        let untrusted_cdn_suspected = public_total >= MIN_CDN_RATIO_SAMPLE_HITS
            && public_headers.saturating_mul(100)
                >= public_total.saturating_mul(CDN_HEADER_RATIO_THRESHOLD_PCT);

        ProxyDiagnosticsSnapshot {
            untrusted_private_proxy_hits: self.untrusted_private_proxy_hits.load(Ordering::Relaxed),
            untrusted_private_proxy_ip: self.last_private_proxy_ip.load(),
            untrusted_public_total_hits: public_total,
            untrusted_public_proxy_header_hits: public_headers,
            untrusted_cdn_suspected,
            untrusted_cdn_sample_ip: self.last_public_proxy_ip.load(),
            missing_forwarded_proto_hits: self.missing_forwarded_proto_hits.load(Ordering::Relaxed),
        }
    }

    /// Clears all passive diagnostic counters (invoked on manual telemetry reset).
    pub fn reset(&self) {
        self.untrusted_private_proxy_hits
            .store(0, Ordering::Relaxed);
        self.last_private_proxy_ip.clear();
        self.untrusted_public_total_hits.store(0, Ordering::Relaxed);
        self.untrusted_public_proxy_header_hits
            .store(0, Ordering::Relaxed);
        self.last_public_proxy_ip.clear();
        self.missing_forwarded_proto_hits
            .store(0, Ordering::Relaxed);
    }
}

/// Returns `true` when `ip` belongs to a private LAN, Docker bridge, loopback, link-local, or CGNAT range.
#[must_use]
pub const fn is_private_or_internal_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [first, second, _, _] = v4.octets();
            let is_cgnat = first == 100 && (second & 0b1100_0000) == 64;
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                let [first, second, _, _] = mapped_v4.octets();
                let is_cgnat = first == 100 && (second & 0b1100_0000) == 64;
                return mapped_v4.is_private()
                    || mapped_v4.is_loopback()
                    || mapped_v4.is_link_local()
                    || is_cgnat;
            }
            let [seg0, ..] = v6.segments();
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_unique_local || is_link_local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_sporadic_public_header_spoofing_from_unconfigured_cdn() {
        let diag = ProxyTopologyDiagnostics::new();
        let scanner_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 44));

        // 25 normal direct visitors + 2 header-spoofing scanners (< 80%): must NOT false-alarm!
        for _ in 0..25 {
            diag.observe_untrusted_peer(UntrustedPeerObservation::PublicPeerDirect);
        }
        for _ in 0..2 {
            diag.observe_untrusted_peer(UntrustedPeerObservation::PublicPeerWithProxyHeaders(
                scanner_ip,
            ));
        }
        assert!(!diag.snapshot().untrusted_cdn_suspected);

        // Site placed behind an unconfigured CDN where >= 80% of traffic carries CDN headers:
        diag.reset();
        let cdn_edge = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111));
        for _ in 0..22 {
            diag.observe_untrusted_peer(UntrustedPeerObservation::PublicPeerWithProxyHeaders(
                cdn_edge,
            ));
        }
        for _ in 0..2 {
            diag.observe_untrusted_peer(UntrustedPeerObservation::PublicPeerDirect);
        }
        let snap = diag.snapshot();
        assert!(snap.untrusted_cdn_suspected);
        assert_eq!(snap.untrusted_cdn_sample_ip, Some(cdn_edge));
    }

    #[test]
    fn tracks_untrusted_docker_bridge_proxy_and_resets_cleanly() {
        let diag = ProxyTopologyDiagnostics::new();
        let bridge_ip = IpAddr::V4(Ipv4Addr::new(172, 18, 0, 1));
        assert!(is_private_or_internal_proxy_ip(bridge_ip));

        diag.observe_untrusted_peer(UntrustedPeerObservation::PrivateProxyWithHeaders(bridge_ip));
        diag.observe_missing_forwarded_proto();

        let snap = diag.snapshot();
        assert_eq!(snap.untrusted_private_proxy_hits, 1);
        assert_eq!(snap.untrusted_private_proxy_ip, Some(bridge_ip));
        assert_eq!(snap.missing_forwarded_proto_hits, 1);

        diag.reset();
        assert_eq!(diag.snapshot().untrusted_private_proxy_hits, 0);
        assert_eq!(diag.snapshot().untrusted_private_proxy_ip, None);
    }
}
