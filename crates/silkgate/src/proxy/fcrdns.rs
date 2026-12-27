//! Async bounded-cache Forward-Confirmed Reverse DNS (`FCrDNS`) verifier with `Singleflight`
//! in-flight coalescing and tri-state transient-DNS safety.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{CLOUDFLARE, ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use tokio::sync::watch;

use crate::core::bots::{MAX_FCRDNS_PTR_CANDIDATES, SeoEngine};

/// Maximum cached `(IpAddr, SeoEngine)` entries (`< 512 KB` bounded memory).
const MAX_FCRDNS_CACHE_ENTRIES: usize = 4_096;

/// Periodic expired-entry sweep cadence (amortized `O(1)` writes even when cache is full).
const CACHE_SWEEP_INTERVAL_OPS: u64 = 256;

/// Positive `FCrDNS` cache TTL in seconds (`1 hour`).
const POSITIVE_TTL_SECS: u64 = 3_600;

/// Negative `FCrDNS` cache TTL in seconds (`10 minutes`, applied strictly to proven spoofing).
const NEGATIVE_TTL_SECS: u64 = 600;

/// Default strict DNS round-trip timeout so unresponsive `PTR` servers never stall request handling.
const DEFAULT_DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Tri-state outcome of an `FCrDNS` (`IP -> PTR suffix -> forward A/AAAA == IP`) check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcrDnsOutcome {
    /// Authoritative reverse `PTR` suffix and forward `A`/`AAAA` round-trip matched `client_ip`.
    Verified,
    /// Authoritative DNS records (or RFC 6890 non-public range) proved `client_ip` is NOT `engine`.
    Spoofed,
    /// Transient DNS timeout or transport failure; never negative-cached or hard-blocked with `403`.
    Indeterminate,
}

#[derive(Debug, Clone, Copy)]
struct CachedVerdict {
    verified: bool,
    expires_at_unix: u64,
}

/// Static test/override record mapping an IP to `(ptr_hostname, forward_resolved_ips)`.
#[derive(Debug, Clone)]
pub struct StaticDnsRecord {
    /// Reverse `PTR` hostname returned for the IP.
    pub ptr_hostname: String,
    /// Forward `A` / `AAAA` addresses returned for `ptr_hostname`.
    pub forward_ips: Vec<IpAddr>,
}

type FlightKey = (IpAddr, SeoEngine);
type FlightReceiver = watch::Receiver<Option<FcrDnsOutcome>>;

enum FlightRole {
    Cached(FcrDnsOutcome),
    Leader(watch::Sender<Option<FcrDnsOutcome>>),
    Follower(FlightReceiver),
}

struct InFlightLeaderGuard<'a> {
    in_flight: &'a DashMap<FlightKey, FlightReceiver>,
    key: FlightKey,
    sender: watch::Sender<Option<FcrDnsOutcome>>,
    completed: bool,
}

impl InFlightLeaderGuard<'_> {
    fn finish(mut self, outcome: FcrDnsOutcome) {
        self.completed = true;
        self.in_flight.remove(&self.key);
        let _ = self.sender.send(Some(outcome));
    }
}

impl Drop for InFlightLeaderGuard<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.in_flight.remove(&self.key);
        }
    }
}

/// Async bounded-cache `FCrDNS` verifier (`IP -> PTR suffix -> forward A/AAAA == IP`).
pub struct FcrDnsVerifier {
    resolver: Option<TokioResolver>,
    lookup_timeout: Duration,
    cache: DashMap<FlightKey, CachedVerdict>,
    in_flight: DashMap<FlightKey, FlightReceiver>,
    static_overrides: std::sync::OnceLock<DashMap<IpAddr, StaticDnsRecord>>,
    ops: AtomicU64,
}

impl std::fmt::Debug for FcrDnsVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcrDnsVerifier")
            .field("has_resolver", &self.resolver.is_some())
            .field("lookup_timeout", &self.lookup_timeout)
            .field("cached_entries", &self.cache.len())
            .field("in_flight_queries", &self.in_flight.len())
            .field(
                "static_overrides",
                &self.static_overrides.get().map_or(0, DashMap::len),
            )
            .finish_non_exhaustive()
    }
}

impl Default for FcrDnsVerifier {
    fn default() -> Self {
        Self::new_system_or_fallback()
    }
}

impl FcrDnsVerifier {
    /// Builds a production async resolver from `/etc/resolv.conf`, falling back to Cloudflare DNS in minimal containers.
    #[must_use]
    pub fn new_system_or_fallback() -> Self {
        let builder = TokioResolver::builder_tokio().unwrap_or_else(|_| {
            TokioResolver::builder_with_config(
                ResolverConfig::udp_and_tcp(&CLOUDFLARE),
                TokioRuntimeProvider::default(),
            )
        });
        let resolver = builder.build().ok();

        Self {
            resolver,
            lookup_timeout: DEFAULT_DNS_LOOKUP_TIMEOUT,
            cache: DashMap::with_shard_amount(64),
            in_flight: DashMap::with_shard_amount(32),
            static_overrides: std::sync::OnceLock::new(),
            ops: AtomicU64::new(0),
        }
    }

    /// Builds a resolver targeting an explicit UDP DNS endpoint with a custom round-trip timeout.
    #[must_use]
    pub fn with_udp_nameserver(nameserver: SocketAddr, lookup_timeout: Duration) -> Self {
        let mut connection = ConnectionConfig::udp();
        connection.port = nameserver.port();
        let nameserver_config = NameServerConfig::new(nameserver.ip(), true, vec![connection]);
        let resolver_config = ResolverConfig::from_parts(None, Vec::new(), vec![nameserver_config]);
        let mut builder =
            TokioResolver::builder_with_config(resolver_config, TokioRuntimeProvider::default());
        builder.options_mut().timeout = lookup_timeout;
        builder.options_mut().attempts = 1;
        let resolver = builder.build().ok();

        Self {
            resolver,
            lookup_timeout,
            cache: DashMap::with_shard_amount(64),
            in_flight: DashMap::with_shard_amount(32),
            static_overrides: std::sync::OnceLock::new(),
            ops: AtomicU64::new(0),
        }
    }

    /// Registers a deterministic offline DNS fixture for hermetic integration tests.
    ///
    /// Unallocated (`OnceLock::new()`) in production runtime and unreachable from any HTTP,
    /// CLI, TOML configuration, or environment-variable surface.
    #[doc(hidden)]
    pub fn insert_static_override(
        &self,
        ip: IpAddr,
        ptr_hostname: impl Into<String>,
        forward_ips: Vec<IpAddr>,
    ) {
        let canonical_ip = canonicalize_ip(ip);
        self.static_overrides
            .get_or_init(|| DashMap::with_shard_amount(16))
            .insert(
                canonical_ip,
                StaticDnsRecord {
                    ptr_hostname: ptr_hostname.into(),
                    forward_ips,
                },
            );
    }

    /// Boolean convenience wrapper returning `true` exclusively on [`FcrDnsOutcome::Verified`].
    pub async fn verify(&self, client_ip: IpAddr, engine: SeoEngine) -> bool {
        self.verify_outcome(client_ip, engine).await == FcrDnsOutcome::Verified
    }

    /// Evaluates `FCrDNS` with `~50 ns` bounded cache hits, per-key `Singleflight` coalescing,
    /// and tri-state separation between definitive spoofing and transient DNS timeouts.
    pub async fn verify_outcome(&self, client_ip: IpAddr, engine: SeoEngine) -> FcrDnsOutcome {
        let canonical_ip = canonicalize_ip(client_ip);
        let now = unix_now_secs();
        let key = (canonical_ip, engine);

        if let Some(cached) = self.lookup_cached(key, now) {
            return cached;
        }

        if let Some(static_verdict) = self.evaluate_static_or_special_use(canonical_ip, engine) {
            self.cache_definitive_outcome(key, static_verdict, now);
            return static_verdict;
        }

        match self.acquire_flight_role(key, now) {
            FlightRole::Cached(cached) => cached,
            FlightRole::Follower(receiver) => self.await_in_flight_leader(key, receiver).await,
            FlightRole::Leader(sender) => {
                let guard = InFlightLeaderGuard {
                    in_flight: &self.in_flight,
                    key,
                    sender,
                    completed: false,
                };
                let outcome = tokio::time::timeout(
                    self.lookup_timeout,
                    self.lookup_network(canonical_ip, engine),
                )
                .await
                .unwrap_or(FcrDnsOutcome::Indeterminate);

                self.cache_definitive_outcome(key, outcome, unix_now_secs());
                guard.finish(outcome);
                outcome
            }
        }
    }

    fn lookup_cached(&self, key: FlightKey, now: u64) -> Option<FcrDnsOutcome> {
        let hit = self.cache.get(&key)?;
        if now >= hit.expires_at_unix {
            return None;
        }
        Some(if hit.verified {
            FcrDnsOutcome::Verified
        } else {
            FcrDnsOutcome::Spoofed
        })
    }

    fn evaluate_static_or_special_use(
        &self,
        canonical_ip: IpAddr,
        engine: SeoEngine,
    ) -> Option<FcrDnsOutcome> {
        if let Some(overrides) = self.static_overrides.get()
            && let Some(mock) = overrides.get(&canonical_ip)
        {
            let ok =
                engine.verify_fcrdns_proof(canonical_ip, &mock.ptr_hostname, &mock.forward_ips);
            return Some(if ok {
                FcrDnsOutcome::Verified
            } else {
                FcrDnsOutcome::Spoofed
            });
        }
        if !is_publicly_routable_crawler_ip(canonical_ip) {
            return Some(FcrDnsOutcome::Spoofed);
        }
        None
    }

    fn acquire_flight_role(&self, key: FlightKey, now: u64) -> FlightRole {
        match self.in_flight.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(occupied) => {
                FlightRole::Follower(occupied.get().clone())
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                if let Some(cached) = self.lookup_cached(key, now) {
                    return FlightRole::Cached(cached);
                }
                let (sender, receiver) = watch::channel(None);
                vacant.insert(receiver);
                FlightRole::Leader(sender)
            }
        }
    }

    async fn await_in_flight_leader(
        &self,
        key: FlightKey,
        mut receiver: FlightReceiver,
    ) -> FcrDnsOutcome {
        loop {
            if let Some(outcome) = *receiver.borrow_and_update() {
                return outcome;
            }
            if receiver.changed().await.is_err() {
                return self
                    .lookup_cached(key, unix_now_secs())
                    .unwrap_or(FcrDnsOutcome::Indeterminate);
            }
        }
    }

    async fn lookup_network(&self, client_ip: IpAddr, engine: SeoEngine) -> FcrDnsOutcome {
        let Some(resolver) = &self.resolver else {
            return FcrDnsOutcome::Indeterminate;
        };
        let reverse = match resolver.reverse_lookup(client_ip).await {
            Ok(records) => records,
            Err(err) if err.is_no_records_found() => return FcrDnsOutcome::Spoofed,
            Err(_) => return FcrDnsOutcome::Indeterminate,
        };

        let mut saw_transient_forward_error = false;
        for record in reverse.answers().iter().take(MAX_FCRDNS_PTR_CANDIDATES) {
            let RData::PTR(ptr_name) = &record.data else {
                continue;
            };
            let host = ptr_name.0.to_utf8();
            if !engine.matches_ptr_hostname_suffix(&host) {
                continue;
            }
            match resolver.lookup_ip(host.as_str()).await {
                Ok(forward) => {
                    let ips: Vec<IpAddr> = forward.iter().collect();
                    if engine.verify_fcrdns_proof(client_ip, &host, &ips) {
                        return FcrDnsOutcome::Verified;
                    }
                }
                Err(err) if err.is_no_records_found() => {}
                Err(_) => {
                    saw_transient_forward_error = true;
                }
            }
        }

        if saw_transient_forward_error {
            FcrDnsOutcome::Indeterminate
        } else {
            FcrDnsOutcome::Spoofed
        }
    }

    fn cache_definitive_outcome(&self, key: FlightKey, outcome: FcrDnsOutcome, now: u64) {
        let verified = match outcome {
            FcrDnsOutcome::Verified => true,
            FcrDnsOutcome::Spoofed => false,
            FcrDnsOutcome::Indeterminate => return,
        };
        self.store_bounded(key, verified, now);
    }

    fn store_bounded(&self, key: FlightKey, verified: bool, now: u64) {
        let op_seq = self.ops.fetch_add(1, Ordering::Relaxed);
        if op_seq.is_multiple_of(CACHE_SWEEP_INTERVAL_OPS) {
            self.cache
                .retain(|_, verdict| now < verdict.expires_at_unix);
        }
        while self.cache.len() >= MAX_FCRDNS_CACHE_ENTRIES {
            let victim_entry = self.cache.iter().next().map(|entry| *entry.key());
            let Some(victim) = victim_entry else {
                break;
            };
            self.cache.remove(&victim);
        }
        let ttl = if verified {
            POSITIVE_TTL_SECS
        } else {
            NEGATIVE_TTL_SECS
        };
        self.cache.insert(
            key,
            CachedVerdict {
                verified,
                expires_at_unix: now.saturating_add(ttl),
            },
        );
    }
}

pub(super) const fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

pub(super) const fn is_publicly_routable_crawler_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

const fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    let [first, second, third, _] = ip.octets();
    let is_zero_block = first == 0;
    let is_cgnat = first == 100 && (second & 0b1100_0000) == 64;
    let is_benchmark = first == 198 && (second == 18 || second == 19);
    let is_doc_net1 = first == 192 && second == 0 && third == 2;
    let is_doc_net2 = first == 198 && second == 51 && third == 100;
    let is_doc_net3 = first == 203 && second == 0 && third == 113;
    let is_reserved = first >= 240;
    !(is_zero_block
        || is_cgnat
        || is_benchmark
        || is_doc_net1
        || is_doc_net2
        || is_doc_net3
        || is_reserved)
}

const fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.to_ipv4_mapped().is_some()
    {
        return false;
    }
    let [seg0, seg1, ..] = ip.segments();
    let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    let is_doc_v6 = seg0 == 0x2001 && seg1 == 0x0db8;
    !(is_unique_local || is_link_local || is_doc_v6)
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}
