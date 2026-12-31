//! Bounded verified-cookie ticket cache (`~100 ns` repeat hits) and RFC 6265 `cookie_domain` validation.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{PoisonError, RwLock};

use silkgate_proto::wire::PASS_COOKIE_RAW_LEN;

use super::cookie::ProtocolProfileHash;

/// Maximum already-authenticated `(cookie_wire, proto_hash)` tickets cached for `~100 ns` repeat hits.
pub const MAX_VERIFIED_COOKIE_TICKETS: usize = 16_384;

/// Fixed shard count (`64`, power of two) preventing lock contention on high-core-count servers.
const TICKET_CACHE_SHARDS: usize = 64;

/// Exact per-shard capacity (`64 * 256 == 16,384`) enforced with `O(1)` FIFO/expiry eviction.
const TICKET_SHARD_CAPACITY: usize = MAX_VERIFIED_COOKIE_TICKETS / TICKET_CACHE_SHARDS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct VerifiedTicketKey {
    pub(crate) master_tag: u64,
    pub(crate) wire: [u8; PASS_COOKIE_RAW_LEN],
    pub(crate) proto_hash: ProtocolProfileHash,
}

#[derive(Debug)]
struct TicketCacheShard {
    entries: HashMap<VerifiedTicketKey, (u32, u64)>,
    fifo: VecDeque<VerifiedTicketKey>,
}

impl TicketCacheShard {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            fifo: VecDeque::new(),
        }
    }
}

/// Bounded sharded concurrent cache of already-authenticated `(cookie_wire, proto_hash)` tickets (`~100 ns` repeat hits).
#[derive(Debug)]
pub struct VerifiedCookieCache {
    shards: Box<[RwLock<TicketCacheShard>; TICKET_CACHE_SHARDS]>,
    hash_builder: RandomState,
}

impl Default for VerifiedCookieCache {
    fn default() -> Self {
        Self::new()
    }
}

impl VerifiedCookieCache {
    /// Creates an empty bounded verified-cookie cache (`16,384` hard capacity, `64` shards).
    #[must_use]
    pub fn new() -> Self {
        let shards = std::array::from_fn(|_| RwLock::new(TicketCacheShard::new()));
        Self {
            shards: Box::new(shards),
            hash_builder: RandomState::new(),
        }
    }

    /// Returns the exact number of currently cached verified tickets (`<= 16,384`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|lock| {
                lock.read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entries
                    .len()
            })
            .sum()
    }

    /// Returns `true` when no verified tickets are currently cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(|lock| {
            lock.read()
                .unwrap_or_else(PoisonError::into_inner)
                .entries
                .is_empty()
        })
    }

    fn shard_for_key(&self, key: &VerifiedTicketKey) -> Option<&RwLock<TicketCacheShard>> {
        let hash = self.hash_builder.hash_one(key);
        let shard_idx = usize::try_from(hash & u64::try_from(TICKET_CACHE_SHARDS - 1).unwrap_or(0))
            .unwrap_or(0);
        self.shards.get(shard_idx)
    }

    pub(super) fn lookup_verified_ticket(&self, key: &VerifiedTicketKey) -> Option<(u32, u64)> {
        let shard_lock = self.shard_for_key(key)?;
        let shard = shard_lock.read().unwrap_or_else(PoisonError::into_inner);
        shard.entries.get(key).copied()
    }

    pub(super) fn insert_verified_ticket(
        &self,
        key: VerifiedTicketKey,
        decoded: (u32, u64),
        now_unix: u64,
    ) {
        let Some(shard_lock) = self.shard_for_key(&key) else {
            return;
        };
        let mut shard = shard_lock.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = shard.entries.get_mut(&key) {
            *existing = decoded;
            return;
        }
        // Opportunistically drain at most two expired head items in O(1) before inserting:
        for _ in 0..2 {
            let front_expired = shard.fifo.front().is_some_and(|front_key| {
                shard.entries.get(front_key).is_none_or(|&(expires_at, _)| {
                    u64::from(expires_at).saturating_add(3_600) < now_unix
                })
            });
            if !front_expired {
                break;
            }
            if let Some(expired_key) = shard.fifo.pop_front() {
                let _ = shard.entries.remove(&expired_key);
            }
        }
        // Strict O(1) FIFO eviction guaranteeing `shard.entries.len() < TICKET_SHARD_CAPACITY` (`<= 16,384` total):
        while shard.entries.len() >= TICKET_SHARD_CAPACITY {
            let Some(oldest_key) = shard.fifo.pop_front() else {
                shard.entries.clear();
                break;
            };
            let _ = shard.entries.remove(&oldest_key);
        }
        shard.entries.insert(key, decoded);
        shard.fifo.push_back(key);
    }
}

/// Validates and canonicalizes a `security.cookie_domain` string per RFC 6265 §5.2.3 and RFC 1035.
///
/// Strips at most one optional leading `.`, lowercases ASCII labels, and rejects single-label TLDs
/// (`"com"`, `"localhost"`), IP literals, or malformed DNS characters.
///
/// # Errors
///
/// Returns a static English diagnostic reason when `raw_domain` violates RFC 6265 / DNS domain rules.
pub fn canonicalize_cookie_domain(raw_domain: &str) -> Result<String, &'static str> {
    let trimmed = raw_domain.trim();
    let without_leading_dot = trimmed.strip_prefix('.').unwrap_or(trimmed);
    if without_leading_dot.is_empty() || without_leading_dot.len() > 253 {
        return Err("must be 1..=253 ASCII characters");
    }
    if without_leading_dot.starts_with('.') || without_leading_dot.ends_with('.') {
        return Err("must not contain leading `..` or trailing `.`");
    }

    let canonical = without_leading_dot.to_ascii_lowercase();
    if IpAddr::from_str(&canonical).is_ok()
        || canonical.contains(':')
        || canonical.starts_with('[')
        || canonical.ends_with(']')
    {
        return Err("must be a multi-label DNS domain, not an IP address");
    }

    let mut label_count = 0_usize;
    let mut last_label = "";
    for label in canonical.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("each DNS label must be 1..=63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS labels must not start or end with `-`");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("DNS labels may only contain ASCII `[a-z0-9-]`");
        }
        label_count += 1;
        last_label = label;
    }

    if label_count < 2 {
        return Err(
            "must contain at least two DNS labels (e.g. `example.com`, never a bare TLD or `localhost`)",
        );
    }
    if !last_label.bytes().any(|byte| byte.is_ascii_alphabetic()) {
        return Err("top-level DNS label must contain at least one ASCII letter");
    }

    Ok(canonical)
}

/// Resolves the RFC 6265 `Domain=<domain>` attribute to attach to `Set-Cookie`, returning `Some(domain)`
/// **only** when the incoming request `Host` / `:authority` equals `<domain>` or is a subdomain `*.<domain>`.
///
/// Prevents cookie-tossing or broken cookie emission when a multi-domain gateway receives a request for
/// an unrelated `Host` header.
#[must_use]
pub fn resolve_cookie_domain(
    configured_domain: Option<&str>,
    request_host: Option<&str>,
) -> Option<String> {
    let canonical_domain = canonicalize_cookie_domain(configured_domain?).ok()?;
    let host_without_port = extract_dns_host_without_port(request_host?)?.to_ascii_lowercase();

    if host_without_port == canonical_domain {
        return Some(canonical_domain);
    }
    let is_subdomain = host_without_port
        .strip_suffix(canonical_domain.as_str())
        .is_some_and(|prefix| prefix.ends_with('.'));
    is_subdomain.then_some(canonical_domain)
}

fn extract_dns_host_without_port(raw_host: &str) -> Option<&str> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.starts_with('[') {
        return None;
    }
    let host_part = match trimmed.split_once(':') {
        Some((host, port)) => {
            if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            host
        }
        None => trimmed,
    };
    let normalized = host_part.strip_suffix('.').unwrap_or(host_part);
    if normalized.is_empty()
        || normalized
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && byte != b'.' && byte != b'-')
    {
        return None;
    }
    Some(normalized)
}
