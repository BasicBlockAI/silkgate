//! Stateless 60-character (`45-byte`) AEAD pass cookie (`HKDF-SHA384 + AES-256-GCM`) and adaptive protocol binding.

use std::net::IpAddr;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha384};
use silkgate_proto::GateLevel;
use silkgate_proto::wire::{PASS_COOKIE_B64_LEN, PASS_COOKIE_RAW_LEN};
use zeroize::{Zeroize, Zeroizing};

use super::cookie_domain::VerifiedTicketKey;
pub use super::cookie_domain::{
    MAX_VERIFIED_COOKIE_TICKETS, VerifiedCookieCache, canonicalize_cookie_domain,
    resolve_cookie_domain,
};
use super::secret::MasterSecret;

/// HKDF-authenticated bit in `salt[0]` distinguishing `GateLevel::Checkbox` (`1`) from `GateLevel::Silent` (`0`).
///
/// Leaves 127 bits of CSPRNG salt entropy per cookie while binding assurance cryptographically
/// into `HKDF-SHA384(K_epoch, salt, ...)` so flipping the bit invalidates the `AES-256-GCM` tag.
const SALT_CHECKBOX_ASSURANCE_BIT: u8 = 0x01;

/// 128-bit truncated `SHA-384` digest of the client's 3-tier adaptive TLS/HTTP protocol stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProtocolProfileHash([u8; 16]);

impl ProtocolProfileHash {
    /// Wraps a raw 16-byte protocol profile digest.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Hashes canonical protocol traits (plus optional client subnet when `strict_ip_binding` is active).
    #[must_use]
    pub fn compute(traits: &[&[u8]], strict_subnet: Option<CanonicalSubnet>) -> Self {
        let mut hasher = Sha384::new();
        hasher.update(b"silkgate-proto-profile-v1\0");
        for part in traits {
            let len_be = u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes();
            hasher.update(len_be);
            hasher.update(part);
        }
        if let Some(subnet) = strict_subnet {
            hasher.update(b"strict-subnet:");
            subnet.feed_hasher(&mut hasher);
        }
        let full = hasher.finalize();
        let mut out = [0_u8; 16];
        for (dest, src) in out.iter_mut().zip(full.iter()) {
            *dest = *src;
        }
        Self(out)
    }

    /// Borrows the raw 16-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

/// Canonical `/24` (`IPv4`) or `/48` (`IPv6`) subnet prefix used for `Happy Eyeballs` roaming and rate caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalSubnet {
    /// Top 24 bits of an `IPv4` address.
    V4([u8; 3]),
    /// Top 48 bits of an `IPv6` address.
    V6([u8; 6]),
}

impl CanonicalSubnet {
    /// Extracts the canonical `/24` or `/48` prefix from an [`IpAddr`].
    #[must_use]
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let [first, second, third, _] = v4.octets();
                Self::V4([first, second, third])
            }
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    let [first, second, third, _] = mapped.octets();
                    return Self::V4([first, second, third]);
                }
                let [b0, b1, b2, b3, b4, b5, ..] = v6.octets();
                Self::V6([b0, b1, b2, b3, b4, b5])
            }
        }
    }

    fn feed_hasher(self, hasher: &mut Sha384) {
        match self {
            Self::V4(prefix) => {
                hasher.update([4_u8]);
                hasher.update(prefix);
            }
            Self::V6(prefix) => {
                hasher.update([6_u8]);
                hasher.update(prefix);
            }
        }
    }
}

/// Verification outcome for an incoming `SilkGate` pass cookie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieVerdict {
    /// Cookie is cryptographically valid and unexpired.
    Valid {
        /// Stable 64-bit random session identifier.
        session_id: u64,
        /// Highest visitor challenge tier satisfied by this session (`Silent` or `Checkbox`).
        assurance: GateLevel,
        /// Expiration Unix timestamp in seconds.
        expires_at_unix: u32,
        /// `true` when remaining lifetime is under half TTL (renew silently on navigation).
        should_renew: bool,
    },
    /// Cookie recently expired within `spa_grace_secs` while protocol profile still matches.
    SpaExpiredGrace {
        /// Stable 64-bit session identifier permitted for in-flight SPA `XHR/fetch/POST`.
        session_id: u64,
        /// Highest visitor challenge tier satisfied by this session (`Silent` or `Checkbox`).
        assurance: GateLevel,
        /// Absolute Unix timestamp (seconds) at which the post-expiry SPA grace window ends.
        hard_expires_at_unix: u64,
    },
    /// Cookie is missing, tampered, exported to another TLS stack, or expired.
    Invalid(CookieRejectReason),
}

/// Specific reason a pass cookie was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CookieRejectReason {
    /// No pass cookie header present on request.
    Missing,
    /// Encoded cookie length was not 60 characters (`45 bytes`).
    MalformedLength,
    /// Invalid `Base64url` characters.
    MalformedBase64,
    /// Epoch byte lies outside the valid cookie TTL horizon.
    EpochOutOfRange,
    /// `AES-256-GCM` tag mismatch (e.g., cookie exported from Chrome into Python/`curl`).
    ProtocolOrCryptoMismatch,
    /// Cookie expired past `spa_grace_secs`.
    Expired,
}

/// Parameters controlling stateless pass cookie verification.
#[derive(Debug, Clone, Copy)]
pub struct CookieVerifyParams {
    /// Current Unix timestamp in seconds.
    pub now_unix: u64,
    /// Configured cookie TTL in seconds.
    pub ttl_secs: u32,
    /// Configured post-expiry SPA grace window in seconds.
    pub spa_grace_secs: u32,
    /// Protocol profile hash extracted from the current connection.
    pub proto_hash: ProtocolProfileHash,
}

/// Derives (or fetches from the wait-free hourly cache) the 256-bit epoch key `K_epoch(h)` via `HKDF-SHA384`.
#[must_use]
pub fn derive_epoch_key(master: &MasterSecret, epoch_hour: u64) -> Zeroizing<[u8; 32]> {
    master.with_hourly_epoch(epoch_hour, |hourly| hourly.cookie_epoch_key.clone())
}

/// Derives (or fetches from the wait-free hourly cache) the 64-bit polymorphic micro-VM seed.
#[must_use]
pub fn derive_hourly_vm_seed(master: &MasterSecret, epoch_hour: u64) -> u64 {
    master.with_hourly_epoch(epoch_hour, |hourly| hourly.vm_seed)
}

fn derive_per_cookie_key(
    epoch_key: &[u8; 32],
    salt: &[u8; 16],
    proto_hash: &ProtocolProfileHash,
) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), epoch_key);
    let mut info = [0_u8; 28];
    if let Some(prefix_slot) = info.first_chunk_mut::<12>() {
        *prefix_slot = *b"sg-cookie-v1";
    }
    if let Some(hash_slot) = info.last_chunk_mut::<16>() {
        *hash_slot = *proto_hash.as_bytes();
    }

    let mut derived_key = Zeroizing::new([0_u8; 32]);
    let _ = hkdf.expand(&info, &mut *derived_key);
    derived_key
}

/// Mints a Level-1 (`GateLevel::Silent`) 60-character (`45-byte`) `Base64url` AEAD pass cookie bound to `proto_hash`.
#[must_use]
pub fn mint_pass_cookie(
    master: &MasterSecret,
    now_unix: u64,
    ttl_secs: u32,
    session_id: u64,
    proto_hash: ProtocolProfileHash,
) -> String {
    mint_tiered_pass_cookie(
        master,
        now_unix,
        ttl_secs,
        session_id,
        proto_hash,
        GateLevel::Silent,
    )
}

/// Mints a 60-character (`45-byte`) `Base64url` AEAD pass cookie bound to `proto_hash` and `assurance` (`Silent` vs. `Checkbox`).
#[must_use]
pub fn mint_tiered_pass_cookie(
    master: &MasterSecret,
    now_unix: u64,
    ttl_secs: u32,
    session_id: u64,
    proto_hash: ProtocolProfileHash,
    assurance: GateLevel,
) -> String {
    let mut salt = [0_u8; 16];
    rand::rng().fill_bytes(&mut salt);
    mint_tiered_pass_cookie_with_salt(
        master, now_unix, ttl_secs, session_id, proto_hash, assurance, salt,
    )
}

/// Deterministic Level-1 (`GateLevel::Silent`) pass-cookie minter accepting an explicit 16-byte salt (used for vectors and tests).
#[must_use]
pub fn mint_pass_cookie_with_salt(
    master: &MasterSecret,
    now_unix: u64,
    ttl_secs: u32,
    session_id: u64,
    proto_hash: ProtocolProfileHash,
    salt: [u8; 16],
) -> String {
    mint_tiered_pass_cookie_with_salt(
        master,
        now_unix,
        ttl_secs,
        session_id,
        proto_hash,
        GateLevel::Silent,
        salt,
    )
}

/// Deterministic tiered pass-cookie minter encoding `assurance` (`Silent` vs. `Checkbox`) into the HKDF-authenticated salt.
#[must_use]
pub fn mint_tiered_pass_cookie_with_salt(
    master: &MasterSecret,
    now_unix: u64,
    ttl_secs: u32,
    session_id: u64,
    proto_hash: ProtocolProfileHash,
    assurance: GateLevel,
    mut salt: [u8; 16],
) -> String {
    if let Some(first_byte) = salt.first_mut() {
        if assurance == GateLevel::Checkbox {
            *first_byte |= SALT_CHECKBOX_ASSURANCE_BIT;
        } else {
            *first_byte &= !SALT_CHECKBOX_ASSURANCE_BIT;
        }
    }
    let epoch_hour = now_unix / 3_600;
    let epoch_lsb = u8::try_from(epoch_hour & 0xFF).unwrap_or(0);
    let cookie_key = master.with_hourly_epoch(epoch_hour, |hourly| {
        derive_per_cookie_key(&hourly.cookie_epoch_key, &salt, &proto_hash)
    });

    let expires_u64 = now_unix.saturating_add(u64::from(ttl_secs));
    let expires_u32 = u32::try_from(expires_u64).unwrap_or(u32::MAX);

    let mut payload = [0_u8; 12];
    if let Some(expires_slot) = payload.first_chunk_mut::<4>() {
        *expires_slot = expires_u32.to_be_bytes();
    }
    if let Some(session_slot) = payload.last_chunk_mut::<8>() {
        *session_slot = session_id.to_be_bytes();
    }

    let cipher = Aes256Gcm::new((&*cookie_key).into());
    let nonce = Nonce::from([0_u8; 12]);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, &[epoch_lsb], &mut payload)
        .unwrap_or_default();

    let mut wire = [0_u8; PASS_COOKIE_RAW_LEN];
    if let Some((head, rest)) = wire.split_first_mut() {
        *head = epoch_lsb;
        if let Some((salt_dest, rest)) = rest.split_first_chunk_mut::<16>() {
            *salt_dest = salt;
            if let Some((body_dest, tag_dest)) = rest.split_first_chunk_mut::<12>() {
                *body_dest = payload;
                if let Some(tag_slot) = tag_dest.first_chunk_mut::<16>() {
                    tag_slot.copy_from_slice(&tag);
                }
            }
        }
    }

    URL_SAFE_NO_PAD.encode(wire)
}

/// Verifies a 60-character pass cookie in `~100 ns` with zero heap allocation on the hot path.
#[must_use]
pub fn verify_pass_cookie(
    master: &MasterSecret,
    encoded_cookie: &str,
    params: CookieVerifyParams,
    ticket_cache: Option<&VerifiedCookieCache>,
) -> CookieVerdict {
    if encoded_cookie.is_empty() {
        return CookieVerdict::Invalid(CookieRejectReason::Missing);
    }
    if encoded_cookie.len() != PASS_COOKIE_B64_LEN {
        return CookieVerdict::Invalid(CookieRejectReason::MalformedLength);
    }

    let mut wire = [0_u8; PASS_COOKIE_RAW_LEN];
    match URL_SAFE_NO_PAD.decode_slice(encoded_cookie.as_bytes(), &mut wire) {
        Ok(PASS_COOKIE_RAW_LEN) => {}
        _ => return CookieVerdict::Invalid(CookieRejectReason::MalformedBase64),
    }

    let Some((&epoch_lsb, rest)) = wire.split_first() else {
        return CookieVerdict::Invalid(CookieRejectReason::MalformedLength);
    };
    let Some((salt, rest)) = rest.split_first_chunk::<16>() else {
        return CookieVerdict::Invalid(CookieRejectReason::MalformedLength);
    };
    let Some((ciphertext, tag_slice)) = rest.split_first_chunk::<12>() else {
        return CookieVerdict::Invalid(CookieRejectReason::MalformedLength);
    };
    let Some(tag_bytes) = tag_slice.first_chunk::<16>() else {
        return CookieVerdict::Invalid(CookieRejectReason::MalformedLength);
    };
    let mut payload = *ciphertext;

    let Some(issued_hour) = resolve_cookie_epoch_hour(
        params.now_unix,
        epoch_lsb,
        params.ttl_secs,
        params.spa_grace_secs,
    ) else {
        return CookieVerdict::Invalid(CookieRejectReason::EpochOutOfRange);
    };

    let (expires_at_unix, session_id, pending_cache_key) = if let Some(cache) = ticket_cache {
        let master_tag = master.with_hourly_epoch(issued_hour, |hourly| hourly.master_cache_tag);
        let ticket_key = VerifiedTicketKey {
            master_tag,
            wire,
            proto_hash: params.proto_hash,
        };
        if let Some((cached_exp, cached_sid)) = cache.lookup_verified_ticket(&ticket_key) {
            (cached_exp, cached_sid, None)
        } else {
            let Some((decrypted_exp, decrypted_sid)) = decrypt_cookie_payload(
                master,
                issued_hour,
                epoch_lsb,
                salt,
                &params.proto_hash,
                &mut payload,
                tag_bytes,
            ) else {
                return CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch);
            };
            (decrypted_exp, decrypted_sid, Some((cache, ticket_key)))
        }
    } else {
        let Some((decrypted_exp, decrypted_sid)) = decrypt_cookie_payload(
            master,
            issued_hour,
            epoch_lsb,
            salt,
            &params.proto_hash,
            &mut payload,
            tag_bytes,
        ) else {
            return CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch);
        };
        (decrypted_exp, decrypted_sid, None)
    };
    let expires_u64 = u64::from(expires_at_unix);
    let hard_expiry = expires_u64.saturating_add(u64::from(params.spa_grace_secs));

    if params.now_unix > hard_expiry {
        return CookieVerdict::Invalid(CookieRejectReason::Expired);
    }

    if let Some((cache, ticket_key)) = pending_cache_key {
        cache.insert_verified_ticket(ticket_key, (expires_at_unix, session_id), params.now_unix);
    }

    let assurance = if salt
        .first()
        .is_some_and(|first_byte| (first_byte & SALT_CHECKBOX_ASSURANCE_BIT) != 0)
    {
        GateLevel::Checkbox
    } else {
        GateLevel::Silent
    };

    if params.now_unix < expires_u64 {
        let remaining = expires_u64 - params.now_unix;
        let should_renew = remaining < u64::from(params.ttl_secs / 2);
        return CookieVerdict::Valid {
            session_id,
            assurance,
            expires_at_unix,
            should_renew,
        };
    }

    CookieVerdict::SpaExpiredGrace {
        session_id,
        assurance,
        hard_expires_at_unix: hard_expiry,
    }
}

fn decrypt_cookie_payload(
    master: &MasterSecret,
    issued_hour: u64,
    epoch_lsb: u8,
    salt: &[u8; 16],
    proto_hash: &ProtocolProfileHash,
    payload: &mut [u8; 12],
    tag_bytes: &[u8; 16],
) -> Option<(u32, u64)> {
    let cookie_key = master.with_hourly_epoch(issued_hour, |hourly| {
        derive_per_cookie_key(&hourly.cookie_epoch_key, salt, proto_hash)
    });
    let cipher = Aes256Gcm::new((&*cookie_key).into());
    let nonce = Nonce::from([0_u8; 12]);
    let tag = Tag::from(*tag_bytes);
    cipher
        .decrypt_in_place_detached(&nonce, &[epoch_lsb], payload, &tag)
        .ok()?;
    let expires_at_unix = payload
        .first_chunk::<4>()
        .copied()
        .map_or(0, u32::from_be_bytes);
    let session_id = payload
        .last_chunk::<8>()
        .copied()
        .map_or(0, u64::from_be_bytes);
    payload.zeroize();
    Some((expires_at_unix, session_id))
}

fn resolve_cookie_epoch_hour(
    now_unix: u64,
    epoch_lsb: u8,
    ttl_secs: u32,
    spa_grace_secs: u32,
) -> Option<u64> {
    let current_hour = now_unix / 3_600;
    let current_lsb = u8::try_from(current_hour & 0xFF).unwrap_or(0);
    let hour_diff = current_lsb.wrapping_sub(epoch_lsb);
    if hour_diff == 255 {
        return Some(current_hour + 1);
    }
    let max_span_secs = u64::from(ttl_secs)
        .saturating_add(u64::from(spa_grace_secs))
        .saturating_add(3_600);
    let max_hours = (max_span_secs / 3_600).saturating_add(1);
    let diff_u64 = u64::from(hour_diff);
    if diff_u64 > max_hours {
        return None;
    }
    Some(current_hour.saturating_sub(diff_u64))
}
