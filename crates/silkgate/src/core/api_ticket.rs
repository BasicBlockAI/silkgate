//! Domain-scoped stateless AEAD API tickets (`HKDF-SHA384 + AES-256-GCM`) for cross-subdomain
//! `X-Silkgate-Sig` requests (`<60-char-ticket>.<64-hex-sig>`).
//!
//! Enforces strict cryptographic domain separation (`b"sg-apisig-t1"`) from HTML navigation pass
//! cookies (`b"sg-cookie-v1"`) and binds tickets to the active signing trust scope so tickets
//! cannot be converted into navigation cookies or replayed across unrelated hosted domains.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::{Digest, Sha384};
use silkgate_proto::GateLevel;
use silkgate_proto::api_sig::API_SIG_HEX_LEN;
use silkgate_proto::wire::{PASS_COOKIE_B64_LEN, PASS_COOKIE_RAW_LEN};
use zeroize::{Zeroize, Zeroizing};

use super::cookie::{ProtocolProfileHash, VerifiedCookieCache};
use super::cookie_domain::VerifiedTicketKey;
use super::secret::MasterSecret;

/// Maximum lifetime (`2 hours`) of an ephemeral cross-subdomain API ticket minted by `sdk-init`.
pub const API_TICKET_MAX_TTL_SECS: u32 = 7_200;

const SALT_CHECKBOX_ASSURANCE_BIT: u8 = 0x01;
const API_TICKET_CACHE_DOMAIN_TAG: u64 = 0xA915_1671_C4E7_0001;

/// 128-bit digest of a canonical sorted cross-subdomain signing trust scope (e.g. `["example.com"]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApiTrustScopeHash([u8; 16]);

impl ApiTrustScopeHash {
    /// Hashes a non-empty canonical domain list into a 128-bit trust-scope identifier.
    ///
    /// Returns `None` when `canonical_domains` is empty (single-origin mode requires no ticket).
    #[must_use]
    pub fn from_canonical_domains(canonical_domains: &[String]) -> Option<Self> {
        if canonical_domains.is_empty() {
            return None;
        }
        let mut hasher = Sha384::new();
        hasher.update(b"silkgate-api-trust-scope-v1\0");
        for domain in canonical_domains {
            let trimmed = domain.trim();
            let len_be = u32::try_from(trimmed.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes();
            hasher.update(len_be);
            for byte in trimmed.bytes() {
                hasher.update([byte.to_ascii_lowercase()]);
            }
        }
        let digest = hasher.finalize();
        let mut out = [0_u8; 16];
        for (dest, src) in out.iter_mut().zip(digest.iter()) {
            *dest = *src;
        }
        Some(Self(out))
    }

    fn cache_mix_tag(self) -> u64 {
        let lo = self
            .0
            .first_chunk::<8>()
            .copied()
            .map_or(0, u64::from_le_bytes);
        let hi = self
            .0
            .last_chunk::<8>()
            .copied()
            .map_or(0, u64::from_le_bytes);
        lo ^ hi.rotate_left(29) ^ API_TICKET_CACHE_DOMAIN_TAG
    }
}

/// Returns `true` when `normalized_host` equals `canonical_domain` or is a subdomain `*.<canonical_domain>`.
#[must_use]
pub fn domain_scope_matches_host(canonical_domain: &str, normalized_host: &str) -> bool {
    if canonical_domain.is_empty() || normalized_host.is_empty() {
        return false;
    }
    if normalized_host.eq_ignore_ascii_case(canonical_domain) {
        return true;
    }
    if normalized_host.len() <= canonical_domain.len() {
        return false;
    }
    let split_idx = normalized_host.len() - canonical_domain.len();
    normalized_host
        .get(split_idx..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(canonical_domain))
        && normalized_host
            .as_bytes()
            .get(split_idx.wrapping_sub(1))
            .is_some_and(|&dot| dot == b'.')
}

/// Splits an incoming `X-Silkgate-Sig` wire value into `(optional_60_char_ticket, 64_hex_signature)`.
#[must_use]
pub fn split_compound_api_sig_header(raw_header: &str) -> Option<(Option<&str>, &str)> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some((ticket_part, sig_part)) = trimmed.split_once('.') else {
        return (trimmed.len() == API_SIG_HEX_LEN).then_some((None, trimmed));
    };
    if ticket_part.len() != PASS_COOKIE_B64_LEN
        || sig_part.len() != API_SIG_HEX_LEN
        || sig_part.contains('.')
    {
        return None;
    }
    Some((Some(ticket_part), sig_part))
}

/// Mints parameters for [`mint_api_sig_ticket`].
#[derive(Debug, Clone, Copy)]
pub struct MintApiTicketInput {
    /// Current server Unix timestamp in seconds.
    pub now_unix: u64,
    /// Ticket lifetime in seconds (clamped to [`API_TICKET_MAX_TTL_SECS`]).
    pub ttl_secs: u32,
    /// Authenticated 64-bit session identifier.
    pub session_id: u64,
    /// Highest visitor challenge tier satisfied by this session (`Silent` or `Checkbox`).
    pub assurance: GateLevel,
    /// Client protocol profile digest.
    pub proto_hash: ProtocolProfileHash,
    /// Cross-subdomain signing trust-scope digest.
    pub scope_hash: ApiTrustScopeHash,
}

/// Verification parameters for [`verify_api_sig_ticket`].
#[derive(Debug, Clone, Copy)]
pub struct VerifyApiTicketInput<'a> {
    /// Encoded 60-character Base64url ticket component from `X-Silkgate-Sig`.
    pub encoded_ticket: &'a str,
    /// Current server Unix timestamp in seconds.
    pub now_unix: u64,
    /// Candidate client protocol profile digest.
    pub proto_hash: ProtocolProfileHash,
    /// Cross-subdomain signing trust-scope digest for the destination host.
    pub scope_hash: ApiTrustScopeHash,
}

/// Mints a 60-character (`45-byte`) Base64url API-only session ticket bound to `proto_hash` and `scope_hash`.
#[must_use]
pub fn mint_api_sig_ticket(master: &MasterSecret, input: MintApiTicketInput) -> String {
    let mut salt = [0_u8; 16];
    rand::rng().fill_bytes(&mut salt);
    if let Some(first_byte) = salt.first_mut() {
        if input.assurance == GateLevel::Checkbox {
            *first_byte |= SALT_CHECKBOX_ASSURANCE_BIT;
        } else {
            *first_byte &= !SALT_CHECKBOX_ASSURANCE_BIT;
        }
    }

    let effective_ttl = input.ttl_secs.clamp(1, API_TICKET_MAX_TTL_SECS);
    let epoch_hour = input.now_unix / 3_600;
    let epoch_lsb = u8::try_from(epoch_hour & 0xFF).unwrap_or(0);
    let ticket_key = master.with_hourly_epoch(epoch_hour, |hourly| {
        derive_api_ticket_key(
            &hourly.cookie_epoch_key,
            &salt,
            &input.proto_hash,
            &input.scope_hash,
        )
    });

    let expires_u64 = input.now_unix.saturating_add(u64::from(effective_ttl));
    let expires_u32 = u32::try_from(expires_u64).unwrap_or(u32::MAX);

    let mut payload = [0_u8; 12];
    if let Some(expires_slot) = payload.first_chunk_mut::<4>() {
        *expires_slot = expires_u32.to_be_bytes();
    }
    if let Some(session_slot) = payload.last_chunk_mut::<8>() {
        *session_slot = input.session_id.to_be_bytes();
    }

    let cipher = Aes256Gcm::new((&*ticket_key).into());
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
    payload.zeroize();
    URL_SAFE_NO_PAD.encode(wire)
}

/// Deferred verified-ticket cache entry committed only after trailing `X-Silkgate-Sig` verification succeeds.
#[derive(Debug, Clone, Copy)]
pub struct PendingTicketCacheInsert {
    key: VerifiedTicketKey,
    decoded: (u32, u64),
}

impl PendingTicketCacheInsert {
    /// Inserts this authenticated ticket into `cache` at `now_unix`.
    pub fn commit(self, cache: &VerifiedCookieCache, now_unix: u64) {
        cache.insert_verified_ticket(self.key, self.decoded, now_unix);
    }
}

/// Verifies a 60-character cross-subdomain API ticket and returns `(session_id, assurance)`.
#[must_use]
pub fn verify_api_sig_ticket(
    master: &MasterSecret,
    input: VerifyApiTicketInput<'_>,
    ticket_cache: Option<&VerifiedCookieCache>,
) -> Option<(u64, GateLevel)> {
    let (session_id, assurance, pending) =
        verify_api_sig_ticket_staged(master, input, ticket_cache)?;
    if let (Some(cache), Some(entry)) = (ticket_cache, pending) {
        entry.commit(cache, input.now_unix);
    }
    Some((session_id, assurance))
}

/// Verifies a 60-character cross-subdomain API ticket without inserting cache misses until the caller
/// confirms the accompanying request signature succeeded.
#[must_use]
pub fn verify_api_sig_ticket_staged(
    master: &MasterSecret,
    input: VerifyApiTicketInput<'_>,
    ticket_cache: Option<&VerifiedCookieCache>,
) -> Option<(u64, GateLevel, Option<PendingTicketCacheInsert>)> {
    if input.encoded_ticket.len() != PASS_COOKIE_B64_LEN {
        return None;
    }
    let mut wire = [0_u8; PASS_COOKIE_RAW_LEN];
    if URL_SAFE_NO_PAD.decode_slice(input.encoded_ticket.as_bytes(), &mut wire)
        != Ok(PASS_COOKIE_RAW_LEN)
    {
        return None;
    }

    let (&epoch_lsb, rest) = wire.split_first()?;
    let (salt, rest) = rest.split_first_chunk::<16>()?;
    let (ciphertext, tag_slice) = rest.split_first_chunk::<12>()?;
    let tag_bytes = tag_slice.first_chunk::<16>()?;
    let mut payload = *ciphertext;

    let issued_hour = resolve_ticket_epoch_hour(input.now_unix, epoch_lsb)?;
    let (expires_at_unix, session_id, pending_cache) = if let Some(cache) = ticket_cache {
        let base_tag = master.with_hourly_epoch(issued_hour, |hourly| hourly.master_cache_tag);
        let cache_key = VerifiedTicketKey {
            master_tag: base_tag ^ input.scope_hash.cache_mix_tag(),
            wire,
            proto_hash: input.proto_hash,
        };
        if let Some((cached_exp, cached_sid)) = cache.lookup_verified_ticket(&cache_key) {
            payload.zeroize();
            (cached_exp, cached_sid, None)
        } else {
            let (decrypted_exp, decrypted_sid) = decrypt_ticket_payload(
                master,
                TicketDecryptContext {
                    issued_hour,
                    epoch_lsb,
                    salt,
                    proto_hash: &input.proto_hash,
                    scope_hash: &input.scope_hash,
                    tag_bytes,
                },
                &mut payload,
            )?;
            (
                decrypted_exp,
                decrypted_sid,
                Some(PendingTicketCacheInsert {
                    key: cache_key,
                    decoded: (decrypted_exp, decrypted_sid),
                }),
            )
        }
    } else {
        let (decrypted_exp, decrypted_sid) = decrypt_ticket_payload(
            master,
            TicketDecryptContext {
                issued_hour,
                epoch_lsb,
                salt,
                proto_hash: &input.proto_hash,
                scope_hash: &input.scope_hash,
                tag_bytes,
            },
            &mut payload,
        )?;
        (decrypted_exp, decrypted_sid, None)
    };

    if input.now_unix > u64::from(expires_at_unix) {
        return None;
    }

    let assurance = if salt
        .first()
        .is_some_and(|first_byte| (first_byte & SALT_CHECKBOX_ASSURANCE_BIT) != 0)
    {
        GateLevel::Checkbox
    } else {
        GateLevel::Silent
    };
    Some((session_id, assurance, pending_cache))
}

fn derive_api_ticket_key(
    epoch_key: &[u8; 32],
    salt: &[u8; 16],
    proto_hash: &ProtocolProfileHash,
    scope_hash: &ApiTrustScopeHash,
) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha384>::new(Some(salt), epoch_key);
    let mut info = [0_u8; 44];
    if let Some((prefix_slot, rest)) = info.split_first_chunk_mut::<12>() {
        *prefix_slot = *b"sg-apisig-t1";
        if let Some((proto_slot, scope_slot)) = rest.split_first_chunk_mut::<16>() {
            *proto_slot = *proto_hash.as_bytes();
            if let Some(scope_dest) = scope_slot.first_chunk_mut::<16>() {
                *scope_dest = scope_hash.0;
            }
        }
    }
    let mut derived_key = Zeroizing::new([0_u8; 32]);
    let _ = hkdf.expand(&info, &mut *derived_key);
    derived_key
}

#[derive(Clone, Copy)]
struct TicketDecryptContext<'a> {
    issued_hour: u64,
    epoch_lsb: u8,
    salt: &'a [u8; 16],
    proto_hash: &'a ProtocolProfileHash,
    scope_hash: &'a ApiTrustScopeHash,
    tag_bytes: &'a [u8; 16],
}

fn decrypt_ticket_payload(
    master: &MasterSecret,
    ctx: TicketDecryptContext<'_>,
    payload: &mut [u8; 12],
) -> Option<(u32, u64)> {
    let ticket_key = master.with_hourly_epoch(ctx.issued_hour, |hourly| {
        derive_api_ticket_key(
            &hourly.cookie_epoch_key,
            ctx.salt,
            ctx.proto_hash,
            ctx.scope_hash,
        )
    });
    let cipher = Aes256Gcm::new((&*ticket_key).into());
    let nonce = Nonce::from([0_u8; 12]);
    let tag = Tag::from(*ctx.tag_bytes);
    if cipher
        .decrypt_in_place_detached(&nonce, &[ctx.epoch_lsb], payload, &tag)
        .is_err()
    {
        payload.zeroize();
        return None;
    }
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

fn resolve_ticket_epoch_hour(now_unix: u64, epoch_lsb: u8) -> Option<u64> {
    let current_hour = now_unix / 3_600;
    let current_lsb = u8::try_from(current_hour & 0xFF).unwrap_or(0);
    let hour_diff = current_lsb.wrapping_sub(epoch_lsb);
    if hour_diff == 255 {
        return Some(current_hour + 1);
    }
    let max_hours = u64::from(API_TICKET_MAX_TTL_SECS / 3_600).saturating_add(1);
    let diff_u64 = u64::from(hour_diff);
    (diff_u64 <= max_hours).then(|| current_hour.saturating_sub(diff_u64))
}
