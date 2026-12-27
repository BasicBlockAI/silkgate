//! Stateless AEAD `challenge_token` codec, scoped subnet rate limiter, and checkbox trajectory replay ring.

use std::sync::atomic::{AtomicUsize, Ordering};

use aws_lc_rs::aead::{Aad, Nonce};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use rand::RngCore;
use silkgate_proto::GateLevel;

use super::challenge::VerifiedChallengeToken;
use super::cookie::{CanonicalSubnet, ProtocolProfileHash};
use super::secret::MasterSecret;

/// Raw binary wire size of `challenge_token` (`1B epoch + 12B nonce + 25B body + 16B tag = 54B`).
const CHALLENGE_TOKEN_RAW_LEN: usize = 54;

/// Bounded capacity of per-subnet minute rate-limit buckets.
const MAX_SUBNET_RATE_BUCKETS: usize = 16_384;

/// Bounded capacity of the 64-bit checkbox trajectory anti-replay ring.
const TRAJECTORY_RING_LEN: usize = 4_096;

/// Bounded per-subnet requests-per-minute rate limiter isolated by logical scope (`verify`, `social`, `ai_coding`).
#[derive(Debug)]
pub struct SubnetRateLimiter {
    buckets: DashMap<(u8, CanonicalSubnet), (u64, u32)>,
    approx_buckets: AtomicUsize,
}

impl Default for SubnetRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl SubnetRateLimiter {
    /// Creates an empty bounded subnet rate limiter.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: DashMap::with_shard_amount(64),
            approx_buckets: AtomicUsize::new(0),
        }
    }

    /// Increments the default-scope (`0`) current minute bucket for `subnet`, returning `true` if within `rpm_limit`.
    #[must_use]
    pub fn check_and_increment(
        &self,
        subnet: CanonicalSubnet,
        now_unix: u64,
        rpm_limit: u32,
    ) -> bool {
        self.check_and_increment_scoped(0, subnet, now_unix, rpm_limit)
    }

    /// Increments the `scope`-isolated minute bucket for `subnet` so distinct bot categories never starve each other.
    #[must_use]
    pub fn check_and_increment_scoped(
        &self,
        scope: u8,
        subnet: CanonicalSubnet,
        now_unix: u64,
        rpm_limit: u32,
    ) -> bool {
        let minute = now_unix / 60;
        let key = (scope, subnet);
        if let Some(mut existing) = self.buckets.get_mut(&key) {
            if existing.0 != minute {
                *existing = (minute, 1);
                return true;
            }
            if existing.1 < rpm_limit {
                existing.1 += 1;
                return true;
            }
            return false;
        }
        if rpm_limit == 0 {
            return false;
        }

        if self.approx_buckets.load(Ordering::Relaxed) >= MAX_SUBNET_RATE_BUCKETS {
            self.buckets
                .retain(|_, &mut (bucket_min, _)| bucket_min == minute);
            let remaining = self.buckets.len();
            self.approx_buckets.store(remaining, Ordering::Relaxed);
            if remaining >= MAX_SUBNET_RATE_BUCKETS {
                return false;
            }
        }

        let mut allowed = true;
        let mut inserted_new = false;
        self.buckets
            .entry(key)
            .and_modify(|entry| {
                if entry.0 != minute {
                    *entry = (minute, 1);
                } else if entry.1 < rpm_limit {
                    entry.1 += 1;
                } else {
                    allowed = false;
                }
            })
            .or_insert_with(|| {
                inserted_new = true;
                (minute, 1)
            });
        if inserted_new {
            self.approx_buckets.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }
}

#[derive(Debug)]
pub(super) struct TrajectoryReplayRing {
    cursor: usize,
    ring: Vec<u64>,
}

impl TrajectoryReplayRing {
    pub(super) fn new() -> Self {
        Self {
            cursor: 0,
            ring: vec![0_u64; TRAJECTORY_RING_LEN],
        }
    }

    pub(super) fn contains(&self, hash: u64) -> bool {
        self.ring.contains(&hash)
    }

    pub(super) fn insert_unchecked(&mut self, hash: u64) {
        let cursor = self.cursor;
        if let Some(slot) = self.ring.get_mut(cursor) {
            *slot = hash;
        }
        self.cursor = (cursor + 1) % TRAJECTORY_RING_LEN;
    }
}

#[derive(Clone, Copy)]
pub(super) struct ChallengeSealInput {
    pub(super) epoch_hour: u64,
    pub(super) nonce: u64,
    pub(super) stream_mask_key: u64,
    pub(super) issued_at_ms: u64,
    pub(super) level: GateLevel,
    pub(super) proto_hash: ProtocolProfileHash,
}

pub(super) fn seal_challenge_token(master: &MasterSecret, input: ChallengeSealInput) -> String {
    let epoch_lsb = u8::try_from(input.epoch_hour & 0xFF).unwrap_or(0);

    let mut gcm_nonce = [0_u8; 12];
    rand::rng().fill_bytes(&mut gcm_nonce);

    let mut body = [0_u8; 25];
    let (nonce_dest, rest) = body.split_at_mut(8);
    nonce_dest.copy_from_slice(&input.nonce.to_be_bytes());
    let (mask_dest, rest) = rest.split_at_mut(8);
    mask_dest.copy_from_slice(&input.stream_mask_key.to_be_bytes());
    let (timestamp_dest, level_dest) = rest.split_at_mut(8);
    timestamp_dest.copy_from_slice(&input.issued_at_ms.to_be_bytes());
    level_dest.copy_from_slice(&[input.level as u8]);

    let mut aad = [0_u8; 17];
    let (aad_epoch, aad_protocol) = aad.split_at_mut(1);
    aad_epoch.copy_from_slice(&[epoch_lsb]);
    aad_protocol.copy_from_slice(input.proto_hash.as_bytes());

    let maybe_tag = master.with_hourly_epoch(input.epoch_hour, |hourly| {
        hourly.challenge_aead.as_ref().and_then(|cipher| {
            cipher
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(gcm_nonce),
                    Aad::from(&aad),
                    &mut body,
                )
                .ok()
        })
    });
    let Some(tag) = maybe_tag else {
        return String::new();
    };

    let mut wire = [0_u8; CHALLENGE_TOKEN_RAW_LEN];
    let (epoch_dest, rest) = wire.split_at_mut(1);
    epoch_dest.copy_from_slice(&[epoch_lsb]);
    let (gcm_nonce_dest, rest) = rest.split_at_mut(12);
    gcm_nonce_dest.copy_from_slice(&gcm_nonce);
    let (body_out, tag_out) = rest.split_at_mut(25);
    body_out.copy_from_slice(&body);
    tag_out.copy_from_slice(tag.as_ref());

    URL_SAFE_NO_PAD.encode(wire)
}

pub(super) fn open_challenge_token(
    master: &MasterSecret,
    encoded: &str,
    now_ms: u64,
    proto_hash: ProtocolProfileHash,
) -> Option<VerifiedChallengeToken> {
    let mut wire = [0_u8; CHALLENGE_TOKEN_RAW_LEN];
    if URL_SAFE_NO_PAD
        .decode_slice(encoded.as_bytes(), &mut wire)
        .ok()?
        != CHALLENGE_TOKEN_RAW_LEN
    {
        return None;
    }

    let (&epoch_lsb, rest) = wire.split_first()?;
    let (gcm_nonce, rest) = rest.split_first_chunk::<12>()?;
    let (body_chunk, tag_slice) = rest.split_first_chunk::<25>()?;
    let tag_bytes = tag_slice.first_chunk::<16>()?;
    let mut body = *body_chunk;

    let current_hour = (now_ms / 1_000) / 3_600;
    let current_lsb = u8::try_from(current_hour & 0xFF).unwrap_or(0);
    let hour_diff = current_lsb.wrapping_sub(epoch_lsb);
    let epoch_hour = match hour_diff {
        0 => current_hour,
        1 => current_hour.saturating_sub(1),
        255 => current_hour + 1,
        _ => return None,
    };

    let mut aad = [0_u8; 17];
    let (aad_epoch, aad_protocol) = aad.split_at_mut(1);
    aad_epoch.copy_from_slice(&[epoch_lsb]);
    aad_protocol.copy_from_slice(proto_hash.as_bytes());

    let opened = master.with_hourly_epoch(epoch_hour, |hourly| {
        hourly.challenge_aead.as_ref().and_then(|cipher| {
            cipher
                .open_in_place_separate_tag(
                    Nonce::assume_unique_for_key(*gcm_nonce),
                    Aad::from(&aad),
                    tag_bytes,
                    &mut body,
                )
                .ok()
                .map(|_| ())
        })
    });
    opened?;

    let (nonce_bytes, rest) = body.split_first_chunk::<8>()?;
    let (mask_bytes, rest) = rest.split_first_chunk::<8>()?;
    let (timestamp_bytes, level_bytes) = rest.split_first_chunk::<8>()?;
    let nonce = u64::from_be_bytes(*nonce_bytes);
    let stream_mask_key = u64::from_be_bytes(*mask_bytes);
    let issued_at_ms = u64::from_be_bytes(*timestamp_bytes);
    let required_level = match level_bytes.first().copied()? {
        1 => GateLevel::Silent,
        2 => GateLevel::Checkbox,
        _ => return None,
    };

    Some(VerifiedChallengeToken {
        nonce,
        stream_mask_key,
        issued_at_ms,
        required_level,
        epoch_hour,
    })
}
