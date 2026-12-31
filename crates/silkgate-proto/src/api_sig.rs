//! `#![no_std]` 32-byte per-request `X-Silkgate-Sig` Encrypt-then-MAC codec (`SipHash-2-4-128` + polymorphic VM mix).
//!
//! All operations use pure constant-time 64-bit ARX (`wrapping_add`, `rotate_left`, `^`) with zero division,
//! zero secret-indexed table lookups, and zero secret-dependent branches.

use super::vm::{apply_stream_mask, splitmix64_next};

/// Raw binary length of `X-Silkgate-Sig` (`16B masked claims + 16B SipHash-2-4-128 tag`).
pub const API_SIG_RAW_LEN: usize = 32;

/// Hex-encoded string length of `X-Silkgate-Sig` (`64` lowercase ASCII hex digits).
pub const API_SIG_HEX_LEN: usize = 64;

/// Maximum human idle value representable in the 15-bit `idle_and_env` wire field (`32,767s` ~ `9.1h`).
pub const MAX_API_SIG_IDLE_SECS: u16 = 0x7FFF;

const API_SIG_WIRE_VERSION: u8 = 0x01;

/// Per-request dynamic API signature claims sealed inside `X-Silkgate-Sig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiSigClaims {
    /// Low 8 bits of the hourly epoch (`(unix_secs / 3600) & 0xFF`).
    pub epoch_lsb: u8,
    /// `true` if WASM observed a `navigator.webdriver` automation anomaly during signing.
    pub webdriver_flagged: bool,
    /// Seconds elapsed since the last physical pointer/keyboard/touch/wheel interaction in the tab.
    pub human_idle_secs: u16,
    /// Client Unix timestamp in seconds when the API call was signed.
    pub timestamp_unix: u32,
    /// Random non-zero 32-bit browser tab identifier scoping [`super::ReplayWindow`].
    pub tab_id: u32,
    /// Monotonically increasing per-tab packet sequence number (`>= 1`).
    pub seq: u32,
}

/// Session-and-TLS-bound 128-bit key schedule plus hourly polymorphic VM words for `X-Silkgate-Sig`.
#[derive(Debug, Clone, Copy)]
pub struct ApiSigKeySchedule {
    /// First 64-bit `HKDF-SHA384` session key lane.
    pub key_k0: u64,
    /// Second 64-bit `HKDF-SHA384` session key lane.
    pub key_k1: u64,
    /// Little-endian 64-bit word of the installation's hourly permuted `opcode_map`.
    pub opcode_map_le: u64,
    /// Lower 64-bit word of the installation's hourly polymorphic micro-VM program.
    pub program_lo_le: u64,
    /// Upper 64-bit word of the installation's hourly polymorphic micro-VM program.
    pub program_hi_le: u64,
}

/// Computes canonical 64-bit `FNV-1a` over `UPPERCASE(method) + " " + path + ("?" + query)`
/// when no host is supplied.
#[must_use]
pub fn compute_request_target_hash(method: &str, path: &str, query: Option<&str>) -> u64 {
    compute_request_target_hash_with_host(method, None, path, query)
}

fn canonicalize_host_slice(raw_host: &str) -> &str {
    let trimmed = raw_host.trim();
    let without_port = if let Some(after_open) = trimmed.strip_prefix('[') {
        match after_open.find(']') {
            Some(close_idx) => after_open.get(..close_idx).unwrap_or(after_open),
            None => after_open,
        }
    } else if let Some((host_part, port_part)) = trimmed.rsplit_once(':') {
        if !host_part.contains(':')
            && !port_part.is_empty()
            && port_part.bytes().all(|b| b.is_ascii_digit())
        {
            host_part
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    without_port.trim_end_matches('.')
}

/// Computes canonical 64-bit `FNV-1a` over `UPPERCASE(method) + " " + lowercase_host + path + ("?" + query)`,
/// binding per-request signatures to the destination domain across multi-subdomain deployments.
#[must_use]
pub fn compute_request_target_hash_with_host(
    method: &str,
    host: Option<&str>,
    path: &str,
    query: Option<&str>,
) -> u64 {
    const FNV_OFFSET: u64 = 0xCBF2_9CE4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01B3;

    let mut hash = FNV_OFFSET;
    for byte in method.bytes() {
        let upper = byte.to_ascii_uppercase();
        hash ^= u64::from(upper);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash ^= u64::from(b' ');
    hash = hash.wrapping_mul(FNV_PRIME);
    if let Some(raw_host) = host {
        for byte in canonicalize_host_slice(raw_host).bytes() {
            let lower = byte.to_ascii_lowercase();
            hash ^= u64::from(lower);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    for byte in path.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    if let Some(raw_query) = query
        && !raw_query.is_empty()
    {
        hash ^= u64::from(b'?');
        hash = hash.wrapping_mul(FNV_PRIME);
        for byte in raw_query.bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    }
    hash
}

#[inline(never)]
fn sip_rounds(state: &mut [u64; 4], count: usize) {
    let [mut v0, mut v1, mut v2, mut v3] = *state;
    let mut round = 0;
    while round < count {
        v0 = v0.wrapping_add(v1);
        v1 = v1.rotate_left(13) ^ v0;
        v0 = v0.rotate_left(32);
        v2 = v2.wrapping_add(v3);
        v3 = v3.rotate_left(16) ^ v2;
        v0 = v0.wrapping_add(v3);
        v3 = v3.rotate_left(21) ^ v0;
        v2 = v2.wrapping_add(v1);
        v1 = v1.rotate_left(17) ^ v2;
        v2 = v2.rotate_left(32);
        round += 1;
    }
    *state = [v0, v1, v2, v3];
}

#[must_use]
fn derive_effective_lanes(schedule: ApiSigKeySchedule) -> (u64, u64) {
    let mut state = [
        schedule.opcode_map_le ^ 0x5347_4150_4953_4947,
        schedule.program_lo_le,
        schedule.program_hi_le,
        0x736F_6D65_7073_6575,
    ];
    sip_rounds(&mut state, 2);
    (
        schedule.key_k0 ^ state[0] ^ state[2],
        schedule.key_k1 ^ state[1] ^ state[3],
    )
}

/// Computes a 128-bit `SipHash-2-4-128` authentication tag over `(ciphertext_header_16, target_hash)`.
#[must_use]
pub fn compute_api_sig_tag_128(
    schedule: ApiSigKeySchedule,
    ciphertext_header: &[u8; 16],
    target_hash: u64,
) -> [u8; 16] {
    let (k0, k1) = derive_effective_lanes(schedule);
    let word0 = ciphertext_header
        .first_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);
    let word1 = ciphertext_header
        .last_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);

    let mut state = [
        k0 ^ 0x736F_6D65_7073_6575,
        k1 ^ 0x646F_7261_6E64_6F6D ^ 0xEE,
        k0 ^ 0x6C79_6765_6E65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];

    for msg_word in [word0, word1, target_hash, 24_u64 << 56] {
        state[3] ^= msg_word;
        sip_rounds(&mut state, 2);
        state[0] ^= msg_word;
    }

    state[2] ^= 0xEE;
    sip_rounds(&mut state, 4);
    let tag_lo = state[0] ^ state[1] ^ state[2] ^ state[3];

    state[1] ^= 0xDD;
    sip_rounds(&mut state, 4);
    let tag_hi = state[0] ^ state[1] ^ state[2] ^ state[3];

    let mut tag = [0_u8; 16];
    for (slot, word) in tag.as_chunks_mut::<8>().0.iter_mut().zip([tag_lo, tag_hi]) {
        *slot = word.to_le_bytes();
    }
    tag
}

/// Encrypts `claims` and appends its 128-bit `Encrypt-then-MAC` tag (`32 bytes` total).
#[must_use]
pub fn seal_api_request_sig(
    schedule: ApiSigKeySchedule,
    claims: ApiSigClaims,
    target_hash: u64,
) -> [u8; API_SIG_RAW_LEN] {
    let clamped_idle = claims.human_idle_secs.min(MAX_API_SIG_IDLE_SECS);
    let webdriver_bit = u16::from(claims.webdriver_flagged) << 15;
    let idle_and_env = webdriver_bit | clamped_idle;
    let [idle_lo, idle_hi] = idle_and_env.to_le_bytes();

    let header_words = [
        [claims.epoch_lsb, API_SIG_WIRE_VERSION, idle_lo, idle_hi],
        claims.timestamp_unix.to_le_bytes(),
        claims.tab_id.to_le_bytes(),
        claims.seq.to_le_bytes(),
    ];
    let mut header = [0_u8; 16];
    for (slot, word) in header.as_chunks_mut::<4>().0.iter_mut().zip(header_words) {
        *slot = word;
    }

    apply_header_mask(schedule, claims.epoch_lsb, &mut header);
    let tag = compute_api_sig_tag_128(schedule, &header, target_hash);

    let mut wire = [0_u8; API_SIG_RAW_LEN];
    for (slot, block) in wire.as_chunks_mut::<16>().0.iter_mut().zip([header, tag]) {
        *slot = block;
    }
    wire
}

/// Decrypts the 16-byte claims header AFTER the caller has verified `compute_api_sig_tag_128` in constant time.
#[must_use]
pub fn decrypt_verified_api_sig_header(
    schedule: ApiSigKeySchedule,
    mut header: [u8; 16],
) -> Option<ApiSigClaims> {
    let epoch_lsb = header.first().copied().unwrap_or(0);
    apply_header_mask(schedule, epoch_lsb, &mut header);

    let &[_, version, idle_lo, idle_hi] = header.first_chunk::<4>()?;
    if version != API_SIG_WIRE_VERSION {
        return None;
    }
    let idle_and_env = u16::from_le_bytes([idle_lo, idle_hi]);
    let timestamp_unix = header
        .get(4..8)
        .and_then(|slice| slice.first_chunk::<4>().copied())
        .map_or(0, u32::from_le_bytes);
    let tab_id = header
        .get(8..12)
        .and_then(|slice| slice.first_chunk::<4>().copied())
        .map_or(0, u32::from_le_bytes);
    let seq = header
        .get(12..16)
        .and_then(|slice| slice.first_chunk::<4>().copied())
        .map_or(0, u32::from_le_bytes);

    Some(ApiSigClaims {
        epoch_lsb,
        webdriver_flagged: (idle_and_env & 0x8000) != 0,
        human_idle_secs: idle_and_env & MAX_API_SIG_IDLE_SECS,
        timestamp_unix,
        tab_id,
        seq,
    })
}

fn apply_header_mask(schedule: ApiSigKeySchedule, epoch_lsb: u8, header: &mut [u8; 16]) {
    let (k0, k1) = derive_effective_lanes(schedule);
    let mask_seed = splitmix64_next(k0 ^ k1.rotate_left(19) ^ u64::from(epoch_lsb)).1;
    if let Some((_, tail)) = header.split_first_mut() {
        apply_stream_mask(tail, mask_seed);
    }
}
