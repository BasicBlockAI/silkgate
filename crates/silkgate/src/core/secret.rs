//! Pure 32-byte `MASTER_SECRET` key wrapper, constant-time equality, zeroization, and text codecs.

use std::fmt;
use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use rand::RngCore;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::epoch_cache::{HourlyEpochCache, HourlyEpochDerived};

/// Length in bytes of the gateway symmetric root secret (`256 bits`).
pub const MASTER_SECRET_LEN: usize = 32;

/// Redacted, non-`Copy`, zeroize-on-drop 32-byte symmetric root key powering hourly `HKDF-SHA384` derivation.
pub struct MasterSecret {
    bytes: [u8; MASTER_SECRET_LEN],
    epoch_cache: OnceLock<HourlyEpochCache>,
}

impl PartialEq for MasterSecret {
    fn eq(&self, other: &Self) -> bool {
        self.bytes.ct_eq(&other.bytes).unwrap_u8() == 1
    }
}

impl Eq for MasterSecret {}

impl Zeroize for MasterSecret {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        let _ = self.epoch_cache.take();
    }
}

impl Drop for MasterSecret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSecret([REDACTED; 32])")
    }
}

impl MasterSecret {
    /// Wraps raw 32-byte key material.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MASTER_SECRET_LEN]) -> Self {
        Self {
            bytes,
            epoch_cache: OnceLock::new(),
        }
    }

    /// Generates a fresh 32-byte secret from the OS CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut buf = [0_u8; MASTER_SECRET_LEN];
        rand::rng().fill_bytes(&mut buf);
        Self::from_bytes(buf)
    }

    /// Borrows the raw 32-byte secret key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MASTER_SECRET_LEN] {
        &self.bytes
    }

    /// Borrows the wait-free cached hourly key & micro-VM state for `epoch_hour` with zero refcount writes.
    pub(crate) fn with_hourly_epoch<R>(
        &self,
        epoch_hour: u64,
        f: impl FnOnce(&HourlyEpochDerived) -> R,
    ) -> R {
        self.epoch_cache
            .get_or_init(HourlyEpochCache::new)
            .with_epoch(&self.bytes, epoch_hour, f)
    }
}

pub(crate) fn decode_secret_text(encoded: &str) -> Result<MasterSecret, String> {
    let trimmed = encoded.trim();
    if trimmed.len() == MASTER_SECRET_LEN * 2 {
        return decode_hex_32(trimmed).map(MasterSecret::from_bytes);
    }

    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(trimmed)
            .or_else(|_| URL_SAFE.decode(trimmed))
            .map_err(|_| "expected 64 hex characters or 32-byte Base64url string".to_owned())?,
    );
    let arr = <[u8; MASTER_SECRET_LEN]>::try_from(decoded.as_slice())
        .map_err(|_| "decoded Base64url secret was not 32 bytes".to_owned())?;
    Ok(MasterSecret::from_bytes(arr))
}

pub(crate) fn decode_secret_bytes(raw: &[u8]) -> Result<MasterSecret, String> {
    if let Ok(exact) = <[u8; MASTER_SECRET_LEN]>::try_from(raw) {
        return Ok(MasterSecret::from_bytes(exact));
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        format!(
            "secret file must contain 32 raw bytes or UTF-8 hex/Base64url (got {} bytes)",
            raw.len()
        )
    })?;
    decode_secret_text(text)
}

pub(crate) fn encode_hex_32(bytes: &[u8; MASTER_SECRET_LEN]) -> String {
    const LUT: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(MASTER_SECRET_LEN * 2);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        out.push(LUT.get(hi).copied().unwrap_or('0'));
        out.push(LUT.get(lo).copied().unwrap_or('0'));
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; MASTER_SECRET_LEN], String> {
    let mut out = [0_u8; MASTER_SECRET_LEN];
    let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() || pairs.len() != MASTER_SECRET_LEN {
        return Err("expected 64 hex characters".to_owned());
    }
    for (slot, &[hi_ch, lo_ch]) in out.iter_mut().zip(pairs) {
        let hi = hex_nibble(hi_ch)?;
        let lo = hex_nibble(lo_ch)?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(ch: u8) -> Result<u8, String> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        _ => Err("expected 64 hex characters".to_owned()),
    }
}
