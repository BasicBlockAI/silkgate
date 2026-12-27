//! Stateless AEAD admin session cookie cryptography (`HKDF-SHA384 + AES-256-GCM`), CSPRNG
//! random sub-path / password generators, and fixed-size hex codecs.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha384;
use zeroize::{Zeroize, Zeroizing};

use super::credentials::ADMIN_SESSION_TTL_SECS;
use crate::config::{ConfigError, MasterSecret};

pub(super) const HASH_LEN: usize = 48;
const SESSION_SALT_LEN: usize = 16;
const SESSION_PLAINTEXT_LEN: usize = 16;
const SESSION_TAG_LEN: usize = 16;
const SESSION_WIRE_LEN: usize = SESSION_SALT_LEN + SESSION_PLAINTEXT_LEN + SESSION_TAG_LEN;

const RANDOM_PATH_LEN: usize = 18;
const RANDOM_PASSWORD_LEN: usize = 20;
const MAX_CLOCK_SKEW_SECS: u64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VerifiedAdminSession {
    pub(super) session_salt: [u8; SESSION_SALT_LEN],
    pub(super) issued_at_unix: u64,
    pub(super) expires_at_unix: u64,
}

pub(super) fn mint_admin_session_token(
    master: &MasterSecret,
    password_hash: &[u8; HASH_LEN],
    now_unix: u64,
) -> String {
    mint_admin_session_token_with_ttl(master, password_hash, now_unix, ADMIN_SESSION_TTL_SECS)
}

pub(super) fn mint_admin_session_token_with_ttl(
    master: &MasterSecret,
    password_hash: &[u8; HASH_LEN],
    now_unix: u64,
    ttl_secs: u64,
) -> String {
    let mut session_salt = [0_u8; SESSION_SALT_LEN];
    rand::rng().fill_bytes(&mut session_salt);

    let key = derive_admin_session_key(master, &session_salt, password_hash);
    let cipher = Aes256Gcm::new((&*key).into());

    let bounded_ttl = ttl_secs.min(ADMIN_SESSION_TTL_SECS);
    let expires_at = now_unix.saturating_add(bounded_ttl);
    let mut payload = [0_u8; SESSION_PLAINTEXT_LEN];
    let (exp_slot, issued_slot) = payload.split_at_mut(8);
    exp_slot.copy_from_slice(&expires_at.to_le_bytes());
    issued_slot.copy_from_slice(&now_unix.to_le_bytes());

    let nonce = Nonce::from([0_u8; 12]);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, b"sg-admin-sess-v1", &mut payload)
        .unwrap_or_default();

    let mut wire = [0_u8; SESSION_WIRE_LEN];
    let (salt_out, rest) = wire.split_at_mut(SESSION_SALT_LEN);
    let (ct_out, tag_out) = rest.split_at_mut(SESSION_PLAINTEXT_LEN);
    salt_out.copy_from_slice(&session_salt);
    ct_out.copy_from_slice(&payload);
    tag_out.copy_from_slice(tag.as_slice());

    URL_SAFE_NO_PAD.encode(wire)
}

pub(super) fn verify_admin_session_token(
    master: &MasterSecret,
    password_hash: &[u8; HASH_LEN],
    raw_token: &str,
    now_unix: u64,
) -> Option<VerifiedAdminSession> {
    let trimmed = raw_token.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(trimmed) else {
        return None;
    };
    let Ok(wire) = <[u8; SESSION_WIRE_LEN]>::try_from(decoded.as_slice()) else {
        return None;
    };
    let (session_salt_slice, rest) = wire.split_at(SESSION_SALT_LEN);
    let (ciphertext_slice, tag_slice) = rest.split_at(SESSION_PLAINTEXT_LEN);

    let Ok(session_salt) = <[u8; SESSION_SALT_LEN]>::try_from(session_salt_slice) else {
        return None;
    };
    let mut buffer = [0_u8; SESSION_PLAINTEXT_LEN];
    buffer.copy_from_slice(ciphertext_slice);
    let tag = Tag::clone_from_slice(tag_slice);

    let key = derive_admin_session_key(master, &session_salt, password_hash);
    let cipher = Aes256Gcm::new((&*key).into());
    let nonce = Nonce::from([0_u8; 12]);
    if cipher
        .decrypt_in_place_detached(&nonce, b"sg-admin-sess-v1", &mut buffer, &tag)
        .is_err()
    {
        buffer.zeroize();
        return None;
    }

    let (exp_bytes, issued_bytes) = buffer.split_at(8);
    let expires_at = exp_bytes
        .first_chunk::<8>()
        .copied()
        .map_or(0, u64::from_le_bytes);
    let issued_at = issued_bytes
        .first_chunk::<8>()
        .copied()
        .map_or(u64::MAX, u64::from_le_bytes);
    buffer.zeroize();

    let max_issued_at = now_unix.saturating_add(MAX_CLOCK_SKEW_SECS);
    let max_expires_at = issued_at.saturating_add(ADMIN_SESSION_TTL_SECS);
    if issued_at > max_issued_at
        || expires_at < issued_at
        || expires_at > max_expires_at
        || now_unix > expires_at
    {
        return None;
    }

    Some(VerifiedAdminSession {
        session_salt,
        issued_at_unix: issued_at,
        expires_at_unix: expires_at,
    })
}

fn derive_admin_session_key(
    master: &MasterSecret,
    session_salt: &[u8; SESSION_SALT_LEN],
    password_hash: &[u8; HASH_LEN],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha384>::new(Some(session_salt), master.as_bytes());
    let mut info = Zeroizing::new([0_u8; 16 + HASH_LEN]);
    let (prefix_slot, hash_slot) = info.split_at_mut(16);
    prefix_slot.copy_from_slice(b"sg-admin-sess-v1");
    hash_slot.copy_from_slice(password_hash);

    let mut derived = Zeroizing::new([0_u8; 32]);
    let _ = hk.expand(&*info, &mut *derived);
    derived
}

fn uniform_index(limit: u8) -> usize {
    let zone = u8::MAX - (u8::MAX % limit);
    let mut buf = Zeroizing::new([0_u8; 1]);
    loop {
        rand::rng().fill_bytes(&mut *buf);
        let [candidate] = *buf;
        if candidate < zone {
            return usize::from(candidate % limit);
        }
    }
}

pub(super) fn generate_random_entry_path() -> String {
    const LETTERS: &[u8; 26] = b"abcdefghijklmnopqrstuvwxyz";
    const ALNUM: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";

    let mut slug = String::with_capacity(1 + RANDOM_PATH_LEN);
    slug.push('/');
    for idx in 0..RANDOM_PATH_LEN {
        let ch = if idx == 0 {
            LETTERS.get(uniform_index(26)).copied().unwrap_or(b's')
        } else if idx == 1 {
            b'0' + u8::try_from(uniform_index(10)).unwrap_or(0)
        } else {
            ALNUM.get(uniform_index(36)).copied().unwrap_or(b'0')
        };
        slug.push(char::from(ch));
    }
    slug
}

pub(super) fn generate_random_password() -> Zeroizing<String> {
    const ALPHABET: &[u8; 57] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut out = Zeroizing::new(String::with_capacity(RANDOM_PASSWORD_LEN));
    for _ in 0..RANDOM_PASSWORD_LEN {
        let ch = ALPHABET.get(uniform_index(57)).copied().unwrap_or(b'K');
        out.push(char::from(ch));
    }
    out
}

pub(super) fn validate_entry_path(entry_path: &str) -> Result<(), ConfigError> {
    let Some(slug) = entry_path.strip_prefix('/') else {
        return Err(ConfigError::Validation(
            "admin entry_path must start with `/`".to_owned(),
        ));
    };
    if !(8..=64).contains(&slug.len())
        || slug.contains('/')
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ConfigError::Validation(format!(
            "admin entry_path `{entry_path}` must be a single 8..=64 char lowercase slug"
        )));
    }
    if slug.starts_with("__silkgate") {
        return Err(ConfigError::Validation(
            "admin entry_path must not collide with `/__silkgate`".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], ConfigError> {
    let mut out = [0_u8; N];
    let (pairs, remainder) = hex.trim().as_bytes().as_chunks::<2>();
    if !remainder.is_empty() || pairs.len() != N {
        return Err(ConfigError::SecretEncoding(format!(
            "expected {} hex characters",
            N * 2
        )));
    }
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
    }
    Ok(out)
}

const fn hex_nibble(ch: u8) -> Result<u8, ConfigError> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        _ => Err(ConfigError::SecretEncoding(String::new())),
    }
}

pub(super) fn encode_hex(bytes: &[u8]) -> String {
    const LUT: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(LUT.get(usize::from(byte >> 4)).copied().unwrap_or('0'));
        out.push(LUT.get(usize::from(byte & 0x0F)).copied().unwrap_or('0'));
    }
    out
}
