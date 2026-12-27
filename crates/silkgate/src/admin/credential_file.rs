//! `0600`-permissioned `admin.cred` disk serialization, `PBKDF2-HMAC-SHA384` salted hashing,
//! zeroized memory records, and file-modification stamping.

use std::fmt;
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::pbkdf2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use super::session_crypto::{HASH_LEN, decode_hex_fixed, encode_hex, validate_entry_path};
use crate::config::ConfigError;
use crate::config::atomic_fs::{AtomicFileMode, write_atomic_with_mode};

pub(super) const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;
pub(super) const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
pub(super) const SALT_LEN: usize = 32;

#[derive(Clone, Serialize, Deserialize)]
struct PersistedCredentialFile {
    version: u8,
    entry_path: String,
    username: String,
    algorithm: String,
    iterations: u32,
    salt_hex: String,
    password_hash_hex: String,
    updated_at_unix: u64,
}

impl Drop for PersistedCredentialFile {
    fn drop(&mut self) {
        self.salt_hex.zeroize();
        self.password_hash_hex.zeroize();
    }
}

#[derive(Clone)]
pub(super) struct VerifiedCredentialRecord {
    pub(super) entry_path: String,
    pub(super) username: String,
    pub(super) iterations: NonZeroU32,
    pub(super) salt: [u8; SALT_LEN],
    pub(super) password_hash: [u8; HASH_LEN],
    pub(super) updated_at_unix: u64,
}

impl Drop for VerifiedCredentialRecord {
    fn drop(&mut self) {
        self.salt.zeroize();
        self.password_hash.zeroize();
    }
}

impl fmt::Debug for VerifiedCredentialRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedCredentialRecord")
            .field("entry_path", &self.entry_path)
            .field("username", &self.username)
            .field("iterations", &self.iterations)
            .field("password_hash", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

pub(super) fn build_hashed_record(
    entry_path: String,
    username: String,
    plaintext_password: &str,
    iterations_raw: u32,
) -> Result<VerifiedCredentialRecord, ConfigError> {
    validate_entry_path(&entry_path)?;
    let Some(iterations) =
        NonZeroU32::new(iterations_raw).filter(|val| val.get() >= MIN_PBKDF2_ITERATIONS)
    else {
        return Err(ConfigError::Validation(
            "admin PBKDF2 iterations must be at least 100000".to_owned(),
        ));
    };
    let mut salt = [0_u8; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    let mut password_hash = [0_u8; HASH_LEN];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA384,
        iterations,
        &salt,
        plaintext_password.as_bytes(),
        &mut password_hash,
    );
    Ok(VerifiedCredentialRecord {
        entry_path,
        username,
        iterations,
        salt,
        password_hash,
        updated_at_unix: unix_now_secs(),
    })
}

pub(super) fn load_record_from_disk(path: &Path) -> Result<VerifiedCredentialRecord, ConfigError> {
    let raw = Zeroizing::new(fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?);
    let mut parsed: PersistedCredentialFile = serde_json::from_str(&raw).map_err(|err| {
        ConfigError::Validation(format!(
            "corrupted admin credentials file `{}`: {err}",
            path.display()
        ))
    })?;
    if parsed.version != 1 || parsed.algorithm != "pbkdf2-hmac-sha384" {
        return Err(ConfigError::Validation(format!(
            "unsupported admin credentials format in `{}`",
            path.display()
        )));
    }
    validate_entry_path(&parsed.entry_path)?;
    let username = parsed.username.trim().to_owned();
    if username.is_empty() || username.len() > 64 {
        return Err(ConfigError::Validation(
            "admin username in credentials file must be 1..=64 characters".to_owned(),
        ));
    }
    let Some(iterations) =
        NonZeroU32::new(parsed.iterations).filter(|val| val.get() >= MIN_PBKDF2_ITERATIONS)
    else {
        return Err(ConfigError::Validation(
            "admin credentials iterations below minimum threshold".to_owned(),
        ));
    };
    let salt = decode_hex_fixed::<SALT_LEN>(&parsed.salt_hex)?;
    let password_hash = decode_hex_fixed::<HASH_LEN>(&parsed.password_hash_hex)?;

    Ok(VerifiedCredentialRecord {
        entry_path: std::mem::take(&mut parsed.entry_path),
        username,
        iterations,
        salt,
        password_hash,
        updated_at_unix: parsed.updated_at_unix,
    })
}

pub(super) fn persist_record_atomic_0600(
    path: &Path,
    record: &VerifiedCredentialRecord,
) -> Result<(), ConfigError> {
    let serialized = PersistedCredentialFile {
        version: 1,
        entry_path: record.entry_path.clone(),
        username: record.username.clone(),
        algorithm: "pbkdf2-hmac-sha384".to_owned(),
        iterations: record.iterations.get(),
        salt_hex: encode_hex(&record.salt),
        password_hash_hex: encode_hex(&record.password_hash),
        updated_at_unix: record.updated_at_unix,
    };
    let mut json_bytes = Zeroizing::new(serde_json::to_vec_pretty(&serialized).map_err(|err| {
        ConfigError::Validation(format!("failed to serialize credentials: {err}"))
    })?);
    json_bytes.push(b'\n');

    write_atomic_with_mode(path, &json_bytes, AtomicFileMode::Strict0600).map_err(|source| {
        ConfigError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

pub(super) fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

pub(super) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs())
}
