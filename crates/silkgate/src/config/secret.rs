//! `MASTER_SECRET` (`32 bytes`) loading, environment override, and `0600` atomic disk persistence.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use rand::RngCore;
use zeroize::Zeroizing;

use super::schema::ConfigError;
pub use crate::core::secret::{MASTER_SECRET_LEN, MasterSecret};
use crate::core::secret::{decode_secret_bytes, decode_secret_text, encode_hex_32};

impl MasterSecret {
    /// Loads `MASTER_SECRET` from `SILKGATE_MASTER_SECRET`, existing `path`, or generates & persists it (`0600`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if an explicit env/file secret is malformed or disk persistence fails.
    pub fn load_or_create(path: &Path) -> Result<Self, ConfigError> {
        if let Ok(env_val) = std::env::var("SILKGATE_MASTER_SECRET") {
            let env_secret = Zeroizing::new(env_val);
            let trimmed = env_secret.trim();
            if !trimmed.is_empty() {
                return Self::decode_text(trimmed);
            }
        }

        if path.exists() {
            return Self::read_existing_secret_file(path);
        }

        let generated = Self::generate();
        match generated.persist_exclusive_or_atomic_0600(path)? {
            Some(persisted) => Ok(persisted),
            None => Self::read_existing_secret_file(path),
        }
    }

    /// Decodes a 64-character hex string or 43/44-character Base64url string into 32 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::SecretEncoding`] if the input does not decode to 32 bytes.
    pub fn decode_text(encoded: &str) -> Result<Self, ConfigError> {
        decode_secret_text(encoded).map_err(ConfigError::SecretEncoding)
    }

    fn read_existing_secret_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        let raw_guard = Zeroizing::new(raw);
        decode_secret_bytes(&raw_guard).map_err(ConfigError::SecretEncoding)
    }

    fn persist_exclusive_or_atomic_0600(self, path: &Path) -> Result<Option<Self>, ConfigError> {
        let parent_dir = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent_dir).map_err(|source| ConfigError::Io {
            path: parent_dir.to_path_buf(),
            source,
        })?;

        let mut hex_line = Zeroizing::new(encode_hex_32(self.as_bytes()));
        hex_line.push('\n');

        let mut random_suffix = [0_u8; 8];
        rand::rng().fill_bytes(&mut random_suffix);
        let file_name = path
            .file_name()
            .and_then(|os| os.to_str())
            .unwrap_or("master.key");
        let staging_path = parent_dir.join(format!(
            ".{file_name}.tmp.{}.{:016x}",
            std::process::id(),
            u64::from_le_bytes(random_suffix)
        ));

        let mut staging_opts = OpenOptions::new();
        staging_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            staging_opts.mode(0o600);
        }

        let mut staging_file =
            staging_opts
                .open(&staging_path)
                .map_err(|source| ConfigError::Io {
                    path: staging_path.clone(),
                    source,
                })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(source) = staging_file.set_permissions(fs::Permissions::from_mode(0o600)) {
                drop(staging_file);
                let _ = fs::remove_file(&staging_path);
                return Err(ConfigError::Io {
                    path: staging_path,
                    source,
                });
            }
        }
        if let Err(source) = staging_file
            .write_all(hex_line.as_bytes())
            .and_then(|()| staging_file.sync_all())
        {
            drop(staging_file);
            let _ = fs::remove_file(&staging_path);
            return Err(ConfigError::Io {
                path: staging_path,
                source,
            });
        }
        drop(staging_file);

        #[cfg(unix)]
        {
            let link_result = fs::hard_link(&staging_path, path);
            let _ = fs::remove_file(&staging_path);
            match link_result {
                Ok(()) => Ok(Some(self)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
                Err(source) => Err(ConfigError::Io {
                    path: path.to_path_buf(),
                    source,
                }),
            }
        }
        #[cfg(not(unix))]
        {
            if path.exists() {
                let _ = fs::remove_file(&staging_path);
                return Ok(None);
            }
            if let Err(source) = fs::rename(&staging_path, path) {
                let _ = fs::remove_file(&staging_path);
                return Err(ConfigError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
            Ok(Some(self))
        }
    }
}
