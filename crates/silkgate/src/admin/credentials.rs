//! Cryptographic `sgadmin` credentials (`PBKDF2-HMAC-SHA384` salted hash), random secret sub-path
//! persistence (`0600`), cold-path file-stamp reload, and serialized brute-force login bulkheads.

use std::fmt;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use aws_lc_rs::pbkdf2;
use rand::RngCore;
use subtle::ConstantTimeEq;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::auth_guard::AdminAuthGuard;
use super::credential_file::{
    DEFAULT_PBKDF2_ITERATIONS, FileStamp, MIN_PBKDF2_ITERATIONS, SALT_LEN,
    VerifiedCredentialRecord, build_hashed_record, load_record_from_disk,
    persist_record_atomic_0600, read_file_stamp, unix_now_secs,
};
use super::session_crypto::{HASH_LEN, generate_random_entry_path, generate_random_password};
use crate::config::ConfigError;

/// Default administrator account username initialized on first boot.
pub const DEFAULT_ADMIN_USERNAME: &str = "sgadmin";

/// `HttpOnly; SameSite=Strict` cookie name carrying the stateless AEAD admin session token.
pub const ADMIN_SESSION_COOKIE_NAME: &str = "__sg_admin_sess";

/// Admin browser session lifetime (`12 hours`).
pub const ADMIN_SESSION_TTL_SECS: u64 = 12 * 3_600;

/// Background `admin.cred` disk modification polling interval (`0` hot-path `stat()` syscalls).
const CREDENTIALS_WATCH_INTERVAL: Duration = Duration::from_secs(1);

/// Initialization or reset summary returned to CLI / startup banner printers.
pub struct AdminBootstrapReport {
    /// Secret random sub-path mounted on the main proxy listener (e.g. `"/k9m2p4x8q1w5n3r64t"`).
    pub entry_path: String,
    /// Configured administrator username (`"sgadmin"`).
    pub username: String,
    /// Backing `0600` credentials hash file path on disk.
    pub credentials_file: PathBuf,
    /// One-time plaintext password (`Some` ONLY when freshly generated or reset; wiped on drop).
    pub one_time_password: Option<Zeroizing<String>>,
}

impl fmt::Debug for AdminBootstrapReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminBootstrapReport")
            .field("entry_path", &self.entry_path)
            .field("username", &self.username)
            .field("credentials_file", &self.credentials_file)
            .field(
                "one_time_password",
                &self.one_time_password.as_ref().map(|_| "[REDACTED_ONCE]"),
            )
            .finish()
    }
}

/// Outcome of verifying a `POST /api/auth/login` attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminLoginOutcome {
    /// Credentials verified; holds the newly minted `64-char` Base64url AEAD session cookie value.
    Authenticated {
        /// Stateless AEAD session cookie token bound to the current password hash.
        session_token: String,
    },
    /// Invalid username or password.
    InvalidCredentials,
    /// Client IP exceeded failed login attempts or concurrency cap and is temporarily cooling down.
    RateLimited {
        /// Seconds remaining until the next login attempt is permitted.
        retry_after_secs: u64,
    },
}

/// Outcome of an authenticated `POST /api/auth/password` self-service password rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminPasswordChangeOutcome {
    /// Password rotated atomically (`0600`) and all prior sessions revoked; holds fresh session cookie.
    Updated {
        /// Newly minted stateless AEAD session cookie bound to the new password hash.
        session_token: String,
    },
    /// Provided current password did not match the active hash.
    InvalidCurrentPassword,
    /// Candidate new password violated length bounds (`12..=128` characters).
    WeakNewPassword(&'static str),
    /// Client IP exceeded failed password verification attempts and is cooling down.
    RateLimited {
        /// Seconds remaining until the next attempt is permitted.
        retry_after_secs: u64,
    },
    /// Disk persistence of the updated `0600` credentials file failed.
    PersistenceFailed(String),
}

/// Wait-free `ArcSwap`-backed administrator credential store and brute-force protector.
pub struct AdminCredentialManager {
    pub(super) backing_path: Option<PathBuf>,
    pub(super) active: Arc<ArcSwap<VerifiedCredentialRecord>>,
    pub(super) last_stamp: Arc<Mutex<Option<FileStamp>>>,
    pub(super) mutation_lock: Arc<Mutex<()>>,
    pub(super) guard: Arc<AdminAuthGuard>,
}

impl fmt::Debug for AdminCredentialManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let current = self.active.load();
        f.debug_struct("AdminCredentialManager")
            .field("backing_path", &self.backing_path)
            .field("entry_path", &current.entry_path)
            .field("username", &current.username)
            .finish_non_exhaustive()
    }
}

impl AdminCredentialManager {
    fn from_record(
        backing_path: Option<PathBuf>,
        record: VerifiedCredentialRecord,
        stamp: Option<FileStamp>,
    ) -> Arc<Self> {
        Arc::new(Self {
            backing_path,
            active: Arc::new(ArcSwap::from_pointee(record)),
            last_stamp: Arc::new(Mutex::new(stamp)),
            mutation_lock: Arc::new(Mutex::new(())),
            guard: Arc::new(AdminAuthGuard::new()),
        })
    }

    /// Loads existing hashed credentials from `path`, or generates a random sub-path + `sgadmin`
    /// random password, persists ONLY the salted `PBKDF2-HMAC-SHA384` hash (`0600`), and returns
    /// the one-time password for terminal display.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if reading, validating, or atomically writing `path` fails.
    pub fn load_or_create(path: &Path) -> Result<(Arc<Self>, AdminBootstrapReport), ConfigError> {
        if path.exists() {
            let record = load_record_from_disk(path)?;
            let stamp = read_file_stamp(path);
            let report = AdminBootstrapReport {
                entry_path: record.entry_path.clone(),
                username: record.username.clone(),
                credentials_file: path.to_path_buf(),
                one_time_password: None,
            };
            let manager = Self::from_record(Some(path.to_path_buf()), record, stamp);
            return Ok((manager, report));
        }

        let entry_path = generate_random_entry_path();
        let password = generate_random_password();
        let record = build_hashed_record(
            entry_path.clone(),
            DEFAULT_ADMIN_USERNAME.to_owned(),
            password.as_str(),
            DEFAULT_PBKDF2_ITERATIONS,
        )?;
        persist_record_atomic_0600(path, &record)?;
        let stamp = read_file_stamp(path);

        let report = AdminBootstrapReport {
            entry_path,
            username: DEFAULT_ADMIN_USERNAME.to_owned(),
            credentials_file: path.to_path_buf(),
            one_time_password: Some(password),
        };
        let manager = Self::from_record(Some(path.to_path_buf()), record, stamp);
        Ok((manager, report))
    }

    /// Resets the administrator password (and optionally rotates the random sub-path) on disk (`0600`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if reading an existing path or persisting the updated hash fails.
    pub fn reset_on_disk(
        path: &Path,
        rotate_path: bool,
    ) -> Result<AdminBootstrapReport, ConfigError> {
        let (entry_path, username) = if !rotate_path && path.exists() {
            let existing = load_record_from_disk(path)?;
            (existing.entry_path.clone(), existing.username.clone())
        } else if path.exists() {
            let existing = load_record_from_disk(path)?;
            (generate_random_entry_path(), existing.username.clone())
        } else {
            (
                generate_random_entry_path(),
                DEFAULT_ADMIN_USERNAME.to_owned(),
            )
        };

        let password = generate_random_password();
        let record = build_hashed_record(
            entry_path.clone(),
            username.clone(),
            password.as_str(),
            DEFAULT_PBKDF2_ITERATIONS,
        )?;
        persist_record_atomic_0600(path, &record)?;

        Ok(AdminBootstrapReport {
            entry_path,
            username,
            credentials_file: path.to_path_buf(),
            one_time_password: Some(password),
        })
    }

    /// Rotates ONLY the secret random sub-path on disk while preserving the existing password hash.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `path` cannot be initialized or atomically updated.
    pub fn rotate_path_only_on_disk(path: &Path) -> Result<AdminBootstrapReport, ConfigError> {
        if !path.exists() {
            let (_mgr, report) = Self::load_or_create(path)?;
            return Ok(report);
        }
        let mut record = load_record_from_disk(path)?;
        record.entry_path = generate_random_entry_path();
        record.updated_at_unix = unix_now_secs();
        persist_record_atomic_0600(path, &record)?;
        Ok(AdminBootstrapReport {
            entry_path: record.entry_path.clone(),
            username: record.username.clone(),
            credentials_file: path.to_path_buf(),
            one_time_password: None,
        })
    }

    /// Creates an instantaneous zero-`PBKDF2` fail-closed placeholder credential store (`384-bit`
    /// random non-derivable digest) for `ProxyRuntime::new` before `.with_admin_credentials(...)`.
    #[must_use]
    pub(crate) fn unconfigured_placeholder() -> Arc<Self> {
        let entry_path = generate_random_entry_path();
        let iterations = NonZeroU32::MIN.saturating_add(MIN_PBKDF2_ITERATIONS - 1);
        let mut salt = [0_u8; SALT_LEN];
        let mut password_hash = [0_u8; HASH_LEN];
        let mut rng = rand::rng();
        rng.fill_bytes(&mut salt);
        rng.fill_bytes(&mut password_hash);
        let record = VerifiedCredentialRecord {
            entry_path,
            username: DEFAULT_ADMIN_USERNAME.to_owned(),
            iterations,
            salt,
            password_hash,
            updated_at_unix: unix_now_secs(),
        };
        Self::from_record(None, record, None)
    }

    /// Creates an in-memory ephemeral credential manager with a known one-time password for test
    /// harnesses so tests never touch `./data/admin.cred` in the repository working tree.
    #[must_use]
    pub fn in_memory_ephemeral() -> (Arc<Self>, AdminBootstrapReport) {
        let entry_path = generate_random_entry_path();
        let password = generate_random_password();
        let iterations = NonZeroU32::MIN.saturating_add(MIN_PBKDF2_ITERATIONS - 1);
        let mut salt = [0_u8; SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        let mut password_hash = [0_u8; HASH_LEN];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA384,
            iterations,
            &salt,
            password.as_bytes(),
            &mut password_hash,
        );
        let record = VerifiedCredentialRecord {
            entry_path: entry_path.clone(),
            username: DEFAULT_ADMIN_USERNAME.to_owned(),
            iterations,
            salt,
            password_hash,
            updated_at_unix: unix_now_secs(),
        };
        let report = AdminBootstrapReport {
            entry_path,
            username: DEFAULT_ADMIN_USERNAME.to_owned(),
            credentials_file: PathBuf::new(),
            one_time_password: Some(password),
        };
        let manager = Self::from_record(None, record, None);
        (manager, report)
    }

    /// Wait-free hot-path prefix check against the active secret random sub-path (`0` disk `stat`,
    /// `0` mutexes, and `0` heap allocations on normal visitor traffic).
    #[must_use]
    pub(crate) fn match_active_subpath<'a>(
        &self,
        path: &'a str,
    ) -> Option<(String, Option<&'a str>)> {
        let active = self.active.load();
        let entry = active.entry_path.as_str();
        if path == entry {
            return Some((entry.to_owned(), None));
        }
        let sub_tail = path.strip_prefix(entry)?;
        if !sub_tail.starts_with('/') {
            return None;
        }
        Some((entry.to_owned(), Some(sub_tail)))
    }

    /// Spawns a `1 s` cold-path file-stamp watcher when `creds` is disk-backed so CLI sub-path
    /// rotations (`silkgate admin rotate-path`) propagate automatically without hot-path `stat()` syscalls.
    #[must_use]
    pub fn spawn_credentials_watch_loop(
        creds: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            if creds.backing_path.is_none() {
                return;
            }
            let mut ticker = tokio::time::interval(CREDENTIALS_WATCH_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;

            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    _ = ticker.tick() => {
                        let creds_ref = Arc::clone(&creds);
                        let _ = tokio::task::spawn_blocking(move || {
                            creds_ref.reload_if_modified();
                        })
                        .await;
                    }
                }
            }
        })
    }

    /// Returns the active secret sub-path (always normalized with leading `/` and no trailing `/`).
    #[must_use]
    pub fn entry_path(&self) -> String {
        self.reload_if_modified();
        self.active.load().entry_path.clone()
    }

    /// Returns the active administrator username (`"sgadmin"`).
    #[must_use]
    pub fn username(&self) -> String {
        self.active.load().username.clone()
    }

    /// Forces a reload from `backing_path` if disk-backed (invoked on `SIGHUP`), serialized
    /// against online password rotations so a concurrent reload cannot overwrite a newly persisted hash.
    pub fn reload_from_disk(&self) {
        let Some(path) = self.backing_path.as_deref() else {
            return;
        };
        let _serial = self
            .mutation_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let stamp_before = read_file_stamp(path);
        if let Ok(fresh) = load_record_from_disk(path) {
            let stamp_after = read_file_stamp(path);
            let previous_hash = self.active.load().password_hash;
            let password_changed = previous_hash.ct_eq(&fresh.password_hash).unwrap_u8() == 0;
            self.active.store(Arc::new(fresh));
            if stamp_before == stamp_after
                && let Ok(mut guard) = self.last_stamp.lock()
            {
                *guard = stamp_after;
            }
            if password_changed {
                self.guard.reset_after_password_rotation();
            }
        }
    }

    pub(super) fn reload_if_modified(&self) {
        let Some(path) = self.backing_path.as_deref() else {
            return;
        };
        let current_stamp = read_file_stamp(path);
        let changed = self
            .last_stamp
            .lock()
            .is_ok_and(|guard| *guard != current_stamp);
        if changed {
            self.reload_from_disk();
        }
    }
}
