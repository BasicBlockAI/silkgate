//! Crash-safe atomic file writer enforcing explicit Unix permissions, symlink-safe `create_new`
//! unique temporary siblings, `fsync`, and automatic cleanup on partial write failures.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_FILE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

/// Permission policy enforced when atomically replacing a file on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AtomicFileMode {
    /// Unconditionally enforce owner-only `0600` (`rw-------`), used for `admin.cred`,
    /// `master.key`, and `telemetry.json`.
    Strict0600,
    /// Preserve existing file permissions (keeping group readability such as `0640` for `systemd`),
    /// defaulting new files to `0600` and stripping world permissions (`o-rwx`, `mode & 0o770`)
    /// whenever `contains_secrets` is `true`.
    ConfigFile { contains_secrets: bool },
    /// Publicly readable non-secret data files (`.mmdb`, remote CIDR feed cache): preserve existing
    /// permissions or default to `0644`.
    PublicData,
}

/// Atomically writes `payload` into `destination` via a unique sibling `.tmp.<pid>.<seq>` file
/// created with `O_CREAT | O_EXCL`, explicit permission bits, and `sync_all()` before `rename`.
pub(crate) fn write_atomic_with_mode(
    destination: &Path,
    payload: &[u8],
    mode_policy: AtomicFileMode,
) -> io::Result<()> {
    if let Some(parent) = destination.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let target_mode = resolve_target_unix_mode(destination, mode_policy);
    let sequence = TEMP_FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let base_name = destination
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("silkgate.data");
    let temp_name = format!(".{base_name}.tmp.{}.{sequence}", std::process::id());
    let temp_path = destination.with_file_name(temp_name);

    let write_outcome = (|| -> io::Result<()> {
        let mut open_options = OpenOptions::new();
        open_options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_options.mode(target_mode);
        }
        let mut file = open_options.open(&temp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(target_mode))?;
        }
        file.write_all(payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp_path, destination)?;
        Ok(())
    })();

    if write_outcome.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_outcome
}

#[cfg(unix)]
fn resolve_target_unix_mode(destination: &Path, policy: AtomicFileMode) -> u32 {
    use std::os::unix::fs::PermissionsExt;

    let existing_mode = fs::metadata(destination)
        .ok()
        .map(|meta| meta.permissions().mode() & 0o777);

    match policy {
        AtomicFileMode::Strict0600 => 0o600,
        AtomicFileMode::ConfigFile { contains_secrets } => match existing_mode {
            Some(mode) if contains_secrets => mode & 0o770,
            Some(mode) => mode,
            None => 0o600,
        },
        AtomicFileMode::PublicData => existing_mode.unwrap_or(0o644),
    }
}

#[cfg(not(unix))]
const fn resolve_target_unix_mode(_destination: &Path, _policy: AtomicFileMode) -> u32 {
    0o600
}
