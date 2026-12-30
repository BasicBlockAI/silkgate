//! Multi-file `0600` size-capped log rotator, background `.jsonl.gz` compressor, and external
//! `logrotate` (`SIGHUP` / inode replacement) reopen support.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use flate2::Compression;
use flate2::write::GzEncoder;

/// Interval between passive `stat()` inode checks detecting external `logrotate` moves without `SIGHUP`.
const INODE_CHECK_INTERVAL: Duration = Duration::from_secs(2);

/// Maximum queued background `.gz` archive compression jobs.
const COMPRESS_QUEUE_CAPACITY: usize = 8;

/// File sink parameters snapshot attached to an active micro-batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileRotationSpec {
    pub(crate) path: PathBuf,
    pub(crate) max_bytes: u64,
    pub(crate) max_files: u32,
    pub(crate) compress_rotated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    #[must_use]
    pub(crate) fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Self {}
        }
    }
}

/// Discovered active or rotated audit log file paired with its OS [`FileIdentity`] snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DiscoveredAuditFile {
    pub(crate) path: PathBuf,
    pub(crate) is_gzip: bool,
    pub(crate) identity: FileIdentity,
    pub(crate) len: u64,
}

/// Snapshot of active and rotated audit files plus an explicit `metadata_error` flag when any
/// slot or parent directory failed inspection with a non-`NotFound` error (or non-regular file).
#[derive(Debug, Clone)]
pub(crate) struct AuditFileDiscovery {
    pub(crate) files: Vec<DiscoveredAuditFile>,
    pub(crate) total_bytes: u64,
    pub(crate) metadata_error: bool,
}

enum CompressJob {
    CompressFile { path: PathBuf, generation: u64 },
    Barrier(SyncSender<()>),
}

pub(crate) struct RotatingFileWriter {
    active_path: PathBuf,
    file: File,
    identity: Option<FileIdentity>,
    bytes_written: u64,
    last_inode_check: Instant,
}

pub(crate) struct AuditFileRotator {
    active: Option<RotatingFileWriter>,
    compress_tx: Option<SyncSender<CompressJob>>,
    compress_handle: Option<JoinHandle<()>>,
    compress_in_flight: bool,
    generation_seq: u64,
}

impl Default for AuditFileRotator {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditFileRotator {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            active: None,
            compress_tx: None,
            compress_handle: None,
            compress_in_flight: false,
            generation_seq: 1,
        }
    }

    /// Closes any currently open file descriptor so the next write (or immediate reopen) creates a fresh handle.
    pub(crate) fn reopen(&mut self) {
        if let Some(mut prev) = self.active.take() {
            let _ = prev.file.flush();
            let path = prev.active_path;
            self.active = open_append_0600(&path);
        }
    }

    /// Synchronously waits for any in-flight background `.gz` compression jobs to complete
    /// without prematurely clearing ownership on a slow disk.
    pub(crate) fn flush_compression(&mut self) {
        if let Some(open) = self.active.as_mut() {
            let _ = open.file.flush();
        }
        if self.compress_in_flight
            && let Some(tx) = &self.compress_tx
        {
            let (ack_tx, ack_rx) = sync_channel(1);
            if tx.send(CompressJob::Barrier(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
        self.compress_in_flight = false;
    }

    /// Writes `batch` to `spec.path`, rotating `.1` .. `.N` (and optionally `.gz`-compressing `.1`)
    /// when `spec.max_bytes > 0` would be exceeded, and reopening automatically if `logrotate` moved
    /// or `copytruncate`d the file. Returns `true` if `batch` was durably written to the OS handle.
    pub(crate) fn write_batch(&mut self, spec: &FileRotationSpec, batch: &[u8]) -> bool {
        if batch.is_empty() {
            return true;
        }
        let now = Instant::now();
        let needs_reopen = match &mut self.active {
            None => true,
            Some(open) if open.active_path != spec.path => true,
            Some(open) if now.duration_since(open.last_inode_check) >= INODE_CHECK_INTERVAL => {
                open.last_inode_check = now;
                match fs::metadata(&open.active_path) {
                    Ok(meta) => {
                        let moved = open
                            .identity
                            .is_some_and(|expected| FileIdentity::from_metadata(&meta) != expected);
                        if !moved && meta.len() < open.bytes_written {
                            // External `logrotate copytruncate` shrank the file in place: sync size counter.
                            open.bytes_written = meta.len();
                        }
                        moved
                    }
                    Err(_) => true,
                }
            }
            Some(_) => false,
        };
        if needs_reopen {
            self.active = open_append_0600(&spec.path);
        }

        let batch_len = u64::try_from(batch.len()).unwrap_or(0);
        if let Some(open) = self.active.as_mut()
            && spec.max_bytes > 0
            && open.bytes_written.saturating_add(batch_len) > spec.max_bytes
            && let Ok(meta) = open.file.metadata()
            && meta.len() < open.bytes_written
        {
            open.bytes_written = meta.len();
        }
        let should_rotate = self.active.as_ref().is_some_and(|open| {
            spec.max_bytes > 0
                && open.bytes_written > 0
                && open.bytes_written.saturating_add(batch_len) > spec.max_bytes
        });

        if should_rotate {
            self.flush_compression();
            if let Some(mut open) = self.active.take() {
                let _ = open.file.flush();
            }
            // Only truncate/create a fresh active file if archiving `spec.path -> .1` succeeded!
            match rotate_history_chain(&spec.path, spec.max_files.max(1)) {
                Ok(()) => {
                    self.active = open_truncate_0600(&spec.path);
                    if spec.compress_rotated {
                        let first_backup = numbered_backup_path(&spec.path, 1, false);
                        let generation = self.generation_seq;
                        self.generation_seq = self.generation_seq.wrapping_add(1);
                        self.enqueue_gzip_compression(&first_backup, generation);
                    }
                }
                Err(_) => {
                    // Preserve existing audit evidence in `spec.path` rather than truncating it!
                    self.active = open_append_0600(&spec.path);
                }
            }
        }

        let Some(open) = self.active.as_mut() else {
            return false;
        };
        if open.file.write_all(batch).is_ok() {
            open.bytes_written = open.bytes_written.saturating_add(batch_len);
            true
        } else {
            self.active = None;
            false
        }
    }

    fn enqueue_gzip_compression(&mut self, plain_backup: &Path, generation: u64) {
        if self.compress_tx.is_none() {
            let (tx, rx) = sync_channel::<CompressJob>(COMPRESS_QUEUE_CAPACITY);
            if let Ok(handle) = thread::Builder::new()
                .name(String::from("sg-log-gzip"))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        match job {
                            CompressJob::CompressFile { path, generation } => {
                                let _ = compress_file_to_gzip_0600(&path, generation);
                            }
                            CompressJob::Barrier(ack) => {
                                let _ = ack.try_send(());
                            }
                        }
                    }
                })
            {
                self.compress_tx = Some(tx);
                self.compress_handle = Some(handle);
            }
        }

        if let Some(tx) = &self.compress_tx {
            if tx
                .try_send(CompressJob::CompressFile {
                    path: plain_backup.to_path_buf(),
                    generation,
                })
                .is_ok()
            {
                self.compress_in_flight = true;
            } else {
                let _ = compress_file_to_gzip_0600(plain_backup, generation);
            }
        } else {
            let _ = compress_file_to_gzip_0600(plain_backup, generation);
        }
    }
}

/// Enumerates active `base_path` followed by existing rotated history files (`.1` / `.1.gz` .. `.N` / `.N.gz`)
/// ordered newest-to-oldest together with their [`FileIdentity`] and explicit non-`NotFound` metadata errors.
#[must_use]
pub(crate) fn discover_audit_log_files(base_path: &Path, max_files: u32) -> AuditFileDiscovery {
    let mut files = Vec::new();
    let mut total_bytes = 0_u64;
    let mut metadata_error = false;

    if let Some(parent) = base_path.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::metadata(parent) {
            Ok(meta) if meta.is_dir() => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Distinguish an uncreated parent directory (`incomplete = false`) from a broken symlink.
                if fs::symlink_metadata(parent).is_ok() {
                    metadata_error = true;
                }
            }
            Ok(_) | Err(_) => metadata_error = true,
        }
    }

    let mut inspect_slot = |candidate: PathBuf, is_gzip: bool| -> bool {
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.is_file() => {
                let len = meta.len();
                total_bytes = total_bytes.saturating_add(len);
                files.push(DiscoveredAuditFile {
                    path: candidate,
                    is_gzip,
                    identity: FileIdentity::from_metadata(&meta),
                    len,
                });
                true
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Ok(_) | Err(_) => {
                metadata_error = true;
                false
            }
        }
    };

    let _ = inspect_slot(base_path.to_path_buf(), false);

    let cap = max_files.clamp(1, 30);
    for idx in 1..=cap {
        let plain = numbered_backup_path(base_path, idx, false);
        if inspect_slot(plain, false) {
            continue;
        }
        let gz = numbered_backup_path(base_path, idx, true);
        let _ = inspect_slot(gz, true);
    }

    AuditFileDiscovery {
        files,
        total_bytes,
        metadata_error,
    }
}

/// Builds `<path>.<index>` or `<path>.<index>.gz`.
#[must_use]
pub(crate) fn numbered_backup_path(base_path: &Path, index: u32, gzipped: bool) -> PathBuf {
    let mut raw: OsString = base_path.as_os_str().to_os_string();
    let mut idx_buf = itoa::Buffer::new();
    raw.push(".");
    raw.push(idx_buf.format(index));
    if gzipped {
        raw.push(".gz");
    }
    PathBuf::from(raw)
}

fn ensure_regular_or_absent(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(io::Error::other(
            "non-regular file entry blocks audit log rotation slot",
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn rotate_history_chain(base_path: &Path, max_files: u32) -> io::Result<()> {
    // Pre-validate every retained slot `1..=max_files` before mutating any archive so a directory,
    // symlink, or permission error anywhere in the chain aborts atomically with zero data loss.
    for slot in 1..=max_files {
        let _ = ensure_regular_or_absent(&numbered_backup_path(base_path, slot, false))?;
        let _ = ensure_regular_or_absent(&numbered_backup_path(base_path, slot, true))?;
    }

    // Shift `.<k>[.gz] -> .<k+1>[.gz]` backwards from `max_files - 1` down to `1`:
    let mut idx = max_files;
    while idx > 1 {
        let prev_idx = idx - 1;
        let prev_gz = numbered_backup_path(base_path, prev_idx, true);
        let prev_plain = numbered_backup_path(base_path, prev_idx, false);
        let next_gz = numbered_backup_path(base_path, idx, true);
        let next_plain = numbered_backup_path(base_path, idx, false);

        let has_prev_gz = ensure_regular_or_absent(&prev_gz)?;
        let has_prev_plain = ensure_regular_or_absent(&prev_plain)?;

        if has_prev_gz {
            fs::rename(&prev_gz, &next_gz)?;
            if !has_prev_plain {
                let _ = fs::remove_file(&next_plain);
            }
        }
        if has_prev_plain {
            fs::rename(&prev_plain, &next_plain)?;
            if !has_prev_gz {
                let _ = fs::remove_file(&next_gz);
            }
        }
        idx -= 1;
    }

    let first_plain = numbered_backup_path(base_path, 1, false);
    let first_gz = numbered_backup_path(base_path, 1, true);
    if max_files > 1
        && (ensure_regular_or_absent(&first_plain)? || ensure_regular_or_absent(&first_gz)?)
    {
        return Err(io::Error::other(
            "unshifted generation .1 archive still present",
        ));
    }

    if ensure_regular_or_absent(base_path)? {
        fs::rename(base_path, &first_plain)?;
        if max_files == 1 {
            let _ = fs::remove_file(&first_gz);
        }
    }

    // Only after the new chain is safely committed, prune any tail files beyond `max_files`.
    for stale_idx in max_files.saturating_add(1)..=30 {
        let _ = fs::remove_file(numbered_backup_path(base_path, stale_idx, false));
        let _ = fs::remove_file(numbered_backup_path(base_path, stale_idx, true));
    }
    Ok(())
}

fn compress_file_to_gzip_0600(plain_path: &Path, generation: u64) -> io::Result<()> {
    if !plain_path.is_file() {
        return Ok(());
    }
    let mut gz_os = plain_path.as_os_str().to_os_string();
    gz_os.push(".gz");
    let gz_path = PathBuf::from(&gz_os);

    let mut gen_buf = itoa::Buffer::new();
    let mut tmp_os = gz_os;
    tmp_os.push(".tmp.");
    tmp_os.push(gen_buf.format(generation));
    let tmp_path = PathBuf::from(tmp_os);

    let result = (|| -> io::Result<()> {
        let src_file = File::open(plain_path)?;
        let mut reader = BufReader::with_capacity(64 * 1024, src_file);

        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let dst_file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = dst_file.set_permissions(fs::Permissions::from_mode(0o600));
        }

        let mut encoder = GzEncoder::new(dst_file, Compression::fast());
        io::copy(&mut reader, &mut encoder)?;
        let finished = encoder.finish()?;
        finished.sync_all()?;
        drop(finished);

        fs::rename(&tmp_path, &gz_path)?;
        let _ = fs::remove_file(plain_path);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn open_append_0600(path: &Path) -> Option<RotatingFileWriter> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let meta = file.metadata().ok();
    let len = meta.as_ref().map_or(0, fs::Metadata::len);
    let identity = meta.as_ref().map(FileIdentity::from_metadata);
    Some(RotatingFileWriter {
        active_path: path.to_path_buf(),
        file,
        identity,
        bytes_written: len,
        last_inode_check: Instant::now(),
    })
}

fn open_truncate_0600(path: &Path) -> Option<RotatingFileWriter> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(path).ok()?;
    let _ = file.set_len(0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    let identity = file
        .metadata()
        .ok()
        .map(|m| FileIdentity::from_metadata(&m));
    Some(RotatingFileWriter {
        active_path: path.to_path_buf(),
        file,
        identity,
        bytes_written: 0,
        last_inode_check: Instant::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_rotation_preserves_active_evidence_and_copytruncate_resets_offset() {
        let dir = std::env::temp_dir().join(format!(
            "sg-audit-rot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let log_path = dir.join("events.jsonl");
        let spec = FileRotationSpec {
            path: log_path.clone(),
            max_bytes: 64,
            max_files: 3,
            compress_rotated: true,
        };

        let mut rotator = AuditFileRotator::new();
        assert!(rotator.write_batch(
            &spec,
            b"{\"ts\":1,\"line\":\"first_evidence_record_ intact\"}\n"
        ));

        // Block `events.jsonl -> events.jsonl.1` rename by placing a non-empty directory at `.1`:
        let blocker_dir = numbered_backup_path(&log_path, 1, false);
        assert!(fs::create_dir_all(blocker_dir.join("nested")).is_ok());

        // Trigger size-cap rotation: MUST preserve existing active file and append second record!
        assert!(rotator.write_batch(
            &spec,
            b"{\"ts\":2,\"line\":\"second_evidence_record_intact\"}\n"
        ));
        let preserved = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(preserved.contains("first_evidence_record_"));
        assert!(preserved.contains("second_evidence_record_intact"));

        // Remove blocker directory -> next write rotates cleanly into `.1.gz`:
        assert!(fs::remove_dir_all(&blocker_dir).is_ok());
        assert!(rotator.write_batch(&spec, b"{\"ts\":3,\"line\":\"third_after_recovery\"}\n"));
        rotator.flush_compression();
        let gz_1 = numbered_backup_path(&log_path, 1, true);
        assert!(gz_1.is_file());
        let gz_1_snapshot = fs::read(&gz_1).unwrap_or_default();
        assert_ne!(gz_1_snapshot.len(), 0);

        // Block history shift `.1.gz -> .2.gz` with a non-empty directory at `.2.gz`:
        // rotation MUST abort before replacing or deleting `.1.gz`, while appending safely to active `events.jsonl`!
        let blocker_gz_2 = numbered_backup_path(&log_path, 2, true);
        assert!(fs::create_dir_all(blocker_gz_2.join("pinned")).is_ok());
        assert!(rotator.write_batch(
            &spec,
            b"{\"ts\":31,\"line\":\"fill_active_past_64_bytes_threshold_now\"}\n"
        ));
        assert!(rotator.write_batch(
            &spec,
            b"{\"ts\":32,\"line\":\"must_not_destroy_archive_1_gz_on_shift_err\"}\n"
        ));
        assert!(
            gz_1.is_file(),
            ".1.gz archive must survive failed .1.gz -> .2.gz shift"
        );
        assert_eq!(fs::read(&gz_1).unwrap_or_default(), gz_1_snapshot);
        let active_after_failed_shift = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(active_after_failed_shift.contains("\"ts\":31"));
        assert!(active_after_failed_shift.contains("\"ts\":32"));
        assert!(fs::remove_dir_all(&blocker_gz_2).is_ok());

        // External `logrotate copytruncate` truncates active file in place to 0 bytes:
        assert!(
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&log_path)
                .is_ok()
        );
        assert!(rotator.write_batch(&spec, b"{\"ts\":4}\n"));
        assert_eq!(
            fs::read_to_string(&log_path).unwrap_or_default(),
            "{\"ts\":4}\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
