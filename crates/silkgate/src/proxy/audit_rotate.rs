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
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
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

enum CompressJob {
    CompressFile(PathBuf),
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

    /// Synchronously waits for any in-flight background `.gz` compression jobs to complete.
    pub(crate) fn flush_compression(&mut self) {
        if let Some(open) = self.active.as_mut() {
            let _ = open.file.flush();
        }
        if self.compress_in_flight
            && let Some(tx) = &self.compress_tx
        {
            let (ack_tx, ack_rx) = sync_channel(1);
            if tx.send(CompressJob::Barrier(ack_tx)).is_ok() {
                let _ = ack_rx.recv_timeout(Duration::from_secs(5));
            }
        }
        self.compress_in_flight = false;
    }

    /// Writes `batch` to `spec.path`, rotating `.1` .. `.N` (and optionally `.gz`-compressing `.1`)
    /// when `spec.max_bytes > 0` would be exceeded, and reopening automatically if `logrotate` moved the file.
    pub(crate) fn write_batch(&mut self, spec: &FileRotationSpec, batch: &[u8]) {
        if batch.is_empty() {
            return;
        }
        let now = Instant::now();
        let needs_reopen = match &mut self.active {
            None => true,
            Some(open) if open.active_path != spec.path => true,
            Some(open) if now.duration_since(open.last_inode_check) >= INODE_CHECK_INTERVAL => {
                open.last_inode_check = now;
                was_externally_moved(&open.active_path, open.identity)
            }
            Some(_) => false,
        };
        if needs_reopen {
            self.active = open_append_0600(&spec.path);
        }

        let batch_len = u64::try_from(batch.len()).unwrap_or(0);
        let should_rotate = self.active.as_ref().is_some_and(|open| {
            spec.max_bytes > 0
                && open.bytes_written > 0
                && open.bytes_written.saturating_add(batch_len) > spec.max_bytes
        });

        if should_rotate {
            self.flush_compression();
            self.active = None;
            rotate_history_chain(&spec.path, spec.max_files.max(1));
            self.active = open_truncate_0600(&spec.path);
            if spec.compress_rotated {
                let first_backup = numbered_backup_path(&spec.path, 1, false);
                self.enqueue_gzip_compression(&first_backup);
            }
        }

        if let Some(open) = self.active.as_mut() {
            if open.file.write_all(batch).is_ok() {
                open.bytes_written = open.bytes_written.saturating_add(batch_len);
            } else {
                self.active = None;
            }
        }
    }

    fn enqueue_gzip_compression(&mut self, plain_backup: &Path) {
        if self.compress_tx.is_none() {
            let (tx, rx) = sync_channel::<CompressJob>(COMPRESS_QUEUE_CAPACITY);
            if let Ok(handle) = thread::Builder::new()
                .name(String::from("sg-log-gzip"))
                .spawn(move || {
                    while let Ok(job) = rx.recv() {
                        match job {
                            CompressJob::CompressFile(target) => {
                                let _ = compress_file_to_gzip_0600(&target);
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
                .try_send(CompressJob::CompressFile(plain_backup.to_path_buf()))
                .is_ok()
            {
                self.compress_in_flight = true;
            } else {
                // Queue saturated under rapid tiny-cap rotations: compress inline on the writer thread.
                let _ = compress_file_to_gzip_0600(plain_backup);
            }
        } else {
            let _ = compress_file_to_gzip_0600(plain_backup);
        }
    }
}

/// Returns active `base_path` followed by existing rotated history files (`.1` / `.1.gz` .. `.N` / `.N.gz`)
/// ordered newest-to-oldest, plus total bytes occupied across all matched files.
#[must_use]
pub(crate) fn list_audit_log_files(base_path: &Path, max_files: u32) -> (Vec<PathBuf>, u64) {
    let mut files = Vec::new();
    let mut total_bytes = 0_u64;

    if let Ok(meta) = fs::metadata(base_path)
        && meta.is_file()
    {
        total_bytes = total_bytes.saturating_add(meta.len());
        files.push(base_path.to_path_buf());
    }

    let cap = max_files.clamp(1, 30);
    for idx in 1..=cap {
        let plain = numbered_backup_path(base_path, idx, false);
        if let Ok(meta) = fs::metadata(&plain)
            && meta.is_file()
        {
            total_bytes = total_bytes.saturating_add(meta.len());
            files.push(plain);
            continue;
        }
        let gz = numbered_backup_path(base_path, idx, true);
        if let Ok(meta) = fs::metadata(&gz)
            && meta.is_file()
        {
            total_bytes = total_bytes.saturating_add(meta.len());
            files.push(gz);
        }
    }

    (files, total_bytes)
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

fn rotate_history_chain(base_path: &Path, max_files: u32) {
    // Remove excess tail files beyond `max_files` (e.g. if `max_files` was lowered at runtime).
    for stale_idx in max_files..=30 {
        let _ = fs::remove_file(numbered_backup_path(base_path, stale_idx, false));
        let _ = fs::remove_file(numbered_backup_path(base_path, stale_idx, true));
    }

    // Shift `.<k>[.gz] -> .<k+1>[.gz]` backwards from `max_files - 1` down to `1`:
    let mut idx = max_files;
    while idx > 1 {
        let prev_idx = idx - 1;
        let prev_gz = numbered_backup_path(base_path, prev_idx, true);
        if prev_gz.is_file() {
            let next_gz = numbered_backup_path(base_path, idx, true);
            let _ = fs::rename(&prev_gz, &next_gz);
        }
        let prev_plain = numbered_backup_path(base_path, prev_idx, false);
        if prev_plain.is_file() {
            let next_plain = numbered_backup_path(base_path, idx, false);
            let _ = fs::rename(&prev_plain, &next_plain);
        }
        idx -= 1;
    }

    let first_plain = numbered_backup_path(base_path, 1, false);
    let _ = fs::remove_file(numbered_backup_path(base_path, 1, true));
    let _ = fs::rename(base_path, first_plain);
}

fn compress_file_to_gzip_0600(plain_path: &Path) -> io::Result<()> {
    if !plain_path.is_file() {
        return Ok(());
    }
    let mut gz_os = plain_path.as_os_str().to_os_string();
    gz_os.push(".gz");
    let gz_path = PathBuf::from(&gz_os);

    let mut tmp_os = gz_os;
    tmp_os.push(".tmp");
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

fn was_externally_moved(path: &Path, expected_id: Option<FileIdentity>) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return true;
    };
    if let Some(expected) = expected_id {
        return FileIdentity::from_metadata(&meta) != expected;
    }
    false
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
    opts.create(true).write(true).truncate(true);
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
