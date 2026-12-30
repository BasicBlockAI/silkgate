//! Streaming `.jsonl` and `.jsonl.gz` audit archive scanner with `O(N log K)` newest-first
//! selection, `64 MiB` decompressed byte budgets, pinned-inode generation snapshots, and
//! fail-closed corruption/discovery reporting.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};

use flate2::read::GzDecoder;

use super::audit_log_query::{AuditLogRow, AuditQueryFilter};
use crate::config::{LoggingConfig, SilkGateConfig};
use crate::proxy::audit_rotate::{
    AuditFileDiscovery, DiscoveredAuditFile, FileIdentity, discover_audit_log_files,
};

/// Maximum decompressed bytes scanned per query (`64 MiB`) so archive searches always complete fast.
const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum single line length parsed (`16 KiB`) to bound per-line buffer memory.
const MAX_JSONL_LINE_BYTES: usize = 16 * 1024;

/// Maximum archive generation snapshot pin attempts when concurrent rotation/compression races `open()`.
const MAX_SNAPSHOT_ATTEMPTS: usize = 5;

pub(super) struct ScanOutcome {
    pub files_count: usize,
    pub total_disk_bytes: u64,
    pub truncated: bool,
    pub incomplete: bool,
    pub items: Vec<AuditLogRow>,
}

#[derive(Debug, Eq, PartialEq)]
struct RankedAuditRow {
    ts: u64,
    recency_key: u64,
    row: AuditLogRow,
}

impl Ord for RankedAuditRow {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.ts, self.recency_key).cmp(&(other.ts, other.recency_key))
    }
}

impl PartialOrd for RankedAuditRow {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct PinnedAuditFile {
    file: File,
    discovered: DiscoveredAuditFile,
}

struct PinnedArchiveSnapshot {
    pinned_files: Vec<PinnedAuditFile>,
    files_count: usize,
    total_disk_bytes: u64,
    incomplete: bool,
}

fn has_duplicate_identity(files: &[DiscoveredAuditFile]) -> bool {
    #[cfg(unix)]
    {
        for (idx, item) in files.iter().enumerate() {
            if files
                .get(idx.saturating_add(1)..)
                .is_some_and(|rest| rest.iter().any(|other| other.identity == item.identity))
            {
                return true;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = files;
    false
}

fn contains_pinned_identity(pinned: &[PinnedAuditFile], candidate: FileIdentity) -> bool {
    #[cfg(unix)]
    {
        pinned
            .iter()
            .any(|existing| existing.discovered.identity == candidate)
    }
    #[cfg(not(unix))]
    {
        let _ = (pinned, candidate);
        false
    }
}

fn generation_snapshot_matches(left: &AuditFileDiscovery, right: &AuditFileDiscovery) -> bool {
    left.metadata_error == right.metadata_error
        && left.files.len() == right.files.len()
        && left
            .files
            .iter()
            .zip(&right.files)
            .all(|(a, b)| a.path == b.path && a.is_gzip == b.is_gzip && a.identity == b.identity)
}

/// Acquires an atomic point-in-time snapshot of open regular `File` descriptors across active and
/// rotated archives, verifying every opened FD's [`FileIdentity`] and confirming `pre == post`
/// discovery stability so concurrent rotations or `.gz` compressions never duplicate or skip files.
fn acquire_pinned_archive_snapshot(
    logging: &LoggingConfig,
    mut on_after_pre_discovery: Option<&mut dyn FnMut()>,
) -> PinnedArchiveSnapshot {
    for attempt in 0..MAX_SNAPSHOT_ATTEMPTS {
        let is_last_attempt = attempt + 1 == MAX_SNAPSHOT_ATTEMPTS;
        let pre = discover_audit_log_files(&logging.file, logging.max_files);
        if let Some(hook) = on_after_pre_discovery.as_deref_mut() {
            hook();
        }

        let mut raced = has_duplicate_identity(&pre.files);
        let mut hard_open_error = false;
        let mut pinned_files = Vec::with_capacity(pre.files.len());

        if !raced || is_last_attempt {
            for discovered in &pre.files {
                match File::open(&discovered.path) {
                    Ok(file) => match file.metadata() {
                        Ok(fd_meta) if fd_meta.is_file() => {
                            let fd_identity = FileIdentity::from_metadata(&fd_meta);
                            if fd_identity != discovered.identity {
                                raced = true;
                                if !is_last_attempt {
                                    break;
                                }
                            }
                            if !contains_pinned_identity(&pinned_files, fd_identity) {
                                let mut actual = discovered.clone();
                                actual.identity = fd_identity;
                                actual.len = fd_meta.len();
                                pinned_files.push(PinnedAuditFile {
                                    file,
                                    discovered: actual,
                                });
                            }
                        }
                        Ok(_) | Err(_) => {
                            hard_open_error = true;
                        }
                    },
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        raced = true;
                        if !is_last_attempt {
                            break;
                        }
                    }
                    Err(_) => {
                        hard_open_error = true;
                    }
                }
            }
        }

        if !raced {
            let post = discover_audit_log_files(&logging.file, logging.max_files);
            if generation_snapshot_matches(&pre, &post) {
                return PinnedArchiveSnapshot {
                    pinned_files,
                    files_count: pre.files.len(),
                    total_disk_bytes: post.total_bytes.max(pre.total_bytes),
                    incomplete: pre.metadata_error || post.metadata_error || hard_open_error,
                };
            }
            raced = true;
        }

        if is_last_attempt {
            return PinnedArchiveSnapshot {
                files_count: pinned_files.len(),
                total_disk_bytes: pre.total_bytes,
                incomplete: true,
                pinned_files,
            };
        }
        let _ = raced;
    }

    PinnedArchiveSnapshot {
        pinned_files: Vec::new(),
        files_count: 0,
        total_disk_bytes: 0,
        incomplete: true,
    }
}

#[cfg(test)]
pub(super) fn scan_audit_log_files(
    logging: &LoggingConfig,
    filter: &AuditQueryFilter,
) -> ScanOutcome {
    scan_audit_log_files_with_config(logging, filter, None)
}

pub(super) fn scan_audit_log_files_with_config(
    logging: &LoggingConfig,
    filter: &AuditQueryFilter,
    config: Option<&SilkGateConfig>,
) -> ScanOutcome {
    scan_audit_log_files_internal(logging, filter, config, None)
}

fn scan_audit_log_files_internal(
    logging: &LoggingConfig,
    filter: &AuditQueryFilter,
    config: Option<&SilkGateConfig>,
    on_after_pre_discovery: Option<&mut dyn FnMut()>,
) -> ScanOutcome {
    let snapshot = acquire_pinned_archive_snapshot(logging, on_after_pre_discovery);
    let pinned_len = snapshot.pinned_files.len();
    if snapshot.pinned_files.is_empty() {
        return ScanOutcome {
            files_count: snapshot.files_count,
            total_disk_bytes: snapshot.total_disk_bytes,
            truncated: false,
            incomplete: snapshot.incomplete,
            items: Vec::new(),
        };
    }

    let mut newest_heap: BinaryHeap<Reverse<RankedAuditRow>> =
        BinaryHeap::with_capacity(filter.limit.min(512).saturating_add(1));
    let mut bytes_scanned = 0_u64;
    let mut truncated = false;
    let mut incomplete = snapshot.incomplete;

    for (file_idx, pinned) in snapshot.pinned_files.into_iter().enumerate() {
        if bytes_scanned >= MAX_SCAN_BYTES {
            truncated = true;
            break;
        }
        let file_rank_inv =
            u64::try_from(pinned_len.saturating_sub(1).saturating_sub(file_idx)).unwrap_or(0);
        let budget = MAX_SCAN_BYTES.saturating_sub(bytes_scanned);
        let file_res = scan_single_pinned_file(
            pinned,
            filter,
            config,
            file_rank_inv,
            &mut newest_heap,
            budget,
        );
        bytes_scanned = bytes_scanned.saturating_add(file_res.bytes_read);
        if file_res.hit_cap {
            truncated = true;
        }
        if file_res.read_error {
            incomplete = true;
        }
    }

    let mut ranked: Vec<RankedAuditRow> =
        newest_heap.into_iter().map(|wrapped| wrapped.0).collect();
    ranked.sort_by(|left, right| right.cmp(left));

    ScanOutcome {
        files_count: snapshot.files_count,
        total_disk_bytes: snapshot.total_disk_bytes,
        truncated,
        incomplete,
        items: ranked.into_iter().map(|entry| entry.row).collect(),
    }
}

struct SingleFileScan {
    bytes_read: u64,
    hit_cap: bool,
    read_error: bool,
}

fn scan_single_pinned_file(
    pinned: PinnedAuditFile,
    filter: &AuditQueryFilter,
    config: Option<&SilkGateConfig>,
    file_rank_inv: u64,
    newest_heap: &mut BinaryHeap<Reverse<RankedAuditRow>>,
    byte_budget: u64,
) -> SingleFileScan {
    let mut file = pinned.file;
    if pinned.discovered.is_gzip {
        let mut reader = BufReader::with_capacity(64 * 1024, GzDecoder::new(file));
        scan_buffered_lines(
            &mut reader,
            filter,
            config,
            file_rank_inv,
            newest_heap,
            byte_budget,
            false,
        )
    } else {
        let mut seeked_tail = false;
        let current_len = file.metadata().map_or(pinned.discovered.len, |m| m.len());
        if current_len > byte_budget {
            let offset = current_len.saturating_sub(byte_budget);
            if file.seek(SeekFrom::Start(offset)).is_ok() {
                seeked_tail = offset > 0;
            }
        }
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut outcome = scan_buffered_lines(
            &mut reader,
            filter,
            config,
            file_rank_inv,
            newest_heap,
            byte_budget,
            seeked_tail,
        );
        if seeked_tail {
            outcome.hit_cap = true;
        }
        outcome
    }
}

enum BoundedLineOutcome {
    Eof,
    ReadError {
        bytes_consumed: u64,
    },
    Line {
        bytes_consumed: u64,
        oversized: bool,
    },
    BudgetExhausted {
        bytes_consumed: u64,
    },
}

/// Reads a single `\n`-terminated line without ever growing `line_buf` past `MAX_JSONL_LINE_BYTES`
/// or decompressing more than `remaining_budget` bytes (immune to newline-free files and `.gz` bombs).
fn read_bounded_jsonl_line(
    reader: &mut dyn BufRead,
    line_buf: &mut Vec<u8>,
    remaining_budget: u64,
) -> BoundedLineOutcome {
    line_buf.clear();
    let mut consumed_total = 0_u64;
    let mut oversized = false;

    loop {
        let budget_left = remaining_budget.saturating_sub(consumed_total);
        if budget_left == 0 {
            return match reader.fill_buf() {
                Ok([]) if consumed_total == 0 => BoundedLineOutcome::Eof,
                Ok([]) => BoundedLineOutcome::Line {
                    bytes_consumed: consumed_total,
                    oversized,
                },
                Ok(_) => BoundedLineOutcome::BudgetExhausted {
                    bytes_consumed: consumed_total,
                },
                Err(_) => BoundedLineOutcome::ReadError {
                    bytes_consumed: consumed_total,
                },
            };
        }
        let Ok(available) = reader.fill_buf() else {
            return BoundedLineOutcome::ReadError {
                bytes_consumed: consumed_total,
            };
        };
        if available.is_empty() {
            return if consumed_total == 0 {
                BoundedLineOutcome::Eof
            } else {
                BoundedLineOutcome::Line {
                    bytes_consumed: consumed_total,
                    oversized,
                }
            };
        }

        let max_inspect = usize::try_from(budget_left)
            .unwrap_or(usize::MAX)
            .min(available.len());
        let window = available.get(..max_inspect).unwrap_or(available);
        if let Some(nl_pos) = memchr::memchr(b'\n', window) {
            let take_len = nl_pos + 1;
            if !oversized {
                if line_buf.len().saturating_add(take_len) <= MAX_JSONL_LINE_BYTES {
                    if let Some(slice) = window.get(..take_len) {
                        line_buf.extend_from_slice(slice);
                    }
                } else {
                    line_buf.clear();
                    oversized = true;
                }
            }
            reader.consume(take_len);
            consumed_total = consumed_total.saturating_add(u64::try_from(take_len).unwrap_or(0));
            return BoundedLineOutcome::Line {
                bytes_consumed: consumed_total,
                oversized,
            };
        }

        if !oversized {
            if line_buf.len().saturating_add(window.len()) <= MAX_JSONL_LINE_BYTES {
                line_buf.extend_from_slice(window);
            } else {
                line_buf.clear();
                oversized = true;
            }
        }
        let step = window.len();
        reader.consume(step);
        consumed_total = consumed_total.saturating_add(u64::try_from(step).unwrap_or(0));
    }
}

fn scan_buffered_lines(
    reader: &mut dyn BufRead,
    filter: &AuditQueryFilter,
    config: Option<&SilkGateConfig>,
    file_rank_inv: u64,
    newest_heap: &mut BinaryHeap<Reverse<RankedAuditRow>>,
    byte_budget: u64,
    mut skip_first_partial_line: bool,
) -> SingleFileScan {
    let mut line_buf: Vec<u8> = Vec::with_capacity(512);
    let mut bytes_read = 0_u64;
    let mut hit_cap = false;
    let mut read_error = false;
    let mut local_seq = 0_u64;

    loop {
        let remaining_budget = byte_budget.saturating_sub(bytes_read);
        match read_bounded_jsonl_line(reader, &mut line_buf, remaining_budget) {
            BoundedLineOutcome::Eof => break,
            BoundedLineOutcome::ReadError { bytes_consumed } => {
                bytes_read = bytes_read.saturating_add(bytes_consumed);
                read_error = true;
                break;
            }
            BoundedLineOutcome::BudgetExhausted { bytes_consumed } => {
                bytes_read = bytes_read.saturating_add(bytes_consumed);
                hit_cap = true;
                break;
            }
            BoundedLineOutcome::Line {
                bytes_consumed,
                oversized,
            } => {
                bytes_read = bytes_read.saturating_add(bytes_consumed);
                if skip_first_partial_line {
                    skip_first_partial_line = false;
                    continue;
                }
                if !oversized
                    && !line_buf.is_empty()
                    && let Ok(row) = serde_json::from_slice::<AuditLogRow>(&line_buf)
                    && filter.matches(&row, config)
                {
                    let recency_key = (file_rank_inv << 40) | (local_seq & ((1_u64 << 40) - 1));
                    local_seq = local_seq.saturating_add(1);
                    if newest_heap.len() < filter.limit {
                        newest_heap.push(Reverse(RankedAuditRow {
                            ts: row.ts,
                            recency_key,
                            row,
                        }));
                    } else {
                        hit_cap = true;
                        if let Some(Reverse(oldest)) = newest_heap.peek()
                            && (row.ts, recency_key) > (oldest.ts, oldest.recency_key)
                        {
                            let _ = newest_heap.pop();
                            newest_heap.push(Reverse(RankedAuditRow {
                                ts: row.ts,
                                recency_key,
                                row,
                            }));
                        }
                    }
                }
            }
        }
    }

    SingleFileScan {
        bytes_read,
        hit_cap,
        read_error,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    use flate2::Compression;
    use flate2::write::GzEncoder;

    use super::*;
    use crate::admin::audit_log_export::render_csv_export;
    use crate::config::EventLogMode;

    #[test]
    fn streams_plain_and_gzipped_archives_newest_first_and_neutralizes_csv_formulas() {
        let dir = std::env::temp_dir().join(format!(
            "sg-audit-query-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let base = dir.join("events.jsonl");

        let gz_path = dir.join("events.jsonl.1.gz");
        if let Ok(gz_file) = File::create(&gz_path) {
            let mut enc = GzEncoder::new(gz_file, Compression::fast());
            let _ = enc.write_all(
                b"{\"ts\":1000,\"kind\":\"access\",\"ip\":\"198.51.100.1\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/old\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":1010,\"kind\":\"intercept\",\"ip\":\"198.51.100.9\",\"host\":\"b.com\",\"method\":\"POST\",\"path\":\"/api/chat\",\"status\":403,\"action\":\"deny_403\",\"ua\":\"=CMD|' /C calc'!A0\"}\n",
            );
            let _ = enc.finish();
        }
        assert!(
            fs::write(
                &base,
                b"{\"ts\":1020,\"kind\":\"access\",\"ip\":\"198.51.100.2\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/home\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":1030,\"kind\":\"access\",\"ip\":\"198.51.100.3\",\"host\":\"b.com\",\"method\":\"GET\",\"path\":\"/api/fail\",\"status\":502,\"upstream_status\":502,\"action\":\"upstream_5xx\"}\n",
            )
            .is_ok()
        );

        let logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: base,
            max_files: 5,
            ..LoggingConfig::default()
        };

        let all_filter = AuditQueryFilter::from_query(None, 50, 50);
        let all_scan = scan_audit_log_files(&logging, &all_filter);
        assert_eq!(all_scan.files_count, 2);
        assert_eq!(all_scan.items.len(), 4);
        assert_eq!(all_scan.items.first().map(|r| r.ts), Some(1030));
        assert_eq!(all_scan.items.last().map(|r| r.ts), Some(1000));

        let spike_filter = AuditQueryFilter::from_query(
            Some("from=1005&to=1015&host=b.com&action=blocked"),
            50,
            50,
        );
        let spike_scan = scan_audit_log_files(&logging, &spike_filter);
        assert_eq!(spike_scan.items.len(), 1);
        assert_eq!(
            spike_scan.items.first().map(|r| r.path.as_str()),
            Some("/api/chat")
        );

        let csv_bytes = render_csv_export(&spike_scan.items);
        let csv_str = String::from_utf8_lossy(&csv_bytes);
        assert!(csv_str.contains("\"'=CMD|' /C calc'!A0\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounds_oversized_gzip_lines_selects_newest_k_handles_overlap_wildcards_and_corrupt_gz() {
        let dir = std::env::temp_dir().join(format!(
            "sg-audit-bounds-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let base = dir.join("events.jsonl");

        // 1. `.1.gz` with a 1 MiB newline-free line followed by a valid row (`ts: 2050`):
        let gz_path = dir.join("events.jsonl.1.gz");
        if let Ok(gz_file) = File::create(&gz_path) {
            let mut enc = GzEncoder::new(gz_file, Compression::fast());
            let oversized_blob = vec![b'A'; 1024 * 1024];
            let _ = enc.write_all(&oversized_blob);
            let _ = enc.write_all(b"\n");
            let _ = enc.write_all(
                b"{\"ts\":2050,\"kind\":\"intercept\",\"ip\":\"198.51.100.1\",\"host\":\"sub.app.example.com\",\"method\":\"GET\",\"path\":\"/after-giant-line\",\"status\":403,\"action\":\"observe_api_403\",\"ua\":\"  \\t=1+1\",\"referer\":\"\\uFF1DCMD\"}\n",
            );
            let _ = enc.finish();
        }

        // 2. Active file with shuffled multi-shard timestamps (`2001, 2099, 2010, 2080`):
        assert!(
            fs::write(
                &base,
                b"{\"ts\":2001,\"kind\":\"access\",\"ip\":\"198.51.100.2\",\"host\":\"a.app.example.com\",\"method\":\"GET\",\"path\":\"/p1\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":2099,\"kind\":\"access\",\"ip\":\"198.51.100.3\",\"host\":\"b.app.example.com\",\"method\":\"GET\",\"path\":\"/p4\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":2010,\"kind\":\"access\",\"ip\":\"198.51.100.4\",\"host\":\"app.example.com\",\"method\":\"GET\",\"path\":\"/apex\",\"status\":200,\"action\":\"pass_human\"}\n\
                  {\"ts\":2080,\"kind\":\"access\",\"ip\":\"198.51.100.5\",\"host\":\"c.app.example.com\",\"method\":\"GET\",\"path\":\"/p3\",\"status\":200,\"action\":\"pass_human\"}\n",
            )
            .is_ok()
        );

        let logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: base,
            max_files: 5,
            ..LoggingConfig::default()
        };

        let all_scan = scan_audit_log_files(&logging, &AuditQueryFilter::from_query(None, 50, 50));
        assert!(!all_scan.incomplete);
        let timestamps: Vec<u64> = all_scan.items.iter().map(|r| r.ts).collect();
        assert_eq!(timestamps, vec![2099, 2080, 2050, 2010, 2001]);

        // Small `limit=2` over shuffled `[2001, 2099, 2010, 2080]` MUST retain `[2099, 2080]`:
        let top2_scan = scan_audit_log_files(
            &logging,
            &AuditQueryFilter::from_query(Some("limit=2"), 50, 50),
        );
        assert!(top2_scan.truncated);
        assert_eq!(
            top2_scan.items.iter().map(|r| r.ts).collect::<Vec<_>>(),
            vec![2099, 2080]
        );

        // Cross-archive overlap: `.1.gz` holding `ts: 2095` + active `[2001, 2099, 2010, 2080]` with `limit=2` -> `[2099, 2095]`:
        if let Ok(gz_file) = File::create(&gz_path) {
            let mut enc = GzEncoder::new(gz_file, Compression::fast());
            let _ = enc.write_all(
                b"{\"ts\":2095,\"kind\":\"intercept\",\"ip\":\"198.51.100.1\",\"host\":\"sub.app.example.com\",\"method\":\"GET\",\"path\":\"/after-giant-line\",\"status\":403,\"action\":\"observe_api_403\",\"ua\":\"  \\t=1+1\",\"referer\":\"\\uFF1DCMD\"}\n",
            );
            let _ = enc.finish();
        }
        let overlap_top2 = scan_audit_log_files(
            &logging,
            &AuditQueryFilter::from_query(Some("limit=2"), 50, 50),
        );
        assert!(overlap_top2.truncated);
        assert_eq!(
            overlap_top2.items.iter().map(|r| r.ts).collect::<Vec<_>>(),
            vec![2099, 2095]
        );

        // Overlapping exact (`a.app.example.com`) vs wildcard (`*.app.example.com`) site drill-down:
        let mut multi_cfg = SilkGateConfig::default_local();
        multi_cfg.sites = vec![
            crate::config::SiteConfig::new("a.app.example.com", "http://127.0.0.1:8001"),
            crate::config::SiteConfig::new("*.app.example.com", "http://127.0.0.1:8002"),
        ];
        let site_scan = scan_audit_log_files_with_config(
            &logging,
            &AuditQueryFilter::from_query(Some("site=*.app.example.com"), 50, 50),
            Some(&multi_cfg),
        );
        assert_eq!(site_scan.items.len(), 3);
        assert!(
            site_scan
                .items
                .iter()
                .all(|r| r.host != "a.app.example.com" && r.host != "app.example.com")
        );

        // Corrupt `.1.gz` archive MUST flag `incomplete = true`:
        assert!(fs::write(&gz_path, b"\x1f\x8b\x08\x00corrupt_gzip_stream").is_ok());
        let corrupt_scan =
            scan_audit_log_files(&logging, &AuditQueryFilter::from_query(None, 50, 50));
        assert!(corrupt_scan.incomplete);
        if let Ok(gz_file) = File::create(&gz_path) {
            let mut enc = GzEncoder::new(gz_file, Compression::fast());
            let _ = enc.write_all(
                b"{\"ts\":2050,\"kind\":\"intercept\",\"ip\":\"198.51.100.1\",\"host\":\"sub.app.example.com\",\"method\":\"GET\",\"path\":\"/after-giant-line\",\"status\":403,\"action\":\"observe_api_403\",\"ua\":\"  \\t=1+1\",\"referer\":\"\\uFF1DCMD\"}\n",
            );
            let _ = enc.finish();
        }

        // Wildcard `host=*.app.example.com` literal host-pattern search matches all 4 subdomains:
        let wild_filter = AuditQueryFilter::from_query(Some("host=*.app.example.com"), 50, 50);
        let wild_scan = scan_audit_log_files(&logging, &wild_filter);
        assert_eq!(wild_scan.items.len(), 4);
        assert!(wild_scan.items.iter().all(|r| r.host != "app.example.com"));

        // `action=blocked` includes `observe_api_403` and CSV neutralizes leading whitespace/tabs & full-width `＝`:
        let blocked_scan = scan_audit_log_files(
            &logging,
            &AuditQueryFilter::from_query(Some("action=blocked"), 50, 50),
        );
        assert_eq!(blocked_scan.items.len(), 1);
        let csv_bytes = render_csv_export(&blocked_scan.items);
        let csv_text = String::from_utf8_lossy(&csv_bytes);
        assert!(csv_text.contains("\"'  \t=1+1\""));
        assert!(csv_text.contains("\"'\u{FF1D}CMD\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delayed_completion_across_archives_never_skips_matching_or_newer_rotated_rows() {
        let dir = std::env::temp_dir().join(format!(
            "sg-audit-delayed-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let base = dir.join("events.jsonl");
        let plain_1 = dir.join("events.jsonl.1");
        let plain_2 = dir.join("events.jsonl.2");

        // Delayed long-lived stream completion (`active` has only `ts=1000`, `.1` has `ts=2000`,
        // `.2` has `ts=10_000` > 1 hour newer) with `from=1500` and `limit=1`:
        assert!(
            fs::write(
                &base,
                b"{\"ts\":1000,\"kind\":\"access\",\"ip\":\"198.51.100.1\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/delayed-active\",\"status\":200,\"action\":\"pass_human\"}\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                &plain_1,
                b"{\"ts\":2000,\"kind\":\"access\",\"ip\":\"198.51.100.2\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/newer-in-rot-1\",\"status\":200,\"action\":\"pass_human\"}\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                &plain_2,
                b"{\"ts\":10000,\"kind\":\"access\",\"ip\":\"198.51.100.3\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/multi-hour-stream-rot-2\",\"status\":200,\"action\":\"pass_human\"}\n",
            )
            .is_ok()
        );

        let logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: base,
            max_files: 5,
            compress_rotated: false,
            ..LoggingConfig::default()
        };

        let delayed_from = scan_audit_log_files(
            &logging,
            &AuditQueryFilter::from_query(Some("from=1500"), 50, 50),
        );
        assert!(!delayed_from.incomplete);
        assert!(!delayed_from.truncated);
        assert_eq!(
            delayed_from.items.iter().map(|r| r.ts).collect::<Vec<_>>(),
            vec![10000, 2000]
        );

        let multi_hour_top1 = scan_audit_log_files(
            &logging,
            &AuditQueryFilter::from_query(Some("limit=1"), 50, 50),
        );
        assert!(!multi_hour_top1.incomplete);
        assert!(multi_hour_top1.truncated);
        assert_eq!(
            multi_hour_top1
                .items
                .iter()
                .map(|r| r.ts)
                .collect::<Vec<_>>(),
            vec![10000]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_rotation_substitution_retries_cleanly_and_discovery_errors_mark_incomplete() {
        let dir = std::env::temp_dir().join(format!(
            "sg-audit-gen-race-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        assert!(fs::create_dir_all(&dir).is_ok());
        let base = dir.join("events.jsonl");
        let plain_1 = dir.join("events.jsonl.1");
        let plain_2 = dir.join("events.jsonl.2");

        let logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: base.clone(),
            max_files: 5,
            compress_rotated: false,
            ..LoggingConfig::default()
        };

        // 1. Concurrent uncompressed rotation generation substitution right after `pre` discovery:
        assert!(
            fs::write(
                &base,
                b"{\"ts\":300,\"kind\":\"access\",\"ip\":\"198.51.100.1\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/gen-a\",\"status\":200,\"action\":\"pass_human\"}\n",
            )
            .is_ok()
        );
        assert!(
            fs::write(
                &plain_1,
                b"{\"ts\":200,\"kind\":\"access\",\"ip\":\"198.51.100.2\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/gen-b\",\"status\":200,\"action\":\"pass_human\"}\n",
            )
            .is_ok()
        );
        let mut rotated_once = false;
        let mut single_rotate_hook = || {
            if !rotated_once {
                rotated_once = true;
                assert!(fs::rename(&plain_1, &plain_2).is_ok());
                assert!(fs::rename(&base, &plain_1).is_ok());
                assert!(
                    fs::write(
                        &base,
                        b"{\"ts\":400,\"kind\":\"access\",\"ip\":\"198.51.100.3\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/gen-c\",\"status\":200,\"action\":\"pass_human\"}\n",
                    )
                    .is_ok()
                );
            }
        };
        let raced_scan = scan_audit_log_files_internal(
            &logging,
            &AuditQueryFilter::from_query(None, 50, 50),
            None,
            Some(&mut single_rotate_hook),
        );
        assert!(rotated_once);
        assert!(!raced_scan.incomplete);
        assert_eq!(
            raced_scan.items.iter().map(|r| r.ts).collect::<Vec<_>>(),
            vec![400, 300, 200]
        );

        // 2. Continuous rotation across all 5 retry attempts fails closed (`incomplete = true`) without duplicates:
        let mut storm_seq = 500_u64;
        let mut storm_hook = || {
            let _ = fs::remove_file(&plain_2);
            let _ = fs::rename(&plain_1, &plain_2);
            let _ = fs::rename(&base, &plain_1);
            storm_seq += 1;
            let payload = format!(
                "{{\"ts\":{storm_seq},\"kind\":\"access\",\"ip\":\"198.51.100.9\",\"host\":\"a.com\",\"method\":\"GET\",\"path\":\"/storm-{storm_seq}\",\"status\":200,\"action\":\"pass_human\"}}\n"
            );
            let _ = fs::write(&base, payload.as_bytes());
        };
        let storm_scan = scan_audit_log_files_internal(
            &logging,
            &AuditQueryFilter::from_query(None, 50, 50),
            None,
            Some(&mut storm_hook),
        );
        assert!(storm_scan.incomplete);
        let mut storm_ts: Vec<u64> = storm_scan.items.iter().map(|r| r.ts).collect();
        let before_dedup = storm_ts.len();
        storm_ts.dedup();
        assert_eq!(storm_ts.len(), before_dedup);

        // 3. Discovery metadata failure (non-directory parent) marks `incomplete = true` even with 0 readable files:
        let not_a_dir_parent = dir.join("regular_parent_blocker");
        assert!(fs::write(&not_a_dir_parent, b"not_a_dir").is_ok());
        let bad_parent_logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: not_a_dir_parent.join("events.jsonl"),
            max_files: 5,
            ..LoggingConfig::default()
        };
        let bad_parent_scan = scan_audit_log_files(
            &bad_parent_logging,
            &AuditQueryFilter::from_query(None, 50, 50),
        );
        assert_eq!(bad_parent_scan.files_count, 0);
        assert!(bad_parent_scan.incomplete);

        // Fresh uncreated parent directory (`NotFound`) remains `incomplete = false`:
        let fresh_logging = LoggingConfig {
            event_log: EventLogMode::File,
            file: dir.join("uncreated_subdir").join("events.jsonl"),
            max_files: 5,
            ..LoggingConfig::default()
        };
        let fresh_scan =
            scan_audit_log_files(&fresh_logging, &AuditQueryFilter::from_query(None, 50, 50));
        assert_eq!(fresh_scan.files_count, 0);
        assert!(!fresh_scan.incomplete);

        let _ = fs::remove_dir_all(&dir);
    }
}
