//! Cold-path bounded `0600` atomic snapshot persistence (`telemetry.json`) for [`GatewayMetrics`].
//!
//! Keeps the request hot path 100% free of disk I/O and serialization: cumulative counters and the
//! 200-entry real-IP intercept log are flushed asynchronously every `30 s` only when activity has
//! changed, immediately upon manual operator reset, and once on graceful `SIGTERM`/`SIGINT` exit.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::core::metrics::GatewayMetrics;
use crate::core::metrics_persist::PersistedTelemetry;

/// Background dirty-check flush cadence (`30 seconds`; zero disk writes while traffic is idle).
const PERIODIC_FLUSH_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum snapshot file size accepted on startup and guaranteed by writer (`24 MiB` ceiling
/// accommodating global + 32 fully saturated `24h`/`7d` per-site trend rings with spike metadata in every bucket).
const MAX_SNAPSHOT_FILE_BYTES: u64 = 24 * 1024 * 1024;

/// Cold-path atomic disk snapshot manager for [`GatewayMetrics`].
#[derive(Debug)]
pub struct TelemetrySnapshotStore {
    file_path: Option<PathBuf>,
    last_flushed_fingerprint: AtomicU64,
    temp_sequence: AtomicU64,
    write_lock: Mutex<()>,
}

impl TelemetrySnapshotStore {
    /// Creates an ephemeral non-persisting store (used by standalone in-memory tests).
    #[must_use]
    pub fn in_memory() -> Arc<Self> {
        Arc::new(Self {
            file_path: None,
            last_flushed_fingerprint: AtomicU64::new(0),
            temp_sequence: AtomicU64::new(0),
            write_lock: Mutex::new(()),
        })
    }

    /// Opens `path`, restoring any existing cumulative snapshot into `metrics` on a best-effort basis
    /// (corrupt or unreadable files log a warning and start clean without blocking gateway startup).
    #[must_use]
    pub fn open_and_restore(path: PathBuf, metrics: &GatewayMetrics) -> Arc<Self> {
        if path.is_file() {
            match read_bounded_snapshot(&path) {
                Ok(saved) => metrics.restore_persisted(saved),
                Err(err) => {
                    eprintln!(
                        "warning: ignoring unreadable telemetry snapshot `{}` ({err}); starting fresh",
                        path.display()
                    );
                }
            }
        }
        let initial_fp = metrics.activity_fingerprint();
        Arc::new(Self {
            file_path: Some(path),
            last_flushed_fingerprint: AtomicU64::new(initial_fp),
            temp_sequence: AtomicU64::new(1),
            write_lock: Mutex::new(()),
        })
    }

    /// Flushes `metrics` atomically (`0600` permissions) only if cumulative activity changed since
    /// the last flush. Returns `Ok(false)` with zero allocations or syscalls when unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if serializing or writing the temporary snapshot file fails.
    pub fn flush_if_dirty(&self, metrics: &GatewayMetrics) -> Result<bool, io::Error> {
        let Some(target_path) = &self.file_path else {
            return Ok(false);
        };
        let current_fp = metrics.activity_fingerprint();
        if current_fp == self.last_flushed_fingerprint.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rechecked_fp = metrics.activity_fingerprint();
        if rechecked_fp == self.last_flushed_fingerprint.load(Ordering::Relaxed) {
            return Ok(false);
        }
        self.write_snapshot_locked(target_path, metrics, rechecked_fp)?;
        Ok(true)
    }

    /// Unconditionally persists the current `metrics` state to disk (used after manual operator reset).
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if atomic file replacement fails.
    pub fn force_flush(&self, metrics: &GatewayMetrics) -> Result<(), io::Error> {
        let Some(target_path) = &self.file_path else {
            return Ok(());
        };
        let _guard = self
            .write_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fp = metrics.activity_fingerprint();
        self.write_snapshot_locked(target_path, metrics, fp)
    }

    fn write_snapshot_locked(
        &self,
        target_path: &Path,
        metrics: &GatewayMetrics,
        fingerprint: u64,
    ) -> Result<(), io::Error> {
        let mut exported = metrics.export_persisted();
        let mut encoded = serde_json::to_vec(&exported)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT_FILE_BYTES {
            for site_series in exported.trends.sites.values_mut() {
                for bucket in &mut site_series.minutes_24h {
                    bucket.top_target = None;
                    bucket.top_source = None;
                }
                for bucket in &mut site_series.hours_7d {
                    bucket.top_target = None;
                    bucket.top_source = None;
                }
            }
            encoded = serde_json::to_vec(&exported)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }
        if u64::try_from(encoded.len()).unwrap_or(u64::MAX) > MAX_SNAPSHOT_FILE_BYTES {
            exported.trends.sites.clear();
            encoded = serde_json::to_vec(&exported)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        }

        if let Some(parent) = target_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let seq = self.temp_sequence.fetch_add(1, Ordering::Relaxed);
        let file_name = target_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("telemetry.json");
        let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
        let tmp_path = target_path.with_file_name(tmp_name);

        let write_result = (|| -> Result<(), io::Error> {
            let mut open_opts = OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600);
            }
            let mut file = open_opts.open(&tmp_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            }
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, target_path)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        } else {
            self.last_flushed_fingerprint
                .store(fingerprint, Ordering::Relaxed);
        }
        write_result
    }
}

/// Spawns the cold-path `30 s` dirty-checking snapshot task and flushes once upon `shutdown_rx`.
pub fn spawn_telemetry_flush_loop(
    store: Arc<TelemetrySnapshotStore>,
    metrics: Arc<GatewayMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PERIODIC_FLUSH_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick right after startup restoration.
        ticker.tick().await;

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        let _ = store.flush_if_dirty(&metrics);
                        return;
                    }
                }
                _ = ticker.tick() => {
                    let store_ref = Arc::clone(&store);
                    let metrics_ref = Arc::clone(&metrics);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = store_ref.flush_if_dirty(&metrics_ref);
                    })
                    .await;
                }
            }
        }
    })
}

fn read_bounded_snapshot(path: &Path) -> Result<PersistedTelemetry, io::Error> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_SNAPSHOT_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "telemetry snapshot exceeds 24 MiB ceiling",
        ));
    }
    let bytes = fs::read(path)?;
    serde_json::from_slice::<PersistedTelemetry>(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bots::CrawlerKind;
    use silkgate_proto::BotAction;

    #[test]
    fn snapshot_store_skips_idle_flushes_writes_0600_and_restores_across_restarts() {
        let unique = format!(
            "sg-tel-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = std::env::temp_dir().join(unique);
        let snap_path = dir.join("telemetry.json");

        let metrics1 = GatewayMetrics::new();
        let store1 = TelemetrySnapshotStore::open_and_restore(snap_path.clone(), &metrics1);
        assert_eq!(store1.flush_if_dirty(&metrics1).ok(), Some(false));
        assert!(!snap_path.exists());

        metrics1.record_crawler(CrawlerKind::AiTraining, BotAction::Deny);
        assert_eq!(store1.flush_if_dirty(&metrics1).ok(), Some(true));
        assert_eq!(store1.flush_if_dirty(&metrics1).ok(), Some(false));
        assert!(snap_path.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&snap_path).map_or(0, |m| m.permissions().mode() & 0o777);
            assert_eq!(mode, 0o600);
        }

        let metrics2 = GatewayMetrics::new();
        let store2 = TelemetrySnapshotStore::open_and_restore(snap_path.clone(), &metrics2);
        assert_eq!(metrics2.snapshot().ai_training.denied, 1);

        let reset_snap = metrics2.reset_cumulative();
        assert_eq!(reset_snap.ai_training.denied, 0);
        assert!(store2.force_flush(&metrics2).is_ok());

        let metrics3 = GatewayMetrics::new();
        let _store3 = TelemetrySnapshotStore::open_and_restore(snap_path, &metrics3);
        assert_eq!(metrics3.snapshot().ai_training.denied, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    fn aligned_test_clock(minute_secs: u64, hour_secs: u64) -> (u64, u64) {
        let mut now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(1_780_500_000, |d| d.as_secs());
        if now % minute_secs >= 55 {
            std::thread::sleep(Duration::from_secs(minute_secs - (now % minute_secs) + 1));
            now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(now + 6, |d| d.as_secs());
        }
        (
            (now / minute_secs) * minute_secs,
            (now / hour_secs) * hour_secs,
        )
    }

    #[test]
    fn full_32_site_trend_rings_persist_to_disk_and_restore_through_bounded_reader() {
        use crate::core::metrics::TrendTrafficKind;
        use crate::core::metrics_trends::{
            HOUR_BUCKET_SECS, MAX_TRACKED_SITE_TRENDS, MINUTE_BUCKET_SECS,
        };

        let unique = format!(
            "sg-tel-full-32-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        );
        let dir = std::env::temp_dir().join(unique);
        let snap_path = dir.join("telemetry-full.json");
        let (aligned_min, aligned_hr) = aligned_test_clock(MINUTE_BUCKET_SECS, HOUR_BUCKET_SECS);

        let writer_metrics = GatewayMetrics::new();
        writer_metrics.inc_human_passed_at(aligned_min);
        let max_path = format!("/api/v2/{}", "segment-".repeat(14));
        let max_ua = "GPTBot/1.2";
        let max_category = "ai_training_distributed_scraper_";
        let net = crate::core::asn::IpNetworkIdentity {
            asn: Some(u32::MAX),
            as_org: String::from("Hetzner Online Autonomous Infrastructure Provider"),
            country_code: String::from("EU01"),
            is_datacenter: true,
        };
        let site_names: Vec<String> = (0..MAX_TRACKED_SITE_TRENDS)
            .map(|site_idx| format!("tenant-{site_idx:02}.prod.example.com"))
            .collect();
        for slot in 0..1_440_u64 {
            let ts = aligned_min.saturating_sub(slot * MINUTE_BUCKET_SECS);
            writer_metrics.inc_policy_denied_at(ts);
            for site in &site_names {
                writer_metrics.record_site_trend_at(ts, site, TrendTrafficKind::Passed);
                writer_metrics.record_site_trend_at(ts, site, TrendTrafficKind::Challenged);
                writer_metrics.record_site_trend_at(ts, site, TrendTrafficKind::Blocked);
                writer_metrics.record_site_upstream_error_at(ts, site);
                let _ = writer_metrics.record_intercept_for_site(
                    crate::core::metrics::InterceptEvent {
                        timestamp_unix: ts,
                        client_ip: "198.51.100.200",
                        host: site,
                        method: "POST",
                        path: &max_path,
                        user_agent: max_ua,
                        category: max_category,
                        reason: "bot_category_policy",
                        action: "deny_403",
                        network: Some(&net),
                    },
                    Some(site),
                );
            }
        }
        for slot in 24..168_u64 {
            let ts = aligned_hr.saturating_sub(slot * HOUR_BUCKET_SECS);
            writer_metrics.inc_policy_denied_at(ts);
            for site in &site_names {
                writer_metrics.record_site_trend_at(ts, site, TrendTrafficKind::Passed);
                writer_metrics.record_site_trend_at(ts, site, TrendTrafficKind::Blocked);
                writer_metrics.record_site_upstream_error_at(ts, site);
                let _ = writer_metrics.record_intercept_for_site(
                    crate::core::metrics::InterceptEvent {
                        timestamp_unix: ts,
                        client_ip: "198.51.100.200",
                        host: site,
                        method: "POST",
                        path: &max_path,
                        user_agent: max_ua,
                        category: max_category,
                        reason: "bot_category_policy",
                        action: "deny_403",
                        network: Some(&net),
                    },
                    Some(site),
                );
            }
        }

        let store =
            TelemetrySnapshotStore::open_and_restore(snap_path.clone(), &GatewayMetrics::new());
        assert!(store.force_flush(&writer_metrics).is_ok());

        let file_len = fs::metadata(&snap_path).map_or(0, |m| m.len());
        assert!(
            file_len > 10 * 1024 * 1024 && file_len <= MAX_SNAPSHOT_FILE_BYTES,
            "expected full 32-site max-spike snapshot between 10 MiB and 24 MiB, got {file_len} B"
        );

        let restored_metrics = GatewayMetrics::new();
        let _reopened = TelemetrySnapshotStore::open_and_restore(snap_path, &restored_metrics);
        let writer_snap = writer_metrics.trends_snapshot_at(aligned_min);
        let restored_trends = restored_metrics.trends_snapshot_at(aligned_min);
        assert_eq!(restored_metrics.snapshot().human_passed_total, 1);
        assert_eq!(restored_trends.minutes_24h, writer_snap.minutes_24h);
        assert_eq!(restored_trends.hours_7d, writer_snap.hours_7d);
        assert_eq!(restored_trends.sites.len(), MAX_TRACKED_SITE_TRENDS);
        for (site_key, expected_view) in &writer_snap.sites {
            let actual_view = restored_trends.sites.get(site_key);
            assert_eq!(
                actual_view,
                Some(expected_view),
                "every 1m/1h bucket counter and spike target/source must restore identically for {site_key}"
            );
        }
        let expected_max_source = "ai_training_distributed_scraper_ · EU01 AS4294967295";
        assert_eq!(expected_max_source.len(), 53);
        let spike_bucket = restored_trends
            .sites
            .get("tenant-00.prod.example.com")
            .and_then(|s| s.minutes_24h.last());
        assert!(spike_bucket.is_some_and(|b| {
            b.passed == 1
                && b.challenged == 1
                && b.blocked == 1
                && b.upstream_errors == 1
                && b.top_target.as_deref().is_some_and(|t| t.len() == 96)
                && b.top_source.as_deref() == Some(expected_max_source)
        }));
        assert_eq!(restored_trends.minutes_24h.len(), 1_440);
        assert!(restored_trends.hours_7d.len() >= 167);
        assert!(
            restored_trends.minutes_24h.iter().all(|b| b
                .top_target
                .as_deref()
                .is_some_and(|t| t.len() == 96)
                && b.top_source.as_deref() == Some(expected_max_source))
                && restored_trends.hours_7d.iter().all(|b| b
                    .top_target
                    .as_deref()
                    .is_some_and(|t| t.len() == 96)
                    && b.top_source.as_deref() == Some(expected_max_source)),
            "global 24h and 7d rings must also retain max-length 96B target and 53B max source in every bucket"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
