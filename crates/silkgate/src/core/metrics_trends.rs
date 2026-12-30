//! Global and bounded per-site (`[[sites]]`, `<= 32` domains) `24h` (`1-minute`, `1,440` buckets)
//! and `7d` (`1-hour`, `168` buckets) traffic trend collector and cold-path persistence hooks.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use parking_lot::Mutex;

use super::metrics_trend_ring::FixedTrendRing;
pub use super::metrics_trend_ring::{
    SiteTrendSeriesView, TrendBucketPoint, TrendTrafficKind, TrendsSnapshot,
};
use super::metrics_types::truncate_str;
use super::route_policy::host_pattern_matches;

/// Number of 1-minute buckets retained across the trailing 24-hour window (`24 * 60 = 1,440`).
pub const MINUTES_24H_SLOTS: usize = 1_440;

/// Width in seconds of each 24-hour trend bucket (`60 seconds`).
pub const MINUTE_BUCKET_SECS: u64 = 60;

/// Total retention horizon in seconds for the 1-minute ring (`86,400 seconds`).
pub const WINDOW_24H_SECS: u64 = 86_400;

/// Number of 1-hour buckets retained across the trailing 7-day window (`7 * 24 = 168`).
pub const HOURS_7D_SLOTS: usize = 168;

/// Width in seconds of each 7-day trend bucket (`3,600 seconds`).
pub const HOUR_BUCKET_SECS: u64 = 3_600;

/// Total retention horizon in seconds for the 1-hour ring (`604,800 seconds`).
pub const WINDOW_7D_SECS: u64 = 604_800;

/// Maximum distinct configured site domains tracked independently in per-site trend rings.
pub const MAX_TRACKED_SITE_TRENDS: usize = 32;

#[derive(Debug)]
struct DualHorizonTrendSeries {
    minutes_24h: FixedTrendRing<MINUTES_24H_SLOTS>,
    hours_7d: FixedTrendRing<HOURS_7D_SLOTS>,
}

impl Default for DualHorizonTrendSeries {
    fn default() -> Self {
        Self::new()
    }
}

impl DualHorizonTrendSeries {
    fn new() -> Self {
        Self {
            minutes_24h: FixedTrendRing::new(MINUTE_BUCKET_SECS, WINDOW_24H_SECS),
            hours_7d: FixedTrendRing::new(HOUR_BUCKET_SECS, WINDOW_7D_SECS),
        }
    }

    fn record_traffic(&self, now_sec: u64, kind: TrendTrafficKind) {
        self.minutes_24h.record_traffic(now_sec, kind);
        self.hours_7d.record_traffic(now_sec, kind);
    }

    fn record_upstream_error(&self, now_sec: u64) {
        self.minutes_24h.record_upstream_error(now_sec);
        self.hours_7d.record_upstream_error(now_sec);
    }

    fn record_spike(&self, now_sec: u64, target: &str, source: &str) {
        self.minutes_24h.record_spike(now_sec, target, source);
        self.hours_7d.record_spike(now_sec, target, source);
    }

    fn export_view(&self, now_sec: u64) -> SiteTrendSeriesView {
        SiteTrendSeriesView {
            minutes_24h: self.minutes_24h.export_chronological(now_sec),
            hours_7d: self.hours_7d.export_chronological(now_sec),
        }
    }

    fn restore_view(&self, view: &SiteTrendSeriesView, now_sec: u64) {
        self.minutes_24h.restore_points(&view.minutes_24h, now_sec);
        self.hours_7d.restore_points(&view.hours_7d, now_sec);
    }

    fn reset(&self) {
        self.minutes_24h.reset();
        self.hours_7d.reset();
    }
}

/// Bounded global and per-site `24h` (`1m`) + `7d` (`1h`) traffic trend collector.
#[derive(Debug)]
pub struct TrafficTrendsCollector {
    events_sequence: AtomicU64,
    global: DualHorizonTrendSeries,
    sites: DashMap<String, Arc<DualHorizonTrendSeries>>,
    site_insert_lock: Mutex<Option<HashSet<String>>>,
}

impl Default for TrafficTrendsCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficTrendsCollector {
    /// Creates an empty global and per-site trend collector.
    #[must_use]
    pub fn new() -> Self {
        Self {
            events_sequence: AtomicU64::new(0),
            global: DualHorizonTrendSeries::new(),
            sites: DashMap::with_shard_amount(16),
            site_insert_lock: Mutex::new(None),
        }
    }

    /// Monotonic mutation counter mixed into [`super::metrics::GatewayMetrics::activity_fingerprint`].
    #[must_use]
    pub fn activity_sequence(&self) -> u64 {
        self.events_sequence.load(Ordering::Relaxed)
    }

    /// Records a global request disposition at `now_sec`.
    pub fn record_global_traffic(&self, now_sec: u64, kind: TrendTrafficKind) {
        self.global.record_traffic(now_sec, kind);
        self.events_sequence.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a global upstream `5xx` or connection error at `now_sec`.
    pub fn record_global_upstream_error(&self, now_sec: u64) {
        self.global.record_upstream_error(now_sec);
        self.events_sequence.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a per-site request disposition for an operator-configured `site_key` (`<= 32` sites).
    pub fn record_site_traffic(&self, now_sec: u64, site_key: &str, kind: TrendTrafficKind) {
        if let Some(series) = self.get_or_create_site_series(site_key) {
            series.record_traffic(now_sec, kind);
            self.events_sequence.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a per-site upstream `5xx` or connection error for an operator-configured `site_key`.
    pub fn record_site_upstream_error(&self, now_sec: u64, site_key: &str) {
        if let Some(series) = self.get_or_create_site_series(site_key) {
            series.record_upstream_error(now_sec);
            self.events_sequence.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records dominant target & source spike attribution on challenged or blocked intercepts.
    pub fn record_intercept_spike(
        &self,
        now_sec: u64,
        host: &str,
        path: &str,
        category: &str,
        country: &str,
        asn: Option<u32>,
    ) {
        self.record_intercept_spike_for_site(now_sec, None, host, path, category, country, asn);
    }

    /// Records dominant target & source spike attribution, optionally creating/updating `explicit_site_key`.
    #[expect(
        clippy::too_many_arguments,
        reason = "Internal zero-allocation spike recorder passing borrowed intercept fields directly"
    )]
    pub fn record_intercept_spike_for_site(
        &self,
        now_sec: u64,
        explicit_site_key: Option<&str>,
        host: &str,
        path: &str,
        category: &str,
        country: &str,
        asn: Option<u32>,
    ) {
        let global_target = if host.is_empty() {
            truncate_str(path, 96)
        } else {
            truncate_str(&format!("{host}{path}"), 96)
        };
        let source = format_spike_source(category, country, asn);
        self.global.record_spike(now_sec, &global_target, &source);

        let local_path = truncate_str(path, 96);
        if let Some(site_key) = explicit_site_key
            && let Some(series) = self.get_or_create_site_series(site_key)
        {
            series.record_spike(now_sec, &local_path, &source);
        } else if !host.is_empty() {
            let lower_host = host.to_ascii_lowercase();
            if let Some(existing_site) = self.sites.get(lower_host.as_str()) {
                existing_site.record_spike(now_sec, &local_path, &source);
            } else {
                let mut best_match: Option<(usize, Arc<DualHorizonTrendSeries>)> = None;
                for entry in &self.sites {
                    let key = entry.key();
                    if key.starts_with("*.")
                        && host_pattern_matches(key, &lower_host)
                        && best_match.as_ref().is_none_or(|(len, _)| key.len() > *len)
                    {
                        best_match = Some((key.len(), Arc::clone(entry.value())));
                    }
                }
                if let Some((_, series)) = best_match {
                    series.record_spike(now_sec, &local_path, &source);
                }
            }
        }
        self.events_sequence.fetch_add(1, Ordering::Relaxed);
    }

    /// Removes site trend rings whose keys are no longer present in `active_site_keys` after a hot
    /// reload and updates the admission set so stale in-flight requests cannot resurrect removed rings.
    pub fn reconcile_configured_sites(&self, active_site_keys: &[String]) {
        let mut guard = self.site_insert_lock.lock();
        let allowed: HashSet<String> = active_site_keys
            .iter()
            .map(|raw| truncate_str(&raw.trim().to_ascii_lowercase(), 255))
            .filter(|clean| !clean.is_empty())
            .collect();
        self.sites.retain(|key, _| allowed.contains(key));
        *guard = Some(allowed);
        self.events_sequence.fetch_add(1, Ordering::Relaxed);
    }

    /// Exports all live global and per-site trend points within the trailing `24h` and `7d` horizons.
    #[must_use]
    pub fn snapshot_at(&self, now_sec: u64) -> TrendsSnapshot {
        let global_view = self.global.export_view(now_sec);
        let mut sites = BTreeMap::new();
        for entry in &self.sites {
            let site_view = entry.value().export_view(now_sec);
            if !site_view.is_empty() {
                sites.insert(entry.key().clone(), site_view);
            }
        }
        TrendsSnapshot {
            now_unix: now_sec,
            minutes_24h: global_view.minutes_24h,
            hours_7d: global_view.hours_7d,
            sites,
        }
    }

    /// Restores persisted global and per-site trend points at `now_sec`, discarding expired buckets.
    pub fn restore_at(&self, saved: &TrendsSnapshot, now_sec: u64) {
        self.clear();
        let effective_now = if now_sec > 0 { now_sec } else { saved.now_unix };
        self.global.restore_view(
            &SiteTrendSeriesView {
                minutes_24h: saved.minutes_24h.clone(),
                hours_7d: saved.hours_7d.clone(),
            },
            effective_now,
        );
        let allowed_snapshot = self.site_insert_lock.lock().clone();
        for (site_host, site_view) in saved.sites.iter().take(MAX_TRACKED_SITE_TRENDS) {
            let clean_key = truncate_str(&site_host.trim().to_ascii_lowercase(), 255);
            if clean_key.is_empty() || site_view.is_empty() {
                continue;
            }
            if let Some(allowed) = &allowed_snapshot
                && !allowed.contains(&clean_key)
            {
                continue;
            }
            let series = Arc::new(DualHorizonTrendSeries::new());
            series.restore_view(site_view, effective_now);
            self.sites.insert(clean_key, series);
        }
        self.events_sequence.fetch_add(1, Ordering::Relaxed);
    }

    /// Zeroes all global and per-site trend rings (used on manual telemetry reset).
    pub fn clear(&self) {
        self.global.reset();
        self.sites.clear();
        self.events_sequence.fetch_add(1, Ordering::Relaxed);
    }

    fn get_or_create_site_series(&self, raw_site_key: &str) -> Option<Arc<DualHorizonTrendSeries>> {
        let trimmed = raw_site_key.trim();
        if trimmed.is_empty() {
            return None;
        }
        let normalized = truncate_str(&trimmed.to_ascii_lowercase(), 255);
        if let Some(existing) = self.sites.get(normalized.as_str()) {
            return Some(Arc::clone(existing.value()));
        }
        let guard = self.site_insert_lock.lock();
        if let Some(existing) = self.sites.get(normalized.as_str()) {
            return Some(Arc::clone(existing.value()));
        }
        if let Some(allowed) = guard.as_ref()
            && !allowed.contains(&normalized)
        {
            return None;
        }
        if self.sites.len() >= MAX_TRACKED_SITE_TRENDS {
            let now_sec = super::metrics_types::current_unix_sec();
            let empty_key = self
                .sites
                .iter()
                .find(|entry| entry.value().export_view(now_sec).is_empty())
                .map(|entry| entry.key().clone());
            let stale = empty_key?;
            self.sites.remove(&stale);
        }
        let series = Arc::new(DualHorizonTrendSeries::new());
        self.sites.insert(normalized, Arc::clone(&series));
        Some(series)
    }
}

fn format_spike_source(category: &str, country: &str, asn: Option<u32>) -> String {
    let mut text = String::with_capacity(48);
    text.push_str(category.trim());
    let clean_country = country.trim();
    if !clean_country.is_empty() || asn.is_some() {
        if !text.is_empty() {
            text.push_str(" · ");
        }
        if !clean_country.is_empty() {
            text.push_str(clean_country);
            if asn.is_some() {
                text.push(' ');
            }
        }
        if let Some(num) = asn {
            text.push_str("AS");
            let mut buf = itoa::Buffer::new();
            text.push_str(buf.format(num));
        }
    }
    truncate_str(&text, 64)
}
