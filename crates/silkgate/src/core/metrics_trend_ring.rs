//! Fixed-capacity atomic ring buffer (`FixedTrendRing<N>`), Space-Saving heavy-hitter spike
//! attribution (`SpikeTracker`), and wire snapshot types for `24h` and `7d` traffic trends.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::metrics_types::truncate_str;

/// Number of Space-Saving heavy-hitter slots per bucket for dominant spike target attribution.
const SPIKE_CANDIDATE_SLOTS: usize = 3;

/// High-level request disposition recorded into 24-hour and 7-day trend buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrendTrafficKind {
    /// Request was permitted or exempted to the upstream origin.
    Passed,
    /// Visitor challenge (`Silent` WASM or `Checkbox`) was issued.
    Challenged,
    /// Request was blocked (`403`, `429`, failed verification, or invalid `X-Silkgate-Sig`).
    Blocked,
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes u64 by reference"
)]
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Non-empty time-series point exported over `GET /api/metrics` and persisted in `telemetry.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendBucketPoint {
    /// Aligned bucket start Unix timestamp in seconds (`60s` or `3600s` multiple).
    pub ts: u64,
    /// Allowed/forwarded request count during this bucket.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub passed: u64,
    /// Visitor challenges issued during this bucket.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub challenged: u64,
    /// Blocked requests during this bucket.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub blocked: u64,
    /// Passive upstream origin `5xx` or connection errors during this bucket.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub upstream_errors: u64,
    /// Dominant challenged/blocked target (`host/path` or `/path`) observed in this bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_target: Option<String>,
    /// Dominant challenged/blocked source summary (`category · country ASxxxx`) in this bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_source: Option<String>,
}

impl TrendBucketPoint {
    /// Returns `true` when every counter in this bucket is zero.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.passed == 0 && self.challenged == 0 && self.blocked == 0 && self.upstream_errors == 0
    }
}

/// Per-domain 24-hour (`1m`) and 7-day (`1h`) sparse trend series.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteTrendSeriesView {
    /// Chronological non-empty 1-minute buckets over the trailing 24 hours.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minutes_24h: Vec<TrendBucketPoint>,
    /// Chronological non-empty 1-hour buckets over the trailing 7 days.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hours_7d: Vec<TrendBucketPoint>,
}

impl SiteTrendSeriesView {
    /// Returns `true` if both 24-hour and 7-day point vectors are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.minutes_24h.is_empty() && self.hours_7d.is_empty()
    }
}

/// Complete global and per-site traffic trend snapshot shared by `GET /api/metrics` and `telemetry.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrendsSnapshot {
    /// Reference Unix timestamp (seconds) when the snapshot was exported.
    #[serde(default)]
    pub now_unix: u64,
    /// Global 1-minute buckets over the trailing 24 hours (`<= 1,440` chronological points).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub minutes_24h: Vec<TrendBucketPoint>,
    /// Global 1-hour buckets over the trailing 7 days (`<= 168` chronological points).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hours_7d: Vec<TrendBucketPoint>,
    /// Per-domain trend series keyed by normalized site host (`<= 32` configured domains).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sites: BTreeMap<String, SiteTrendSeriesView>,
}

impl TrendsSnapshot {
    /// Returns `true` when no global or per-site trend buckets have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.minutes_24h.is_empty() && self.hours_7d.is_empty() && self.sites.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
struct SpikeCandidate {
    target: String,
    source: String,
    hits: u64,
}

#[derive(Debug, Default)]
struct SpikeTracker {
    candidates: [SpikeCandidate; SPIKE_CANDIDATE_SLOTS],
}

impl SpikeTracker {
    fn clear(&mut self) {
        for slot in &mut self.candidates {
            slot.target.clear();
            slot.source.clear();
            slot.hits = 0;
        }
    }

    fn observe(&mut self, target: &str, source: &str) {
        if target.is_empty() {
            return;
        }
        for slot in &mut self.candidates {
            if slot.hits > 0 && slot.target == target {
                slot.hits = slot.hits.saturating_add(1);
                if !source.is_empty() {
                    source.clone_into(&mut slot.source);
                }
                return;
            }
        }
        for slot in &mut self.candidates {
            if slot.hits == 0 {
                target.clone_into(&mut slot.target);
                source.clone_into(&mut slot.source);
                slot.hits = 1;
                return;
            }
        }
        if let Some(min_slot) = self.candidates.iter_mut().min_by_key(|item| item.hits) {
            target.clone_into(&mut min_slot.target);
            source.clone_into(&mut min_slot.source);
            min_slot.hits = min_slot.hits.saturating_add(1);
        }
    }

    fn top_pair(&self) -> (Option<String>, Option<String>) {
        let Some(best) = self
            .candidates
            .iter()
            .filter(|slot| slot.hits > 0 && !slot.target.is_empty())
            .max_by_key(|slot| slot.hits)
        else {
            return (None, None);
        };
        let top_source = (!best.source.is_empty()).then(|| best.source.clone());
        (Some(best.target.clone()), top_source)
    }

    fn restore(&mut self, top_target: Option<&str>, top_source: Option<&str>, weight: u64) {
        self.clear();
        if let Some(target) = top_target.filter(|text| !text.is_empty())
            && let Some(first) = self.candidates.first_mut()
        {
            first.target = truncate_str(target, 96);
            first.source = truncate_str(top_source.unwrap_or(""), 64);
            first.hits = weight.max(1);
        }
    }
}

#[derive(Debug, Default)]
struct AtomicTrendSlot {
    epoch: AtomicU64,
    passed: AtomicU64,
    challenged: AtomicU64,
    blocked: AtomicU64,
    upstream_errors: AtomicU64,
    rollover_and_spike: Mutex<SpikeTracker>,
}

impl AtomicTrendSlot {
    fn ensure_epoch(&self, aligned_epoch: u64) -> bool {
        let observed = self.epoch.load(Ordering::Acquire);
        if observed == aligned_epoch {
            return true;
        }
        if observed > aligned_epoch {
            return false;
        }
        let mut guard = self.rollover_and_spike.lock();
        let current = self.epoch.load(Ordering::Relaxed);
        if current > aligned_epoch {
            return false;
        }
        if current < aligned_epoch {
            self.passed.store(0, Ordering::Relaxed);
            self.challenged.store(0, Ordering::Relaxed);
            self.blocked.store(0, Ordering::Relaxed);
            self.upstream_errors.store(0, Ordering::Relaxed);
            guard.clear();
            self.epoch.store(aligned_epoch, Ordering::Release);
        }
        true
    }

    fn record_traffic(&self, aligned_epoch: u64, kind: TrendTrafficKind) {
        if aligned_epoch == 0 || !self.ensure_epoch(aligned_epoch) {
            return;
        }
        match kind {
            TrendTrafficKind::Passed => {
                self.passed.fetch_add(1, Ordering::Relaxed);
            }
            TrendTrafficKind::Challenged => {
                self.challenged.fetch_add(1, Ordering::Relaxed);
            }
            TrendTrafficKind::Blocked => {
                self.blocked.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn record_upstream_error(&self, aligned_epoch: u64) {
        if aligned_epoch == 0 || !self.ensure_epoch(aligned_epoch) {
            return;
        }
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }

    fn record_spike(&self, aligned_epoch: u64, target: &str, source: &str) {
        if aligned_epoch == 0 || target.is_empty() || !self.ensure_epoch(aligned_epoch) {
            return;
        }
        let mut guard = self.rollover_and_spike.lock();
        if self.epoch.load(Ordering::Relaxed) == aligned_epoch {
            guard.observe(target, source);
        }
    }

    fn export_if_live(&self, min_epoch: u64) -> Option<TrendBucketPoint> {
        let slot_epoch = self.epoch.load(Ordering::Acquire);
        if slot_epoch == 0 || slot_epoch < min_epoch {
            return None;
        }
        let passed = self.passed.load(Ordering::Relaxed);
        let challenged = self.challenged.load(Ordering::Relaxed);
        let blocked = self.blocked.load(Ordering::Relaxed);
        let upstream_errors = self.upstream_errors.load(Ordering::Relaxed);
        if passed == 0 && challenged == 0 && blocked == 0 && upstream_errors == 0 {
            return None;
        }
        let (top_target, top_source) = if challenged > 0 || blocked > 0 {
            let guard = self.rollover_and_spike.lock();
            if self.epoch.load(Ordering::Relaxed) == slot_epoch {
                guard.top_pair()
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        if self.epoch.load(Ordering::Acquire) != slot_epoch {
            return None;
        }
        Some(TrendBucketPoint {
            ts: slot_epoch,
            passed,
            challenged,
            blocked,
            upstream_errors,
            top_target,
            top_source,
        })
    }

    fn restore_point(&self, aligned_epoch: u64, point: &TrendBucketPoint) {
        let mut guard = self.rollover_and_spike.lock();
        let current = self.epoch.load(Ordering::Relaxed);
        if aligned_epoch < current {
            return;
        }
        if aligned_epoch == current {
            self.passed.fetch_add(point.passed, Ordering::Relaxed);
            self.challenged
                .fetch_add(point.challenged, Ordering::Relaxed);
            self.blocked.fetch_add(point.blocked, Ordering::Relaxed);
            self.upstream_errors
                .fetch_add(point.upstream_errors, Ordering::Relaxed);
            if let Some(target) = point.top_target.as_deref() {
                guard.observe(
                    &truncate_str(target, 96),
                    &truncate_str(point.top_source.as_deref().unwrap_or(""), 64),
                );
            }
            return;
        }
        self.passed.store(point.passed, Ordering::Relaxed);
        self.challenged.store(point.challenged, Ordering::Relaxed);
        self.blocked.store(point.blocked, Ordering::Relaxed);
        self.upstream_errors
            .store(point.upstream_errors, Ordering::Relaxed);
        let weight = point.challenged.saturating_add(point.blocked);
        guard.restore(
            point.top_target.as_deref(),
            point.top_source.as_deref(),
            weight,
        );
        self.epoch.store(aligned_epoch, Ordering::Release);
    }

    fn reset(&self) {
        let mut guard = self.rollover_and_spike.lock();
        self.epoch.store(0, Ordering::Release);
        self.passed.store(0, Ordering::Relaxed);
        self.challenged.store(0, Ordering::Relaxed);
        self.blocked.store(0, Ordering::Relaxed);
        self.upstream_errors.store(0, Ordering::Relaxed);
        guard.clear();
    }
}

#[derive(Debug)]
pub(super) struct FixedTrendRing<const N: usize> {
    bucket_secs: u64,
    horizon_secs: u64,
    slots: Box<[AtomicTrendSlot; N]>,
}

impl<const N: usize> FixedTrendRing<N> {
    pub(super) fn new(bucket_secs: u64, horizon_secs: u64) -> Self {
        let vec_slots: Vec<AtomicTrendSlot> = (0..N).map(|_| AtomicTrendSlot::default()).collect();
        let boxed_slice = vec_slots.into_boxed_slice();
        let slots = match Box::<[AtomicTrendSlot; N]>::try_from(boxed_slice) {
            Ok(arr) => arr,
            Err(_) => Box::new(std::array::from_fn(|_| AtomicTrendSlot::default())),
        };
        Self {
            bucket_secs,
            horizon_secs,
            slots,
        }
    }

    fn align_and_index(&self, now_sec: u64) -> Option<(u64, usize)> {
        if now_sec == 0 || self.bucket_secs == 0 || N == 0 {
            return None;
        }
        let bucket_num = now_sec / self.bucket_secs;
        let aligned = bucket_num.saturating_mul(self.bucket_secs);
        let index = usize::try_from(bucket_num % (N as u64)).ok()?;
        Some((aligned, index))
    }

    fn min_live_epoch(&self, now_sec: u64) -> u64 {
        let aligned_now = (now_sec / self.bucket_secs).saturating_mul(self.bucket_secs);
        let span = self.horizon_secs.saturating_sub(self.bucket_secs);
        aligned_now.saturating_sub(span)
    }

    pub(super) fn record_traffic(&self, now_sec: u64, kind: TrendTrafficKind) {
        if let Some((aligned, idx)) = self.align_and_index(now_sec)
            && let Some(slot) = self.slots.get(idx)
        {
            slot.record_traffic(aligned, kind);
        }
    }

    pub(super) fn record_upstream_error(&self, now_sec: u64) {
        if let Some((aligned, idx)) = self.align_and_index(now_sec)
            && let Some(slot) = self.slots.get(idx)
        {
            slot.record_upstream_error(aligned);
        }
    }

    pub(super) fn record_spike(&self, now_sec: u64, target: &str, source: &str) {
        if let Some((aligned, idx)) = self.align_and_index(now_sec)
            && let Some(slot) = self.slots.get(idx)
        {
            slot.record_spike(aligned, target, source);
        }
    }

    pub(super) fn export_chronological(&self, now_sec: u64) -> Vec<TrendBucketPoint> {
        if now_sec == 0 {
            return Vec::new();
        }
        let min_epoch = self.min_live_epoch(now_sec);
        let mut points: Vec<TrendBucketPoint> = self
            .slots
            .iter()
            .filter_map(|slot| slot.export_if_live(min_epoch))
            .collect();
        points.sort_by_key(|point| point.ts);
        points
    }

    pub(super) fn restore_points(&self, points: &[TrendBucketPoint], now_sec: u64) {
        let min_epoch = if now_sec > 0 {
            self.min_live_epoch(now_sec)
        } else {
            1
        };
        for point in points {
            if point.is_empty() {
                continue;
            }
            if let Some((aligned, idx)) = self.align_and_index(point.ts)
                && aligned >= min_epoch
                && let Some(slot) = self.slots.get(idx)
            {
                slot.restore_point(aligned, point);
            }
        }
    }

    pub(super) fn reset(&self) {
        for slot in self.slots.as_ref() {
            slot.reset();
        }
    }
}
