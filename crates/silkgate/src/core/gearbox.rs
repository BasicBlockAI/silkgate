//! Experimental opt-in Origin-Aware Auto-Gearbox (`Dual-EWMA` + new-flow attribution + Schmitt trigger).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

pub use super::gearbox_types::{GearboxGear, GearboxSensitivity, GearboxTelemetrySnapshot};

const RING_SLOTS: usize = 16;
const FAST_WINDOW_SECS: u64 = 10;
const LATENCY_NOISE_FLOOR_US: u64 = 25_000;
const WARMUP_MIN_ORIGIN_SAMPLES: u64 = 100;
const MIN_ORIGIN_REQS_IN_WINDOW: u64 = 10;
const MIN_NEW_EVENTS_IN_WINDOW: u64 = 20;
const MIN_NEW_FLOW_SHARE_BPS: u64 = 1_500;
const ESCALATE_CONFIRM_SECS: u32 = 3;
const MIN_ESCALATED_HOLD_SECS: u64 = 20;
const RECOVER_CONFIRM_SECS: u32 = 15;
const STRESS_THRESHOLD_BPS: u64 = 10_000;
const HYSTERESIS_RECOVER_BPS: u64 = 5_000;

#[derive(Debug, Default)]
struct SecondBucket {
    epoch_sec: AtomicU64,
    origin_requests: AtomicU64,
    origin_errors: AtomicU64,
    origin_latency_us_sum: AtomicU64,
    existing_human_hits: AtomicU64,
    new_visitor_events: AtomicU64,
}

impl SecondBucket {
    fn prepare_for_second(&self, now_sec: u64) {
        let prev = self.epoch_sec.load(Ordering::Relaxed);
        if prev != now_sec
            && self
                .epoch_sec
                .compare_exchange(prev, now_sec, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.origin_requests.store(0, Ordering::Relaxed);
            self.origin_errors.store(0, Ordering::Relaxed);
            self.origin_latency_us_sum.store(0, Ordering::Relaxed);
            self.existing_human_hits.store(0, Ordering::Relaxed);
            self.new_visitor_events.store(0, Ordering::Relaxed);
        }
    }
}

#[derive(Debug)]
struct ControlState {
    gear: GearboxGear,
    total_origin_samples: u64,
    baseline_latency_us: u64,
    baseline_new_events_10s: u64,
    last_fast_latency_us: u64,
    last_fast_error_bps: u64,
    last_stress_bps: u64,
    overload_streak_secs: u32,
    healthy_streak_secs: u32,
    entered_escalated_sec: u64,
}

impl Default for ControlState {
    fn default() -> Self {
        Self {
            gear: GearboxGear::Normal,
            total_origin_samples: 0,
            baseline_latency_us: LATENCY_NOISE_FLOOR_US,
            baseline_new_events_10s: 10,
            last_fast_latency_us: 0,
            last_fast_error_bps: 0,
            last_stress_bps: 0,
            overload_streak_secs: 0,
            healthy_streak_secs: 0,
            entered_escalated_sec: 0,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct WindowTotals {
    origin_reqs: u64,
    origin_errors: u64,
    origin_latency_us_sum: u64,
    existing_human_hits: u64,
    new_visitor_events: u64,
}

/// Lock-free per-request collector paired with a `1 Hz` Dual-EWMA Schmitt-trigger controller.
#[derive(Debug)]
pub struct AutoGearbox {
    buckets: [SecondBucket; RING_SLOTS],
    enabled_flag: AtomicBool,
    sensitivity_code: AtomicU8,
    active_gear: AtomicU8,
    last_tick_sec: AtomicU64,
    auto_escalations_total: AtomicU64,
    control: Mutex<ControlState>,
}

impl Default for AutoGearbox {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoGearbox {
    /// Creates a fresh opt-in `AutoGearbox` in `D1 Normal` gear (`enabled = false`).
    #[must_use]
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| SecondBucket::default()),
            enabled_flag: AtomicBool::new(false),
            sensitivity_code: AtomicU8::new(1),
            active_gear: AtomicU8::new(GearboxGear::Normal.to_u8()),
            last_tick_sec: AtomicU64::new(0),
            auto_escalations_total: AtomicU64::new(0),
            control: Mutex::new(ControlState::default()),
        }
    }

    /// Synchronizes runtime `[gearbox]` configuration flags on the request path.
    pub fn sync_config(&self, enabled: bool, sensitivity: GearboxSensitivity) {
        let was_enabled = self.enabled_flag.swap(enabled, Ordering::Relaxed);
        let code = match sensitivity {
            GearboxSensitivity::Relaxed => 0,
            GearboxSensitivity::Balanced => 1,
            GearboxSensitivity::Strict => 2,
        };
        self.sensitivity_code.store(code, Ordering::Relaxed);
        if was_enabled && !enabled {
            self.active_gear
                .store(GearboxGear::Normal.to_u8(), Ordering::Relaxed);
            let mut state = self
                .control
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.gear = GearboxGear::Normal;
            state.overload_streak_secs = 0;
            state.healthy_streak_secs = 0;
        }
    }

    /// Records a completed non-streaming (`!SSE` and `!WebSocket`) upstream origin response.
    pub fn record_origin_sample(&self, now_sec: u64, latency_us: u64, is_server_error: bool) {
        let Some(bucket) = self.bucket_for(now_sec) else {
            return;
        };
        bucket.origin_requests.fetch_add(1, Ordering::Relaxed);
        bucket
            .origin_latency_us_sum
            .fetch_add(latency_us, Ordering::Relaxed);
        if is_server_error {
            bucket.origin_errors.fetch_add(1, Ordering::Relaxed);
        }
        self.maybe_advance_tick(now_sec);
    }

    /// Records an authenticated request from an already-verified pass-cookie holder.
    pub fn record_existing_human_hit(&self, now_sec: u64) {
        if let Some(bucket) = self.bucket_for(now_sec) {
            bucket.existing_human_hits.fetch_add(1, Ordering::Relaxed);
        }
        self.maybe_advance_tick(now_sec);
    }

    /// Records an unverified visitor challenge issuance or newly minted pass-cookie event.
    pub fn record_new_visitor_event(&self, now_sec: u64) {
        if let Some(bucket) = self.bucket_for(now_sec) {
            bucket.new_visitor_events.fetch_add(1, Ordering::Relaxed);
        }
        self.maybe_advance_tick(now_sec);
    }

    /// Evaluates the effective transmission gear in `~2 ns` (`Normal` whenever `enabled == false`).
    #[must_use]
    pub fn effective_gear(
        &self,
        enabled: bool,
        sensitivity: GearboxSensitivity,
        now_sec: u64,
    ) -> GearboxGear {
        self.sync_config(enabled, sensitivity);
        if !enabled {
            return GearboxGear::Normal;
        }
        self.maybe_advance_tick(now_sec);
        GearboxGear::from_u8(self.active_gear.load(Ordering::Relaxed))
    }

    /// Captures a read-only telemetry snapshot for `/api/metrics`, Prometheus, and `silkgate top`.
    #[must_use]
    pub fn snapshot(&self) -> GearboxTelemetrySnapshot {
        let enabled = self.enabled_flag.load(Ordering::Relaxed);
        let state = self
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        GearboxTelemetrySnapshot {
            enabled,
            active_gear: if enabled {
                state.gear
            } else {
                GearboxGear::Normal
            },
            origin_stress_pct: state.last_stress_bps / 100,
            baseline_latency_ms: state.baseline_latency_us / 1_000,
            fast_latency_ms: state.last_fast_latency_us / 1_000,
            fast_error_rate_bps: state.last_fast_error_bps,
            auto_escalations_total: self.auto_escalations_total.load(Ordering::Relaxed),
        }
    }

    fn bucket_for(&self, now_sec: u64) -> Option<&SecondBucket> {
        let slot_idx = usize::try_from(now_sec % (RING_SLOTS as u64)).unwrap_or(0);
        let bucket = self.buckets.get(slot_idx)?;
        bucket.prepare_for_second(now_sec);
        Some(bucket)
    }

    fn current_sensitivity(&self) -> GearboxSensitivity {
        match self.sensitivity_code.load(Ordering::Relaxed) {
            0 => GearboxSensitivity::Relaxed,
            2 => GearboxSensitivity::Strict,
            _ => GearboxSensitivity::Balanced,
        }
    }

    fn sum_fast_window(&self, completed_through_sec: u64) -> WindowTotals {
        let mut totals = WindowTotals {
            origin_reqs: 0,
            origin_errors: 0,
            origin_latency_us_sum: 0,
            existing_human_hits: 0,
            new_visitor_events: 0,
        };
        for bucket in &self.buckets {
            let sec = bucket.epoch_sec.load(Ordering::Relaxed);
            if sec > 0
                && sec <= completed_through_sec
                && completed_through_sec.saturating_sub(sec) < FAST_WINDOW_SECS
            {
                totals.origin_reqs = totals
                    .origin_reqs
                    .saturating_add(bucket.origin_requests.load(Ordering::Relaxed));
                totals.origin_errors = totals
                    .origin_errors
                    .saturating_add(bucket.origin_errors.load(Ordering::Relaxed));
                totals.origin_latency_us_sum = totals
                    .origin_latency_us_sum
                    .saturating_add(bucket.origin_latency_us_sum.load(Ordering::Relaxed));
                totals.existing_human_hits = totals
                    .existing_human_hits
                    .saturating_add(bucket.existing_human_hits.load(Ordering::Relaxed));
                totals.new_visitor_events = totals
                    .new_visitor_events
                    .saturating_add(bucket.new_visitor_events.load(Ordering::Relaxed));
            }
        }
        totals
    }

    /// Advances the `1 Hz` controller using completed seconds (`<= now_sec - 1`) so partial
    /// sub-second buckets never skew rates, stepping multiple seconds cleanly if traffic was idle.
    pub fn maybe_advance_tick(&self, now_sec: u64) {
        let completed_sec = now_sec.saturating_sub(1);
        if completed_sec == 0 {
            return;
        }
        let prev_tick = self.last_tick_sec.load(Ordering::Relaxed);
        if completed_sec <= prev_tick {
            return;
        }
        if self
            .last_tick_sec
            .compare_exchange(
                prev_tick,
                completed_sec,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return;
        }

        let start_sec = if prev_tick == 0 {
            completed_sec
        } else {
            (prev_tick + 1).max(completed_sec.saturating_sub(30))
        };

        let sensitivity = self.current_sensitivity();
        let enabled = self.enabled_flag.load(Ordering::Relaxed);
        let mut state = self
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for sec in start_sec..=completed_sec {
            let latest_sec_reqs = self.completed_second_origin_reqs(sec);
            state.total_origin_samples = state.total_origin_samples.saturating_add(latest_sec_reqs);
            let window = self.sum_fast_window(sec);
            self.step_one_second(&mut state, window, sensitivity, enabled, sec);
        }
        self.active_gear
            .store(state.gear.to_u8(), Ordering::Relaxed);
    }

    fn completed_second_origin_reqs(&self, target_sec: u64) -> u64 {
        let idx = usize::try_from(target_sec % (RING_SLOTS as u64)).unwrap_or(0);
        let Some(bucket) = self.buckets.get(idx) else {
            return 0;
        };
        if bucket.epoch_sec.load(Ordering::Relaxed) == target_sec {
            bucket.origin_requests.load(Ordering::Relaxed)
        } else {
            0
        }
    }

    fn step_one_second(
        &self,
        state: &mut ControlState,
        window: WindowTotals,
        sensitivity: GearboxSensitivity,
        enabled: bool,
        sec: u64,
    ) {
        let fast_avg_latency_us = window
            .origin_latency_us_sum
            .checked_div(window.origin_reqs)
            .unwrap_or(0);
        let fast_error_bps = window
            .origin_errors
            .saturating_mul(10_000)
            .checked_div(window.origin_reqs)
            .unwrap_or(0);

        let (latency_stress_bps, error_stress_bps) =
            if window.origin_reqs >= MIN_ORIGIN_REQS_IN_WINDOW {
                let err_stress = fast_error_bps
                    .saturating_mul(10_000)
                    .checked_div(sensitivity.error_threshold_bps())
                    .unwrap_or(0);
                let lat_stress = if state.total_origin_samples >= WARMUP_MIN_ORIGIN_SAMPLES {
                    let effective_base = state.baseline_latency_us.max(LATENCY_NOISE_FLOOR_US);
                    let threshold_us =
                        effective_base.saturating_mul(sensitivity.latency_multiplier_pct()) / 100;
                    fast_avg_latency_us
                        .saturating_mul(10_000)
                        .checked_div(threshold_us.max(1))
                        .unwrap_or(0)
                } else {
                    0
                };
                (lat_stress, err_stress)
            } else {
                (0, 0)
            };

        let origin_stress_bps = latency_stress_bps.max(error_stress_bps);
        state.last_fast_latency_us = fast_avg_latency_us;
        state.last_fast_error_bps = fast_error_bps;
        state.last_stress_bps = origin_stress_bps;

        let effective_base_new = state.baseline_new_events_10s.max(10);
        let surge_ratio_pct = window
            .new_visitor_events
            .saturating_mul(100)
            .checked_div(effective_base_new)
            .unwrap_or(0);
        let total_traffic = window
            .new_visitor_events
            .saturating_add(window.existing_human_hits);
        let new_share_bps = window
            .new_visitor_events
            .saturating_mul(10_000)
            .checked_div(total_traffic.max(1))
            .unwrap_or(0);
        let has_new_surge = window.new_visitor_events >= MIN_NEW_EVENTS_IN_WINDOW
            && surge_ratio_pct >= sensitivity.new_surge_multiplier_pct()
            && new_share_bps >= MIN_NEW_FLOW_SHARE_BPS;

        if !enabled {
            state.gear = GearboxGear::Normal;
            state.overload_streak_secs = 0;
            state.healthy_streak_secs = 0;
            update_slow_baselines(state, window, fast_avg_latency_us, origin_stress_bps);
            return;
        }

        match state.gear {
            GearboxGear::Normal => {
                if origin_stress_bps >= STRESS_THRESHOLD_BPS && has_new_surge {
                    state.overload_streak_secs = state.overload_streak_secs.saturating_add(1);
                    if state.overload_streak_secs >= ESCALATE_CONFIRM_SECS {
                        state.gear = GearboxGear::Escalated;
                        state.entered_escalated_sec = sec;
                        state.overload_streak_secs = 0;
                        state.healthy_streak_secs = 0;
                        self.auto_escalations_total.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    state.overload_streak_secs = 0;
                    update_slow_baselines(state, window, fast_avg_latency_us, origin_stress_bps);
                }
            }
            GearboxGear::Escalated => {
                if sec.saturating_sub(state.entered_escalated_sec) < MIN_ESCALATED_HOLD_SECS {
                    return;
                }
                if origin_stress_bps < HYSTERESIS_RECOVER_BPS {
                    state.healthy_streak_secs = state.healthy_streak_secs.saturating_add(1);
                    if state.healthy_streak_secs >= RECOVER_CONFIRM_SECS {
                        state.gear = GearboxGear::Normal;
                        state.healthy_streak_secs = 0;
                        state.overload_streak_secs = 0;
                    }
                } else {
                    state.healthy_streak_secs = 0;
                }
            }
        }
    }
}

/// Updates slow steady-state baselines (`~5 min` EWMA) ONLY when the origin is healthy (`S_origin < 1.0`)
/// so prolonged attacks can never poison `baseline_latency_us` or `baseline_new_events_10s`.
fn update_slow_baselines(
    state: &mut ControlState,
    window: WindowTotals,
    fast_avg_latency_us: u64,
    origin_stress_bps: u64,
) {
    if origin_stress_bps >= STRESS_THRESHOLD_BPS {
        return;
    }
    if window.origin_reqs > 0 {
        let clamped_sample = fast_avg_latency_us.max(LATENCY_NOISE_FLOOR_US);
        state.baseline_latency_us = state
            .baseline_latency_us
            .saturating_mul(299)
            .saturating_add(clamped_sample)
            / 300;
    }
    state.baseline_new_events_10s = state
        .baseline_new_events_10s
        .saturating_mul(299)
        .saturating_add(window.new_visitor_events.max(10))
        / 300;
}
