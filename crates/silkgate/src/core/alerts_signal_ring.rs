//! Lock-free `10-second` × `30-slot` (`1m` / `5m`) sliding anomaly signal rings with atomic
//! `(epoch_u32 << 32) | count_u32` packed counters and bounded global, per-site (`<= 32`), and
//! custom-rule (`<= 32`) signal collectors (`0` network imports, `0` rollover races).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use parking_lot::Mutex;

use super::alerts_signals::{
    AlertSignalSampleKind, CompiledCustomAlertRule, CustomAlertSignal, MAX_CUSTOM_ALERT_RULES,
    MAX_SIGNAL_SITES, SIGNAL_RING_SLOTS, SIGNAL_SLOT_SECS,
};
use super::bots::canonicalize_policy_path;
use super::metrics_types::truncate_str;
use super::route_policy::normalize_request_host;

/// Recent target and source attribution for a specific signal kind within a window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignalAttribution {
    /// Last update Unix timestamp in seconds (`0` when empty).
    pub updated_unix: u64,
    /// Most recent target (`host/path` or `/path`) observed for this signal kind.
    pub target: Option<String>,
    /// Most recent source summary or client IP observed for this signal kind.
    pub source: Option<String>,
}

/// Aggregated counts and per-kind attribution across a sliding `60s` or `300s` window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignalWindowCounts {
    /// Upstream `5xx` / connect errors in the window.
    pub origin_5xx: u64,
    /// Enforced `HTTP 403` blocks in the window.
    pub blocked_403: u64,
    /// Enforced `HTTP 429` session rate-limit hits in the window.
    pub rate_limit_429: u64,
    /// Enforced `X-Silkgate-Sig` signature rejections in the window.
    pub dynamic_sig_403: u64,
    /// Enforced browser challenges issued in the window.
    pub challenged: u64,
    /// Failed Web Console login / Bearer attempts in the window.
    pub admin_login_failed: u64,
    /// Most recent mitigated traffic target (`host/path` or `/path`) observed in the window.
    pub top_target: Option<String>,
    /// Most recent mitigated traffic source summary observed in the window (excludes admin logins).
    pub top_source: Option<String>,
    /// Isolated per-signal attribution slots preventing cross-signal source overwrite.
    pub by_kind: [SignalAttribution; AlertSignalSampleKind::COUNT],
}

impl SignalWindowCounts {
    /// Combined `HTTP 429` rate-limit + `X-Silkgate-Sig` dynamic signature blocks.
    #[must_use]
    pub const fn api_abuse_total(&self) -> u64 {
        self.rate_limit_429.saturating_add(self.dynamic_sig_403)
    }

    /// Combined all-mitigated count (`403` + `429` + `dynamic_sig` + `challenged`).
    #[must_use]
    pub const fn all_mitigated_total(&self) -> u64 {
        self.blocked_403
            .saturating_add(self.rate_limit_429)
            .saturating_add(self.dynamic_sig_403)
            .saturating_add(self.challenged)
    }

    /// Projects the counter corresponding to `signal`.
    #[must_use]
    pub const fn count_for_custom_signal(&self, signal: CustomAlertSignal) -> u64 {
        match signal {
            CustomAlertSignal::Origin5xx => self.origin_5xx,
            CustomAlertSignal::Blocked403 => self.blocked_403,
            CustomAlertSignal::ApiAbuse => self.api_abuse_total(),
            CustomAlertSignal::RateLimit429 => self.rate_limit_429,
            CustomAlertSignal::DynamicSig403 => self.dynamic_sig_403,
            CustomAlertSignal::ChallengeSpike => self.challenged,
        }
    }

    /// Returns isolated attribution for `kind` when recorded within the active window.
    #[must_use]
    pub fn attribution_for_sample(
        &self,
        kind: AlertSignalSampleKind,
    ) -> Option<&SignalAttribution> {
        self.by_kind
            .get(kind.slot_index())
            .filter(|attr| attr.updated_unix > 0)
    }

    /// Returns the fresher isolated attribution between `HTTP 429` rate limits and `X-Silkgate-Sig` rejections.
    #[must_use]
    pub fn attribution_for_api_abuse(&self) -> Option<&SignalAttribution> {
        match (
            self.attribution_for_sample(AlertSignalSampleKind::RateLimit429),
            self.attribution_for_sample(AlertSignalSampleKind::DynamicSig403),
        ) {
            (Some(rl), Some(sig)) => {
                if sig.updated_unix >= rl.updated_unix {
                    Some(sig)
                } else {
                    Some(rl)
                }
            }
            (Some(rl), None) => Some(rl),
            (None, Some(sig)) => Some(sig),
            (None, None) => None,
        }
    }

    /// Returns isolated attribution matching `signal` for custom `[[alerts.rules]]`.
    #[must_use]
    pub fn attribution_for_custom_signal(
        &self,
        signal: CustomAlertSignal,
    ) -> Option<&SignalAttribution> {
        match signal {
            CustomAlertSignal::Origin5xx => {
                self.attribution_for_sample(AlertSignalSampleKind::Origin5xx)
            }
            CustomAlertSignal::Blocked403 => {
                self.attribution_for_sample(AlertSignalSampleKind::Blocked403)
            }
            CustomAlertSignal::ApiAbuse => self.attribution_for_api_abuse(),
            CustomAlertSignal::RateLimit429 => {
                self.attribution_for_sample(AlertSignalSampleKind::RateLimit429)
            }
            CustomAlertSignal::DynamicSig403 => {
                self.attribution_for_sample(AlertSignalSampleKind::DynamicSig403)
            }
            CustomAlertSignal::ChallengeSpike => {
                self.attribution_for_sample(AlertSignalSampleKind::ChallengeIssued)
            }
        }
    }

    /// Returns the dedicated client IP / source recorded specifically for failed Web Console logins.
    #[must_use]
    pub fn admin_login_source(&self) -> Option<&str> {
        self.attribution_for_sample(AlertSignalSampleKind::AdminLoginFailed)
            .and_then(|attr| attr.source.as_deref())
    }
}

/// Non-zero 31-bit epoch tag derived from a `10-second` slot epoch (`~680-year` wrap horizon).
const fn epoch_tag(slot_epoch: u64) -> u32 {
    let low = (slot_epoch & 0x7fff_ffff) as u32;
    if low == 0 { 1 } else { low }
}

/// Single-word atomic `(epoch_tag_u32 << 32) | count_u32` counter guaranteeing race-free rollover.
#[derive(Debug, Default)]
struct PackedEpochCounter(AtomicU64);

impl PackedEpochCounter {
    fn increment(&self, target_tag: u32) {
        let _ = self
            .0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |raw| {
                let current_tag = (raw >> 32) as u32;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "Low 32 bits store the saturating u32 counter for this 10-second slot"
                )]
                let current_count = raw as u32;
                let next_count = if current_tag == target_tag {
                    current_count.saturating_add(1)
                } else {
                    1
                };
                Some((u64::from(target_tag) << 32) | u64::from(next_count))
            });
    }

    fn load_for_tag(&self, expected_tag: u32) -> u64 {
        let raw = self.0.load(Ordering::Acquire);
        if (raw >> 32) as u32 == expected_tag {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "Low 32 bits store the u32 slot counter"
            )]
            let count = raw as u32;
            u64::from(count)
        } else {
            0
        }
    }

    fn reset(&self) {
        self.0.store(0, Ordering::Release);
    }
}

#[derive(Debug, Default)]
struct AtomicSignalSlot {
    origin_5xx: PackedEpochCounter,
    blocked_403: PackedEpochCounter,
    rate_limit_429: PackedEpochCounter,
    dynamic_sig_403: PackedEpochCounter,
    challenged: PackedEpochCounter,
    admin_login_failed: PackedEpochCounter,
}

impl AtomicSignalSlot {
    fn record(&self, target_tag: u32, kind: AlertSignalSampleKind) {
        match kind {
            AlertSignalSampleKind::Origin5xx => self.origin_5xx.increment(target_tag),
            AlertSignalSampleKind::Blocked403 => self.blocked_403.increment(target_tag),
            AlertSignalSampleKind::RateLimit429 => self.rate_limit_429.increment(target_tag),
            AlertSignalSampleKind::DynamicSig403 => self.dynamic_sig_403.increment(target_tag),
            AlertSignalSampleKind::ChallengeIssued => self.challenged.increment(target_tag),
            AlertSignalSampleKind::AdminLoginFailed => {
                self.admin_login_failed.increment(target_tag);
            }
        }
    }

    fn reset(&self) {
        self.origin_5xx.reset();
        self.blocked_403.reset();
        self.rate_limit_429.reset();
        self.dynamic_sig_403.reset();
        self.challenged.reset();
        self.admin_login_failed.reset();
    }
}

/// Fixed `30-slot` (`300s`) lock-free `10-second` sliding signal accumulator.
#[derive(Debug)]
pub struct SignalRing30 {
    slots: [AtomicSignalSlot; SIGNAL_RING_SLOTS],
    attribution: Mutex<[SignalAttribution; AlertSignalSampleKind::COUNT]>,
}

impl Default for SignalRing30 {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalRing30 {
    /// Creates a zeroed `300-second` (`30 × 10s`) signal ring.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicSignalSlot::default()),
            attribution: Mutex::new(std::array::from_fn(|_| SignalAttribution::default())),
        }
    }

    /// Atomically increments `kind` at `now_sec` and updates that signal kind's isolated attribution slot.
    pub fn record(
        &self,
        now_sec: u64,
        kind: AlertSignalSampleKind,
        target: Option<&str>,
        source: Option<&str>,
    ) {
        let ts = now_sec.max(1);
        let epoch = (ts / SIGNAL_SLOT_SECS).max(1);
        let idx = usize::try_from(epoch % (SIGNAL_RING_SLOTS as u64)).unwrap_or(0);
        if let Some(slot) = self.slots.get(idx) {
            slot.record(epoch_tag(epoch), kind);
        }
        if target.is_none() && source.is_none() {
            return;
        }
        // Admin login failures are low-rate security events whose attacker IP must never be
        // dropped under brief lock contention; high-rate visitor traffic uses `try_lock`.
        let mut guard = if kind == AlertSignalSampleKind::AdminLoginFailed {
            self.attribution.lock()
        } else {
            let Some(g) = self.attribution.try_lock() else {
                return;
            };
            g
        };
        if let Some(entry) = guard.get_mut(kind.slot_index()) {
            entry.updated_unix = ts;
            if let Some(target_label) = target.filter(|s| !s.is_empty()) {
                entry.target = Some(truncate_str(target_label, 120));
            }
            if let Some(source_label) = source.filter(|s| !s.is_empty()) {
                entry.source = Some(truncate_str(source_label, 96));
            }
        }
    }

    /// Resets all 30 slots and per-kind attribution metadata.
    pub fn reset(&self) {
        for slot in &self.slots {
            slot.reset();
        }
        let mut guard = self.attribution.lock();
        *guard = std::array::from_fn(|_| SignalAttribution::default());
    }

    /// Computes smoothed sliding counts across `window_secs` (`60` = 1m or `300` = 5m) ending at `now_sec`.
    #[must_use]
    pub fn sum_window(&self, now_sec: u64, window_secs: u32) -> SignalWindowCounts {
        let ts = now_sec.max(1);
        let current_epoch = (ts / SIGNAL_SLOT_SECS).max(1);
        let full_slots = u64::from(window_secs.clamp(60, 300)) / SIGNAL_SLOT_SECS;
        let elapsed_in_slot = ts % SIGNAL_SLOT_SECS;
        let oldest_weight_num = SIGNAL_SLOT_SECS.saturating_sub(elapsed_in_slot);
        let max_age = if full_slots < (SIGNAL_RING_SLOTS as u64) {
            full_slots
        } else {
            full_slots.saturating_sub(1)
        };

        let mut out = SignalWindowCounts::default();
        for age in 0..=max_age {
            if age >= current_epoch {
                break;
            }
            let target_epoch = current_epoch - age;
            let idx = usize::try_from(target_epoch % (SIGNAL_RING_SLOTS as u64)).unwrap_or(0);
            let Some(slot) = self.slots.get(idx) else {
                continue;
            };
            let tag = epoch_tag(target_epoch);
            let weight = if age < full_slots {
                SIGNAL_SLOT_SECS
            } else {
                oldest_weight_num
            };
            out.origin_5xx = out
                .origin_5xx
                .saturating_add(scale_tenths(slot.origin_5xx.load_for_tag(tag), weight));
            out.blocked_403 = out
                .blocked_403
                .saturating_add(scale_tenths(slot.blocked_403.load_for_tag(tag), weight));
            out.rate_limit_429 = out
                .rate_limit_429
                .saturating_add(scale_tenths(slot.rate_limit_429.load_for_tag(tag), weight));
            out.dynamic_sig_403 = out
                .dynamic_sig_403
                .saturating_add(scale_tenths(slot.dynamic_sig_403.load_for_tag(tag), weight));
            out.challenged = out
                .challenged
                .saturating_add(scale_tenths(slot.challenged.load_for_tag(tag), weight));
            out.admin_login_failed = out.admin_login_failed.saturating_add(scale_tenths(
                slot.admin_login_failed.load_for_tag(tag),
                weight,
            ));
        }

        let max_attr_age = u64::from(window_secs.max(60));
        let admin_slot = AlertSignalSampleKind::AdminLoginFailed.slot_index();
        let guard = self.attribution.lock();
        let mut latest_traffic_ts = 0_u64;
        for (slot_idx, entry) in guard.iter().enumerate() {
            if entry.updated_unix > 0 && ts.saturating_sub(entry.updated_unix) <= max_attr_age {
                if let Some(dst) = out.by_kind.get_mut(slot_idx) {
                    dst.clone_from(entry);
                }
                if slot_idx != admin_slot && entry.updated_unix >= latest_traffic_ts {
                    latest_traffic_ts = entry.updated_unix;
                    out.top_target.clone_from(&entry.target);
                    out.top_source.clone_from(&entry.source);
                }
            }
        }
        out
    }
}

const fn scale_tenths(value: u64, tenths: u64) -> u64 {
    if value == 0 || tenths == 0 {
        return 0;
    }
    if tenths >= SIGNAL_SLOT_SECS {
        return value;
    }
    value.saturating_mul(tenths).saturating_add(5) / SIGNAL_SLOT_SECS
}

/// Cold-path snapshot of global, per-site (`1m`), and custom-rule (`1m`/`5m`) signal counts.
#[derive(Debug, Clone, Default)]
pub struct AlertSignalsSnapshot {
    /// Gateway-wide 1-minute sliding signal counts.
    pub global_1m: SignalWindowCounts,
    /// Per-configured-site 1-minute sliding signal counts.
    pub sites_1m: BTreeMap<String, SignalWindowCounts>,
    /// Custom rule window counts keyed by [`CompiledCustomAlertRule::id_hash`].
    pub custom_rules: BTreeMap<u64, SignalWindowCounts>,
}

/// Bounded global, per-site (`<= 32`), and custom-rule (`<= 32`) anomaly signal collector.
#[derive(Debug)]
pub struct AlertSignalCollector {
    global: SignalRing30,
    sites: DashMap<String, Arc<SignalRing30>>,
    custom_rules: DashMap<u64, Arc<SignalRing30>>,
}

/// Borrowed attributes of a single anomaly event recorded into [`AlertSignalCollector`].
#[derive(Debug, Clone, Copy)]
pub struct AlertSignalEvent<'a> {
    /// Event Unix timestamp in seconds.
    pub now_sec: u64,
    /// Signal category.
    pub kind: AlertSignalSampleKind,
    /// Resolved `[[sites]]` key when multi-domain virtual hosting matched.
    pub site_key: Option<&'a str>,
    /// Raw or normalized request `Host`.
    pub host: &'a str,
    /// Request URL path.
    pub path: &'a str,
    /// Optional source attribution label (`"visitor · CN AS4134"` or client IP).
    pub source: Option<&'a str>,
}

impl Default for AlertSignalCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertSignalCollector {
    /// Creates an empty bounded signal collector.
    #[must_use]
    pub fn new() -> Self {
        Self {
            global: SignalRing30::new(),
            sites: DashMap::with_shard_amount(16),
            custom_rules: DashMap::with_shard_amount(16),
        }
    }

    /// Records a traffic or security anomaly event into global, per-site, and matching custom-rule rings.
    pub fn record_event(
        &self,
        event: AlertSignalEvent<'_>,
        compiled_rules: &[CompiledCustomAlertRule],
    ) {
        let target_display = if event.host.is_empty() {
            event.path.to_owned()
        } else {
            format!("{}{}", event.host, event.path)
        };
        self.global.record(
            event.now_sec,
            event.kind,
            Some(&target_display),
            event.source,
        );

        if let Some(site_key) = event.site_key.filter(|s| !s.is_empty())
            && let Some(ring) = self.get_or_create_site_ring(site_key)
        {
            ring.record(event.now_sec, event.kind, Some(event.path), event.source);
        }

        if !compiled_rules.is_empty() {
            let norm_host = normalize_request_host(event.host);
            let canon_path = canonicalize_policy_path(event.path);
            for rule in compiled_rules {
                if rule.matches_event(event.kind, norm_host.as_deref(), &canon_path)
                    && let Some(ring) = self.get_or_create_rule_ring(rule.id_hash)
                {
                    ring.record(
                        event.now_sec,
                        event.kind,
                        Some(&target_display),
                        event.source,
                    );
                }
            }
        }
    }

    /// Records a failed Web Console login or invalid admin Bearer attempt.
    pub fn record_admin_login_failure(&self, now_sec: u64, client_ip_label: &str) {
        self.global.record(
            now_sec,
            AlertSignalSampleKind::AdminLoginFailed,
            Some("Web Console"),
            Some(client_ip_label),
        );
    }

    /// Prunes stale site and custom-rule rings after a configuration reload.
    pub fn reconcile(
        &self,
        active_site_keys: &[String],
        compiled_rules: &[CompiledCustomAlertRule],
    ) {
        let site_set: HashSet<&str> = active_site_keys.iter().map(String::as_str).collect();
        self.sites.retain(|k, _| site_set.contains(k.as_str()));
        let rule_set: HashSet<u64> = compiled_rules.iter().map(|r| r.id_hash).collect();
        self.custom_rules.retain(|k, _| rule_set.contains(k));
    }

    /// Clears all signal counters (invoked on `POST /api/metrics/reset`).
    pub fn reset(&self) {
        self.global.reset();
        self.sites.clear();
        self.custom_rules.clear();
    }

    /// Exports a point-in-time snapshot of all active windows for cold-path evaluation.
    #[must_use]
    pub fn snapshot_at(
        &self,
        now_sec: u64,
        compiled_rules: &[CompiledCustomAlertRule],
    ) -> AlertSignalsSnapshot {
        let global_1m = self.global.sum_window(now_sec, 60);
        let mut sites_1m = BTreeMap::new();
        for entry in &self.sites {
            sites_1m.insert(entry.key().clone(), entry.value().sum_window(now_sec, 60));
        }
        let mut custom_rules = BTreeMap::new();
        for rule in compiled_rules {
            let counts = self
                .custom_rules
                .get(&rule.id_hash)
                .map_or_else(SignalWindowCounts::default, |ring| {
                    ring.sum_window(now_sec, rule.window_secs)
                });
            custom_rules.insert(rule.id_hash, counts);
        }
        AlertSignalsSnapshot {
            global_1m,
            sites_1m,
            custom_rules,
        }
    }

    fn get_or_create_site_ring(&self, site_key: &str) -> Option<Arc<SignalRing30>> {
        if let Some(existing) = self.sites.get(site_key) {
            return Some(Arc::clone(existing.value()));
        }
        if self.sites.len() >= MAX_SIGNAL_SITES {
            return None;
        }
        Some(Arc::clone(
            self.sites
                .entry(site_key.to_owned())
                .or_insert_with(|| Arc::new(SignalRing30::new()))
                .value(),
        ))
    }

    fn get_or_create_rule_ring(&self, id_hash: u64) -> Option<Arc<SignalRing30>> {
        if let Some(existing) = self.custom_rules.get(&id_hash) {
            return Some(Arc::clone(existing.value()));
        }
        if self.custom_rules.len() >= MAX_CUSTOM_ALERT_RULES {
            return None;
        }
        Some(Arc::clone(
            self.custom_rules
                .entry(id_hash)
                .or_insert_with(|| Arc::new(SignalRing30::new()))
                .value(),
        ))
    }
}
