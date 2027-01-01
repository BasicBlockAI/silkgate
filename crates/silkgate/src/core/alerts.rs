//! Pure deterministic anomaly evaluator, per-channel cooldown & partial-failure retry tracker,
//! per-rule cooldown retention, and recovery (`resolved`) state machine (`0` network or OS imports).

use std::collections::{BTreeMap, BTreeSet};

use super::alerts_checks::{
    EvaluatedCheck, collect_admin_auth_check, collect_cert_checks, collect_custom_rule_checks,
    collect_traffic_and_security_checks,
};
use super::alerts_format::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertMetricsPayload, AlertNotification,
};
use super::alerts_signals::{AlertSignalsSnapshot, ChannelMask, CompiledCustomAlertRule};
use super::metrics_trends::TrendsSnapshot;

/// Hard upper bound on concurrently tracked `(event, scope)` incident slots (`O(1)` memory,
/// sized above `33 scopes × 4 traffic signals + 32 custom rules + 97 certs + 1 admin = 262`).
pub const MAX_TRACKED_ALERT_INCIDENTS: usize = 320;

/// Consecutive healthy monitor ticks required before emitting a `[Resolved]` notification (`~30s`).
const RECOVERY_CONSECUTIVE_CLEAN_TICKS: u8 = 3;

/// Minimum backoff in seconds before retrying a failed outbound webhook or SMTP delivery.
const DELIVERY_FAILURE_BACKOFF_SECS: u64 = 30;

/// Minimum consecutive ACME issuance/renewal failures before paging the operator.
pub(super) const MIN_ACME_FAILURES_TO_ALERT: u32 = 2;

/// Pure threshold and notification policy evaluated on every cold-path monitor tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertThresholds {
    /// Target language for human-readable notification titles and summaries.
    pub locale: AlertLocale,
    /// Active gateway notification channels (`WEBHOOK`, `EMAIL`, or `ALL`).
    pub active_channels: ChannelMask,
    /// Minimum seconds between duplicate `firing` notifications for built-in events.
    pub cooldown_secs: u32,
    /// Trailing 1-minute upstream `5xx` / connect error threshold (`0` disables).
    pub origin_5xx_per_min: u32,
    /// Trailing 1-minute enforced `HTTP 403` hard-block threshold (`0` disables).
    pub blocked_403_per_min: u32,
    /// Trailing 1-minute `HTTP 429` + `X-Silkgate-Sig` API Shield rejection threshold (`0` disables).
    pub api_abuse_per_min: u32,
    /// Trailing 1-minute failed Web Console login / Bearer threshold (`0` disables).
    pub admin_login_failed_per_min: u32,
    /// Legacy combined blocked + challenged traffic floor (`0` disables).
    pub block_spike_per_min: u32,
    /// Certificate remaining-validity warning horizon in days (`0` disables).
    pub cert_expiry_days: u32,
    /// Whether to send a `[Resolved]` notice when a previously notified incident clears.
    pub notify_resolved: bool,
}

impl Default for AlertThresholds {
    fn default() -> Self {
        Self {
            locale: AlertLocale::En,
            active_channels: ChannelMask::WEBHOOK,
            cooldown_secs: 900,
            origin_5xx_per_min: 10,
            blocked_403_per_min: 60,
            api_abuse_per_min: 30,
            admin_login_failed_per_min: 5,
            block_spike_per_min: 0,
            cert_expiry_days: 14,
            notify_resolved: true,
        }
    }
}

/// Snapshot of a single ACME or manual TLS certificate domain evaluated for renewal/expiry alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertHealthObservation {
    /// Canonical domain name or certificate label (`"default"` for unnamed fallback PEM).
    pub domain: String,
    /// Leaf X.509 `notAfter` Unix timestamp in seconds, if a certificate is currently loaded.
    pub expires_at_unix: Option<u64>,
    /// Number of consecutive ACME issuance or renewal failures (`0` when healthy or manual PEM).
    pub consecutive_failures: u32,
    /// Sanitized error message from the most recent failed ACME attempt, if any.
    pub last_error: Option<String>,
}

/// Composite key identifying an independent incident stream `(event_kind, scope_domain_or_rule)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncidentKey {
    /// Anomaly category.
    pub kind: AlertEventKind,
    /// Normalized virtual-host / certificate domain, `"rule:<hash>"`, or `""` for gateway global.
    pub scope: String,
}

/// Outbound notification queued by [`AlertEvaluator::evaluate`] awaiting channel delivery confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAlertAction {
    /// Incident slot key passed back to [`AlertEvaluator::mark_channel_delivered`] or [`AlertEvaluator::mark_channel_delivery_failed`].
    pub key: IncidentKey,
    /// Specific channel(s) due to receive this notification on the current tick.
    pub channels: ChannelMask,
    /// Target channel mask configured for this incident stream.
    pub target_channels: ChannelMask,
    /// Formatted notification payload.
    pub notification: AlertNotification,
}

/// Borrowed inputs for a single cold-path evaluation tick.
#[derive(Debug, Clone, Copy)]
pub struct AlertEvaluationInput<'a> {
    /// Current Unix timestamp in seconds.
    pub now_unix: u64,
    /// Active `[alerts]` built-in thresholds, channels, and locale.
    pub thresholds: AlertThresholds,
    /// Current `24h` (`1m`) global and per-site traffic trend rings.
    pub trends: &'a TrendsSnapshot,
    /// Optional fine-grained `10s × 30` signal snapshot for `403`, `429`/`sig`, admin auth, and custom rules.
    pub signals: Option<&'a AlertSignalsSnapshot>,
    /// Compiled custom `[[alerts.rules]]` entries.
    pub custom_rules: &'a [CompiledCustomAlertRule],
    /// Whether multi-domain `[[sites]]` virtual hosts are configured.
    pub has_configured_sites: bool,
    /// Current ACME and manual TLS certificate health snapshots.
    pub certs: &'a [CertHealthObservation],
}

#[derive(Debug, Clone, Copy, Default)]
struct ChannelDeliveryState {
    last_firing_unix: u64,
    retry_after_unix: u64,
}

impl ChannelDeliveryState {
    const fn is_firing_due(self, now_unix: u64, cooldown_secs: u64) -> bool {
        let cooldown_ready = self.last_firing_unix == 0
            || now_unix >= self.last_firing_unix.saturating_add(cooldown_secs);
        cooldown_ready && now_unix >= self.retry_after_unix
    }

    const fn is_resolved_ready(self, now_unix: u64) -> bool {
        now_unix >= self.retry_after_unix
    }

    const fn is_in_cooldown(self, now_unix: u64, cooldown_secs: u64) -> bool {
        self.last_firing_unix > 0 && now_unix < self.last_firing_unix.saturating_add(cooldown_secs)
    }
}

#[derive(Debug, Clone)]
struct IncidentState {
    active: bool,
    started_unix: u64,
    last_seen_active_unix: u64,
    cooldown_secs: u64,
    webhook: ChannelDeliveryState,
    email: ChannelDeliveryState,
    pending_resolved_channels: ChannelMask,
    clean_ticks: u8,
    peak_per_min: u64,
    rule_name: Option<String>,
    path_filter: Option<String>,
    window_secs: u32,
}

impl IncidentState {
    const fn due_firing_channels(&self, targets: ChannelMask, now_unix: u64) -> ChannelMask {
        let cd = if self.cooldown_secs >= 60 {
            self.cooldown_secs
        } else {
            60
        };
        let mut due = ChannelMask::NONE;
        if targets.contains(ChannelMask::WEBHOOK) && self.webhook.is_firing_due(now_unix, cd) {
            due = due.union(ChannelMask::WEBHOOK);
        }
        if targets.contains(ChannelMask::EMAIL) && self.email.is_firing_due(now_unix, cd) {
            due = due.union(ChannelMask::EMAIL);
        }
        due
    }

    const fn due_resolved_channels(
        &self,
        active_channels: ChannelMask,
        now_unix: u64,
    ) -> ChannelMask {
        let candidates = self.pending_resolved_channels.intersection(active_channels);
        let mut due = ChannelMask::NONE;
        if candidates.contains(ChannelMask::WEBHOOK) && self.webhook.is_resolved_ready(now_unix) {
            due = due.union(ChannelMask::WEBHOOK);
        }
        if candidates.contains(ChannelMask::EMAIL) && self.email.is_resolved_ready(now_unix) {
            due = due.union(ChannelMask::EMAIL);
        }
        due
    }

    const fn has_active_cooldown(&self, now_unix: u64, fallback_cd: u64) -> bool {
        let cd = if self.cooldown_secs > fallback_cd {
            self.cooldown_secs
        } else {
            fallback_cd
        };
        self.webhook.is_in_cooldown(now_unix, cd) || self.email.is_in_cooldown(now_unix, cd)
    }
}

/// Bounded deterministic anomaly state machine managing firing, per-channel retry, cooldown, and recovery.
#[derive(Debug, Default)]
pub struct AlertEvaluator {
    incidents: BTreeMap<IncidentKey, IncidentState>,
}

impl AlertEvaluator {
    /// Creates an empty alert evaluator with zero active incidents.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently active (unresolved) anomaly incidents.
    #[must_use]
    pub fn active_incident_count(&self) -> usize {
        self.incidents.values().filter(|inc| inc.active).count()
    }

    /// Clears all incident and cooldown history (e.g. when `[alerts]` is disabled or metrics reset).
    pub fn reset(&mut self) {
        self.incidents.clear();
    }

    /// Evaluates current telemetry, security signals, custom rules, and certificate health.
    #[must_use]
    pub fn evaluate(&mut self, input: AlertEvaluationInput<'_>) -> Vec<PendingAlertAction> {
        let now_unix = input.now_unix.max(1);
        let base_cooldown = u64::from(input.thresholds.cooldown_secs.max(60));
        self.prune_expired_inactive(now_unix, base_cooldown);

        if input.thresholds.active_channels.is_empty() {
            return Vec::new();
        }

        let mut checks = Vec::new();
        collect_cert_checks(&input, now_unix, &mut checks);
        collect_admin_auth_check(&input, &mut checks);
        collect_custom_rule_checks(&input, &mut checks);
        collect_traffic_and_security_checks(&input, now_unix, &mut checks);

        let mut observed_keys = BTreeSet::new();
        let mut actions = Vec::new();

        for check in checks {
            observed_keys.insert(check.key.clone());
            if let Some(action) = self.advance_incident(check, now_unix, input.thresholds) {
                actions.push(action);
            }
        }

        let stale_keys: Vec<IncidentKey> = self
            .incidents
            .keys()
            .filter(|k| !observed_keys.contains(*k))
            .cloned()
            .collect();

        for key in stale_keys {
            let enabled = match key.kind {
                AlertEventKind::Origin5xx => input.thresholds.origin_5xx_per_min > 0,
                AlertEventKind::Blocked403 => input.thresholds.blocked_403_per_min > 0,
                AlertEventKind::ApiAbuse => input.thresholds.api_abuse_per_min > 0,
                AlertEventKind::BlockSpike => input.thresholds.block_spike_per_min > 0,
                AlertEventKind::AdminAuthFailed => input.thresholds.admin_login_failed_per_min > 0,
                AlertEventKind::TlsCert => true,
                AlertEventKind::CustomRule | AlertEventKind::Test => false,
            };
            if !enabled {
                self.incidents.remove(&key);
                continue;
            }
            let site = (!key.scope.is_empty()).then(|| key.scope.clone());
            let quiet_check = EvaluatedCheck {
                key,
                site,
                breached: false,
                cleared: true,
                observed_primary: 0,
                cooldown_secs: base_cooldown,
                target_channels: input.thresholds.active_channels,
                metrics: AlertMetricsPayload::default(),
            };
            if let Some(action) = self.advance_incident(quiet_check, now_unix, input.thresholds) {
                actions.push(action);
            }
        }

        actions
    }

    /// Confirms delivery across all configured channels for `key` (convenience wrapper).
    pub fn mark_delivered(&mut self, key: &IncidentKey, lifecycle: AlertLifecycle, now_unix: u64) {
        self.mark_channel_delivered(
            key,
            lifecycle,
            ChannelMask::ALL,
            ChannelMask::WEBHOOK,
            now_unix,
        );
    }

    /// Confirms delivery for a specific `delivered_channel` (`WEBHOOK` or `EMAIL`) without
    /// suppressing retries or skewing cooldowns on a sibling channel.
    pub fn mark_channel_delivered(
        &mut self,
        key: &IncidentKey,
        lifecycle: AlertLifecycle,
        delivered_channel: ChannelMask,
        target_channels: ChannelMask,
        now_unix: u64,
    ) {
        let Some(state) = self.incidents.get_mut(key) else {
            return;
        };
        match lifecycle {
            AlertLifecycle::Firing => {
                let effective = delivered_channel.intersection(target_channels);
                if effective.contains(ChannelMask::WEBHOOK) {
                    state.webhook.last_firing_unix = now_unix;
                    state.webhook.retry_after_unix = 0;
                }
                if effective.contains(ChannelMask::EMAIL) {
                    state.email.last_firing_unix = now_unix;
                    state.email.retry_after_unix = 0;
                }
                state.pending_resolved_channels = state.pending_resolved_channels.union(effective);
            }
            AlertLifecycle::Resolved => {
                if delivered_channel.contains(ChannelMask::WEBHOOK) {
                    state.webhook.retry_after_unix = 0;
                }
                if delivered_channel.contains(ChannelMask::EMAIL) {
                    state.email.retry_after_unix = 0;
                }
                state.pending_resolved_channels =
                    state.pending_resolved_channels.without(delivered_channel);
            }
        }
    }

    /// Records a failed outbound delivery across all channels on `key` (`30s` backoff).
    pub fn mark_delivery_failed(&mut self, key: &IncidentKey, now_unix: u64) {
        self.mark_channel_delivery_failed(key, ChannelMask::ALL, now_unix);
    }

    /// Records a failed outbound delivery on a specific `failed_channel` (`30s` backoff) without
    /// delaying other channels.
    pub fn mark_channel_delivery_failed(
        &mut self,
        key: &IncidentKey,
        failed_channel: ChannelMask,
        now_unix: u64,
    ) {
        let Some(state) = self.incidents.get_mut(key) else {
            return;
        };
        let retry_at = now_unix.saturating_add(DELIVERY_FAILURE_BACKOFF_SECS);
        if failed_channel.contains(ChannelMask::WEBHOOK) {
            state.webhook.retry_after_unix = retry_at;
        }
        if failed_channel.contains(ChannelMask::EMAIL) {
            state.email.retry_after_unix = retry_at;
        }
    }

    fn advance_incident(
        &mut self,
        mut check: EvaluatedCheck,
        now_unix: u64,
        thresholds: AlertThresholds,
    ) -> Option<PendingAlertAction> {
        if check.breached {
            if !self.incidents.contains_key(&check.key)
                && self.incidents.len() >= MAX_TRACKED_ALERT_INCIDENTS
            {
                self.evict_one_inactive(now_unix, u64::from(thresholds.cooldown_secs.max(60)));
                if self.incidents.len() >= MAX_TRACKED_ALERT_INCIDENTS {
                    self.evict_one_lower_priority(check.key.kind);
                }
                if self.incidents.len() >= MAX_TRACKED_ALERT_INCIDENTS {
                    return None;
                }
            }
            let state = self
                .incidents
                .entry(check.key.clone())
                .or_insert_with(|| IncidentState {
                    active: true,
                    started_unix: now_unix,
                    last_seen_active_unix: now_unix,
                    cooldown_secs: check.cooldown_secs.max(60),
                    webhook: ChannelDeliveryState::default(),
                    email: ChannelDeliveryState::default(),
                    pending_resolved_channels: ChannelMask::NONE,
                    clean_ticks: 0,
                    peak_per_min: check.observed_primary,
                    rule_name: check.metrics.rule_name.clone(),
                    path_filter: check.metrics.path_filter.clone(),
                    window_secs: check.metrics.window_secs,
                });

            if !state.active {
                state.active = true;
                if state.pending_resolved_channels.is_empty() {
                    state.started_unix = now_unix;
                    state.peak_per_min = check.observed_primary;
                } else if check.observed_primary > state.peak_per_min {
                    state.peak_per_min = check.observed_primary;
                }
            } else if check.observed_primary > state.peak_per_min {
                state.peak_per_min = check.observed_primary;
            }
            state.last_seen_active_unix = now_unix;
            state.cooldown_secs = check.cooldown_secs.max(60);
            state.clean_ticks = 0;
            state.rule_name.clone_from(&check.metrics.rule_name);
            state.path_filter.clone_from(&check.metrics.path_filter);
            state.window_secs = check.metrics.window_secs;

            check.metrics.peak_per_min = state.peak_per_min;
            check.metrics.duration_secs = now_unix.saturating_sub(state.started_unix);

            let due_channels = state.due_firing_channels(check.target_channels, now_unix);
            if !due_channels.is_empty() {
                let kind = check.key.kind;
                return Some(PendingAlertAction {
                    key: check.key,
                    channels: due_channels,
                    target_channels: check.target_channels,
                    notification: AlertNotification {
                        event: kind,
                        lifecycle: AlertLifecycle::Firing,
                        locale: thresholds.locale,
                        timestamp_unix: now_unix,
                        site: check.site,
                        metrics: check.metrics,
                    },
                });
            }
            return None;
        }

        let state = self.incidents.get_mut(&check.key)?;
        if !state.active {
            return build_pending_resolved_action(state, check, now_unix, thresholds, false);
        }
        if !check.cleared {
            state.clean_ticks = 0;
            return None;
        }

        state.clean_ticks = state.clean_ticks.saturating_add(1);
        if state.clean_ticks < RECOVERY_CONSECUTIVE_CLEAN_TICKS {
            return None;
        }

        state.active = false;
        build_pending_resolved_action(state, check, now_unix, thresholds, true)
    }

    fn prune_expired_inactive(&mut self, now_unix: u64, base_cooldown_secs: u64) {
        self.incidents.retain(|_, state| {
            let effective_cd = state.cooldown_secs.max(base_cooldown_secs);
            let retention = effective_cd.saturating_mul(2).max(1_800);
            let within_retention = now_unix < state.last_seen_active_unix.saturating_add(retention)
                || state.has_active_cooldown(now_unix, base_cooldown_secs);
            if !state.active && !within_retention {
                state.pending_resolved_channels = ChannelMask::NONE;
            }
            state.active || !state.pending_resolved_channels.is_empty() || within_retention
        });
    }

    fn evict_one_inactive(&mut self, now_unix: u64, base_cooldown_secs: u64) {
        let expired_candidate = self
            .incidents
            .iter()
            .filter(|(_, state)| {
                !state.active
                    && state.pending_resolved_channels.is_empty()
                    && !state.has_active_cooldown(now_unix, base_cooldown_secs)
            })
            .min_by_key(|(_, state)| state.last_seen_active_unix)
            .map(|(k, _)| k.clone());
        let candidate = expired_candidate.or_else(|| {
            self.incidents
                .iter()
                .filter(|(_, state)| !state.active && state.pending_resolved_channels.is_empty())
                .min_by_key(|(_, state)| state.last_seen_active_unix)
                .map(|(k, _)| k.clone())
        });
        if let Some(key) = candidate {
            self.incidents.remove(&key);
        }
    }

    fn evict_one_lower_priority(&mut self, incoming_kind: AlertEventKind) {
        let incoming_prio = incident_priority(incoming_kind);
        let candidate = self
            .incidents
            .iter()
            .filter(|(k, _)| incident_priority(k.kind) < incoming_prio)
            .min_by_key(|(k, state)| (incident_priority(k.kind), state.last_seen_active_unix))
            .map(|(k, _)| k.clone());
        if let Some(key) = candidate {
            self.incidents.remove(&key);
        }
    }
}

const fn incident_priority(kind: AlertEventKind) -> u8 {
    match kind {
        AlertEventKind::TlsCert | AlertEventKind::AdminAuthFailed => 3,
        AlertEventKind::Origin5xx | AlertEventKind::CustomRule => 2,
        AlertEventKind::ApiAbuse | AlertEventKind::Blocked403 => 1,
        AlertEventKind::BlockSpike | AlertEventKind::Test => 0,
    }
}

fn build_pending_resolved_action(
    state: &mut IncidentState,
    mut check: EvaluatedCheck,
    now_unix: u64,
    thresholds: AlertThresholds,
    just_transitioned: bool,
) -> Option<PendingAlertAction> {
    let available = state
        .pending_resolved_channels
        .intersection(thresholds.active_channels);
    if !thresholds.notify_resolved || available.is_empty() {
        state.pending_resolved_channels = ChannelMask::NONE;
        return None;
    }
    let due_resolved = state.due_resolved_channels(thresholds.active_channels, now_unix);
    if due_resolved.is_empty() {
        return None;
    }
    check.metrics.peak_per_min = state.peak_per_min;
    check.metrics.duration_secs = if just_transitioned {
        now_unix.saturating_sub(state.started_unix)
    } else {
        state
            .last_seen_active_unix
            .saturating_sub(state.started_unix)
    };
    if check.metrics.rule_name.is_none() {
        check.metrics.rule_name.clone_from(&state.rule_name);
    }
    if check.metrics.path_filter.is_none() {
        check.metrics.path_filter.clone_from(&state.path_filter);
    }
    if state.window_secs > 0 {
        check.metrics.window_secs = state.window_secs;
    }
    let kind = check.key.kind;
    Some(PendingAlertAction {
        key: check.key,
        channels: due_resolved,
        target_channels: available,
        notification: AlertNotification {
            event: kind,
            lifecycle: AlertLifecycle::Resolved,
            locale: thresholds.locale,
            timestamp_unix: now_unix,
            site: check.site,
            metrics: check.metrics,
        },
    })
}
