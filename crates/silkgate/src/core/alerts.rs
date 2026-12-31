//! Pure deterministic anomaly evaluator, sliding 1-minute bucket estimator, anti-flapping
//! cooldown state machine, and recovery (`resolved`) tracker (`0` network or OS imports).

use std::collections::{BTreeMap, BTreeSet};

use super::alerts_format::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertMetricsPayload, AlertNotification,
};
use super::metrics_trends::{MINUTE_BUCKET_SECS, TrendBucketPoint, TrendsSnapshot};

/// Hard upper bound on concurrently tracked `(event, site)` incident slots (`O(1)` memory).
pub const MAX_TRACKED_ALERT_INCIDENTS: usize = 64;

/// Consecutive healthy monitor ticks required before emitting a `[Resolved]` notification (`~30s`).
const RECOVERY_CONSECUTIVE_CLEAN_TICKS: u8 = 3;

/// Minimum backoff in seconds before retrying a failed outbound webhook delivery.
const DELIVERY_FAILURE_BACKOFF_SECS: u64 = 30;

/// Minimum consecutive ACME issuance/renewal failures before paging the operator.
const MIN_ACME_FAILURES_TO_ALERT: u32 = 2;

/// Pure threshold and notification policy evaluated on every cold-path monitor tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertThresholds {
    /// Target language for human-readable notification titles and summaries.
    pub locale: AlertLocale,
    /// Minimum seconds between duplicate `firing` notifications for the same `(event, site)`.
    pub cooldown_secs: u32,
    /// Trailing 1-minute upstream `5xx` / connect error threshold (`0` disables).
    pub origin_5xx_per_min: u32,
    /// Trailing 1-minute blocked + challenged traffic floor (`0` disables).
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
            cooldown_secs: 900,
            origin_5xx_per_min: 10,
            block_spike_per_min: 120,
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

/// Composite key identifying an independent incident stream `(event_kind, scope_domain)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncidentKey {
    /// Anomaly category.
    pub kind: AlertEventKind,
    /// Normalized virtual-host / certificate domain, or `""` for gateway-wide global scope.
    pub scope: String,
}

/// Outbound notification queued by [`AlertEvaluator::evaluate`] awaiting HTTP delivery confirmation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAlertAction {
    /// Incident slot key to pass back into [`AlertEvaluator::mark_delivered`] or [`AlertEvaluator::mark_delivery_failed`].
    pub key: IncidentKey,
    /// Formatted notification payload.
    pub notification: AlertNotification,
}

/// Borrowed inputs for a single cold-path evaluation tick.
#[derive(Debug, Clone, Copy)]
pub struct AlertEvaluationInput<'a> {
    /// Current Unix timestamp in seconds.
    pub now_unix: u64,
    /// Active `[alerts]` thresholds and locale.
    pub thresholds: AlertThresholds,
    /// Current `24h` (`1m`) global and per-site traffic trend rings.
    pub trends: &'a TrendsSnapshot,
    /// Whether multi-domain `[[sites]]` virtual hosts are configured.
    pub has_configured_sites: bool,
    /// Current ACME and manual TLS certificate health snapshots.
    pub certs: &'a [CertHealthObservation],
}

#[derive(Debug, Clone)]
struct IncidentState {
    active: bool,
    started_unix: u64,
    last_seen_active_unix: u64,
    last_firing_notified_unix: u64,
    next_retry_after_failure_unix: u64,
    pending_resolved_notice: bool,
    clean_ticks: u8,
    peak_per_min: u64,
}

/// Bounded deterministic anomaly state machine managing firing, cooldown suppression, and recovery.
#[derive(Debug, Default)]
pub struct AlertEvaluator {
    incidents: BTreeMap<IncidentKey, IncidentState>,
}

#[derive(Debug, Default, Clone)]
struct SlidingMinuteSample {
    passed: u64,
    challenged: u64,
    blocked: u64,
    upstream_errors: u64,
    top_target: Option<String>,
    top_source: Option<String>,
}

impl SlidingMinuteSample {
    const fn mitigated_total(&self) -> u64 {
        self.blocked.saturating_add(self.challenged)
    }
}

#[derive(Debug)]
struct EvaluatedCheck {
    key: IncidentKey,
    site: Option<String>,
    breached: bool,
    cleared: bool,
    observed_primary: u64,
    metrics: AlertMetricsPayload,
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

    /// Evaluates current telemetry and certificate health, returning notifications ready to send.
    #[must_use]
    pub fn evaluate(&mut self, input: AlertEvaluationInput<'_>) -> Vec<PendingAlertAction> {
        let now_unix = input.now_unix.max(1);
        let cooldown = u64::from(input.thresholds.cooldown_secs.max(60));
        self.prune_expired_inactive(now_unix, cooldown);

        let mut checks = Vec::new();
        collect_traffic_checks(&input, now_unix, &mut checks);
        collect_cert_checks(&input, now_unix, &mut checks);

        let mut observed_keys = BTreeSet::new();
        let mut actions = Vec::new();

        for check in checks {
            observed_keys.insert(check.key.clone());
            if let Some(action) = self.advance_incident(check, now_unix, cooldown, input.thresholds)
            {
                actions.push(action);
            }
        }

        // Advance any existing active incidents whose scope had zero traffic/cert rows in this tick
        // (for example, an `origin_5xx` incident whose site went completely quiet or had 0 errors).
        let stale_keys: Vec<IncidentKey> = self
            .incidents
            .keys()
            .filter(|k| !observed_keys.contains(*k))
            .cloned()
            .collect();

        for key in stale_keys {
            let enabled = match key.kind {
                AlertEventKind::Origin5xx => input.thresholds.origin_5xx_per_min > 0,
                AlertEventKind::BlockSpike => input.thresholds.block_spike_per_min > 0,
                AlertEventKind::TlsCert => true,
                AlertEventKind::Test => false,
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
                metrics: AlertMetricsPayload::default(),
            };
            if let Some(action) =
                self.advance_incident(quiet_check, now_unix, cooldown, input.thresholds)
            {
                actions.push(action);
            }
        }

        actions
    }

    /// Confirms that a queued notification was delivered to the webhook endpoint (`HTTP 2xx` + valid JSON).
    pub fn mark_delivered(&mut self, key: &IncidentKey, lifecycle: AlertLifecycle, now_unix: u64) {
        let Some(state) = self.incidents.get_mut(key) else {
            return;
        };
        state.next_retry_after_failure_unix = 0;
        match lifecycle {
            AlertLifecycle::Firing => {
                state.last_firing_notified_unix = now_unix;
                state.pending_resolved_notice = true;
            }
            AlertLifecycle::Resolved => {
                state.pending_resolved_notice = false;
            }
        }
    }

    /// Records a failed webhook delivery so the evaluator backs off for `30s` instead of hammering every tick.
    pub fn mark_delivery_failed(&mut self, key: &IncidentKey, now_unix: u64) {
        if let Some(state) = self.incidents.get_mut(key) {
            state.next_retry_after_failure_unix =
                now_unix.saturating_add(DELIVERY_FAILURE_BACKOFF_SECS);
        }
    }

    fn advance_incident(
        &mut self,
        mut check: EvaluatedCheck,
        now_unix: u64,
        cooldown_secs: u64,
        thresholds: AlertThresholds,
    ) -> Option<PendingAlertAction> {
        if check.breached {
            if !self.incidents.contains_key(&check.key)
                && self.incidents.len() >= MAX_TRACKED_ALERT_INCIDENTS
            {
                self.evict_one_inactive();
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
                    last_firing_notified_unix: 0,
                    next_retry_after_failure_unix: 0,
                    pending_resolved_notice: false,
                    clean_ticks: 0,
                    peak_per_min: check.observed_primary,
                });

            if !state.active {
                state.active = true;
                if !state.pending_resolved_notice {
                    state.started_unix = now_unix;
                    state.peak_per_min = check.observed_primary;
                } else if check.observed_primary > state.peak_per_min {
                    state.peak_per_min = check.observed_primary;
                }
            } else if check.observed_primary > state.peak_per_min {
                state.peak_per_min = check.observed_primary;
            }
            state.last_seen_active_unix = now_unix;
            state.clean_ticks = 0;

            check.metrics.peak_per_min = state.peak_per_min;
            check.metrics.duration_secs = now_unix.saturating_sub(state.started_unix);

            let cooldown_ready = state.last_firing_notified_unix == 0
                || now_unix
                    >= state
                        .last_firing_notified_unix
                        .saturating_add(cooldown_secs);
            let retry_ready = now_unix >= state.next_retry_after_failure_unix;

            if cooldown_ready && retry_ready {
                let kind = check.key.kind;
                return Some(PendingAlertAction {
                    key: check.key,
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
            if !state.pending_resolved_notice {
                return None;
            }
            if !thresholds.notify_resolved {
                state.pending_resolved_notice = false;
                return None;
            }
            if now_unix < state.next_retry_after_failure_unix {
                return None;
            }
            check.metrics.peak_per_min = state.peak_per_min;
            check.metrics.duration_secs = state
                .last_seen_active_unix
                .saturating_sub(state.started_unix);
            let kind = check.key.kind;
            return Some(PendingAlertAction {
                key: check.key,
                notification: AlertNotification {
                    event: kind,
                    lifecycle: AlertLifecycle::Resolved,
                    locale: thresholds.locale,
                    timestamp_unix: now_unix,
                    site: check.site,
                    metrics: check.metrics,
                },
            });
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
        if !thresholds.notify_resolved || !state.pending_resolved_notice {
            state.pending_resolved_notice = false;
            return None;
        }

        if now_unix < state.next_retry_after_failure_unix {
            return None;
        }

        check.metrics.peak_per_min = state.peak_per_min;
        check.metrics.duration_secs = now_unix.saturating_sub(state.started_unix);
        let kind = check.key.kind;
        Some(PendingAlertAction {
            key: check.key,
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

    fn prune_expired_inactive(&mut self, now_unix: u64, cooldown_secs: u64) {
        let retention = cooldown_secs.saturating_mul(2).max(1_800);
        self.incidents.retain(|_, state| {
            let within_retention = now_unix < state.last_seen_active_unix.saturating_add(retention);
            if !state.active && !within_retention {
                state.pending_resolved_notice = false;
            }
            state.active || state.pending_resolved_notice || within_retention
        });
    }

    fn evict_one_inactive(&mut self) {
        let candidate = self
            .incidents
            .iter()
            .filter(|(_, state)| !state.active && !state.pending_resolved_notice)
            .min_by_key(|(_, state)| state.last_seen_active_unix)
            .map(|(k, _)| k.clone());
        if let Some(key) = candidate {
            self.incidents.remove(&key);
        }
    }
}

fn collect_traffic_checks(
    input: &AlertEvaluationInput<'_>,
    now_unix: u64,
    out: &mut Vec<EvaluatedCheck>,
) {
    let global_sample = estimate_sliding_minute(&input.trends.minutes_24h, now_unix);

    if input.has_configured_sites && !input.trends.sites.is_empty() {
        let mut sites_passed = 0_u64;
        let mut sites_challenged = 0_u64;
        let mut sites_blocked = 0_u64;
        let mut sites_errors = 0_u64;

        for (site_host, series) in &input.trends.sites {
            let sample = estimate_sliding_minute(&series.minutes_24h, now_unix);
            sites_passed = sites_passed.saturating_add(sample.passed);
            sites_challenged = sites_challenged.saturating_add(sample.challenged);
            sites_blocked = sites_blocked.saturating_add(sample.blocked);
            sites_errors = sites_errors.saturating_add(sample.upstream_errors);

            push_scope_traffic_checks(
                input.thresholds,
                site_host,
                Some(site_host.clone()),
                &sample,
                out,
            );
        }

        let unattributed = SlidingMinuteSample {
            passed: global_sample.passed.saturating_sub(sites_passed),
            challenged: global_sample.challenged.saturating_sub(sites_challenged),
            blocked: global_sample.blocked.saturating_sub(sites_blocked),
            upstream_errors: global_sample.upstream_errors.saturating_sub(sites_errors),
            top_target: global_sample.top_target,
            top_source: global_sample.top_source,
        };
        push_scope_traffic_checks(input.thresholds, "", None, &unattributed, out);
    } else {
        push_scope_traffic_checks(input.thresholds, "", None, &global_sample, out);
    }
}

fn push_scope_traffic_checks(
    thresholds: AlertThresholds,
    scope_key: &str,
    site_label: Option<String>,
    sample: &SlidingMinuteSample,
    out: &mut Vec<EvaluatedCheck>,
) {
    if thresholds.origin_5xx_per_min > 0 {
        let limit = u64::from(thresholds.origin_5xx_per_min);
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::Origin5xx,
                scope: scope_key.to_owned(),
            },
            site: site_label.clone(),
            breached: sample.upstream_errors >= limit,
            cleared: sample.upstream_errors == 0,
            observed_primary: sample.upstream_errors,
            metrics: AlertMetricsPayload {
                origin_5xx_per_min: sample.upstream_errors,
                passed_per_min: sample.passed,
                blocked_per_min: sample.blocked,
                challenged_per_min: sample.challenged,
                threshold: limit,
                ..AlertMetricsPayload::default()
            },
        });
    }

    if thresholds.block_spike_per_min > 0 {
        let limit = u64::from(thresholds.block_spike_per_min);
        let mitigated = sample.mitigated_total();
        let clear_ceiling = (limit / 2).max(1);
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::BlockSpike,
                scope: scope_key.to_owned(),
            },
            site: site_label,
            breached: mitigated >= limit,
            cleared: mitigated < clear_ceiling,
            observed_primary: mitigated,
            metrics: AlertMetricsPayload {
                origin_5xx_per_min: sample.upstream_errors,
                passed_per_min: sample.passed,
                blocked_per_min: sample.blocked,
                challenged_per_min: sample.challenged,
                threshold: limit,
                top_target: sample.top_target.clone(),
                top_source: sample.top_source.clone(),
                ..AlertMetricsPayload::default()
            },
        });
    }
}

fn collect_cert_checks(
    input: &AlertEvaluationInput<'_>,
    now_unix: u64,
    out: &mut Vec<EvaluatedCheck>,
) {
    let warn_days = u64::from(input.thresholds.cert_expiry_days);
    for cert in input.certs {
        let days_left = cert
            .expires_at_unix
            .map(|exp| exp.saturating_sub(now_unix) / 86_400);
        let acme_broken = cert.consecutive_failures >= MIN_ACME_FAILURES_TO_ALERT;
        let expiring_soon = warn_days > 0 && days_left.is_some_and(|d| d < warn_days);
        let breached = acme_broken || expiring_soon;
        let cleared = cert.consecutive_failures == 0
            && (warn_days == 0 || days_left.is_none_or(|d| d >= warn_days));

        let detail = if acme_broken {
            cert.last_error.clone().or_else(|| {
                Some(format!(
                    "ACME renewal failed {} consecutive times",
                    cert.consecutive_failures
                ))
            })
        } else {
            None
        };

        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::TlsCert,
                scope: cert.domain.clone(),
            },
            site: Some(cert.domain.clone()),
            breached,
            cleared,
            observed_primary: u64::from(cert.consecutive_failures),
            metrics: AlertMetricsPayload {
                threshold: warn_days,
                cert_days_left: days_left,
                detail,
                ..AlertMetricsPayload::default()
            },
        });
    }
}

/// Computes a smooth 60-second sliding rate across the previous and current 1-minute ring buckets
/// so bursts straddling a `:59 -> :00` boundary are never split below threshold or missed.
fn estimate_sliding_minute(points: &[TrendBucketPoint], now_unix: u64) -> SlidingMinuteSample {
    if now_unix == 0 || points.is_empty() {
        return SlidingMinuteSample::default();
    }
    let aligned_now = (now_unix / MINUTE_BUCKET_SECS).saturating_mul(MINUTE_BUCKET_SECS);
    let aligned_prev = aligned_now.saturating_sub(MINUTE_BUCKET_SECS);
    let elapsed_in_curr = (now_unix % MINUTE_BUCKET_SECS).min(MINUTE_BUCKET_SECS);
    let prev_remaining_secs = MINUTE_BUCKET_SECS.saturating_sub(elapsed_in_curr);

    let curr = points.iter().rev().find(|pt| pt.ts == aligned_now);
    let prev = points.iter().rev().find(|pt| pt.ts == aligned_prev);

    let blend = |prev_val: u64, curr_val: u64| -> u64 {
        let weighted_prev = prev_val
            .saturating_mul(prev_remaining_secs)
            .saturating_add(MINUTE_BUCKET_SECS - 1)
            / MINUTE_BUCKET_SECS;
        curr_val.saturating_add(weighted_prev).max(curr_val)
    };

    let (c_pass, c_chal, c_blk, c_err) = curr.map_or((0, 0, 0, 0), |pt| {
        (pt.passed, pt.challenged, pt.blocked, pt.upstream_errors)
    });
    let (p_pass, p_chal, p_blk, p_err) = prev.map_or((0, 0, 0, 0), |pt| {
        (pt.passed, pt.challenged, pt.blocked, pt.upstream_errors)
    });

    let (top_target, top_source) = match (curr, prev) {
        (Some(c), _) if c.top_target.is_some() => (c.top_target.clone(), c.top_source.clone()),
        (_, Some(p)) => (p.top_target.clone(), p.top_source.clone()),
        _ => (None, None),
    };

    SlidingMinuteSample {
        passed: blend(p_pass, c_pass),
        challenged: blend(p_chal, c_chal),
        blocked: blend(p_blk, c_blk),
        upstream_errors: blend(p_err, c_err),
        top_target,
        top_source,
    }
}
