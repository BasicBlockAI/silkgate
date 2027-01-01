//! Lock-free atomic traffic & AI crawler telemetry and 200-entry intercept ring buffer.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use dashmap::DashMap;
use silkgate_proto::{BotAction, GateLevel};

use super::alerts_signals::{
    AlertSignalCollector, AlertSignalEvent, AlertSignalsSnapshot, CompiledCustomAlertRule,
    classify_intercept_action_for_alert,
};
use super::asn::{AsnTelemetryItem, AsnTrafficOutcome, IpNetworkIdentity};
use super::bots::CrawlerKind;
use super::country::{CountryCode, CountryTelemetryItem};
use super::diagnostics::ProxyTopologyDiagnostics;
use super::gearbox::AutoGearbox;
use super::metrics_trends::TrafficTrendsCollector;
pub use super::metrics_trends::{
    SiteTrendSeriesView, TrendBucketPoint, TrendTrafficKind, TrendsSnapshot,
};
pub(super) use super::metrics_types::{
    AsnAtomicStats, CountryAtomicStats, RouteAtomicStats, current_unix_sec, truncate_str,
};
use super::metrics_types::{AtomicCrawlerBucket, RollingWindow60s};
pub use super::metrics_types::{
    CrawlerBucketCounts, InterceptEvent, InterceptRecord, MetricsSnapshot, RouteTelemetryItem,
};

/// Exact capacity of the live intercept troubleshooting ring buffer (`200` recent records).
pub const INTERCEPT_RING_CAPACITY: usize = 200;

/// Maximum distinct upstream route prefixes tracked passively for latency/crawler diagnostics.
pub(super) const MAX_TRACKED_ROUTES: usize = 256;

/// Maximum distinct Autonomous System Numbers tracked concurrently for Top-ASN aggregation.
pub(super) const MAX_TRACKED_ASNS: usize = 256;

/// Maximum distinct ISO 3166-1 alpha-2 country codes tracked concurrently (`250` valid codes).
pub(super) const MAX_TRACKED_COUNTRIES: usize = 256;

/// Shared zero-DB telemetry collector with lock-free hot-path counters and bounded ring buffers.
#[derive(Debug)]
pub struct GatewayMetrics {
    pub(super) cumulative_since_unix: AtomicU64,
    pub(super) persist_generation: AtomicU64,
    pub(super) human_passed_total: AtomicU64,
    pub(super) exempt_passed_total: AtomicU64,
    rolling_60s: RollingWindow60s,
    pub(super) silent_challenges_issued: AtomicU64,
    pub(super) checkbox_challenges_issued: AtomicU64,
    pub(super) silent_challenges_solved: AtomicU64,
    pub(super) checkbox_challenges_solved: AtomicU64,
    pub(super) challenges_escalated: AtomicU64,
    pub(super) datacenter_escalations_total: AtomicU64,
    pub(super) country_escalations_total: AtomicU64,
    pub(super) challenges_rejected: AtomicU64,
    pub(super) cookie_exports_blocked: AtomicU64,
    pub(super) replays_or_pools_blocked: AtomicU64,
    pub(super) dynamic_sigs_blocked: AtomicU64,
    pub(super) session_rate_limited_total: AtomicU64,
    pub(super) upstream_errors_total: AtomicU64,
    pub(super) event_logs_dropped_total: AtomicU64,
    pub(super) verified_seo: AtomicCrawlerBucket,
    pub(super) social_preview: AtomicCrawlerBucket,
    pub(super) ai_search: AtomicCrawlerBucket,
    pub(super) ai_coding: AtomicCrawlerBucket,
    pub(super) ai_training: AtomicCrawlerBucket,
    pub(super) spoofed_seo: AtomicCrawlerBucket,
    pub(super) routes: DashMap<String, RouteAtomicStats>,
    pub(super) asns: DashMap<u32, AsnAtomicStats>,
    pub(super) countries: DashMap<CountryCode, CountryAtomicStats>,
    pub(super) trends: TrafficTrendsCollector,
    pub(super) alert_signals: AlertSignalCollector,
    /// Embedded lock-free Origin-Aware Auto-Gearbox controller.
    pub gearbox: AutoGearbox,
    /// Passive lock-free reverse-proxy & CDN topology self-diagnostics.
    pub diagnostics: ProxyTopologyDiagnostics,
    pub(super) next_intercept_id: AtomicU64,
    pub(super) intercepts: Mutex<VecDeque<InterceptRecord>>,
}

impl Default for GatewayMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayMetrics {
    /// Creates a fresh zeroed telemetry collector.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cumulative_since_unix: AtomicU64::new(current_unix_sec()),
            persist_generation: AtomicU64::new(0),
            human_passed_total: AtomicU64::new(0),
            exempt_passed_total: AtomicU64::new(0),
            rolling_60s: RollingWindow60s::default(),
            silent_challenges_issued: AtomicU64::new(0),
            checkbox_challenges_issued: AtomicU64::new(0),
            silent_challenges_solved: AtomicU64::new(0),
            checkbox_challenges_solved: AtomicU64::new(0),
            challenges_escalated: AtomicU64::new(0),
            datacenter_escalations_total: AtomicU64::new(0),
            country_escalations_total: AtomicU64::new(0),
            challenges_rejected: AtomicU64::new(0),
            cookie_exports_blocked: AtomicU64::new(0),
            replays_or_pools_blocked: AtomicU64::new(0),
            dynamic_sigs_blocked: AtomicU64::new(0),
            session_rate_limited_total: AtomicU64::new(0),
            upstream_errors_total: AtomicU64::new(0),
            event_logs_dropped_total: AtomicU64::new(0),
            verified_seo: AtomicCrawlerBucket::default(),
            social_preview: AtomicCrawlerBucket::default(),
            ai_search: AtomicCrawlerBucket::default(),
            ai_coding: AtomicCrawlerBucket::default(),
            ai_training: AtomicCrawlerBucket::default(),
            spoofed_seo: AtomicCrawlerBucket::default(),
            routes: DashMap::with_shard_amount(32),
            asns: DashMap::with_shard_amount(32),
            countries: DashMap::with_shard_amount(32),
            trends: TrafficTrendsCollector::new(),
            alert_signals: AlertSignalCollector::new(),
            gearbox: AutoGearbox::new(),
            diagnostics: ProxyTopologyDiagnostics::new(),
            next_intercept_id: AtomicU64::new(1),
            intercepts: Mutex::new(VecDeque::with_capacity(INTERCEPT_RING_CAPACITY)),
        }
    }

    /// Increments verified human pass-cookie hits.
    pub fn inc_human_passed(&self) {
        self.inc_human_passed_at(current_unix_sec());
    }

    /// Increments verified human pass-cookie hits attributed to `now_unix`.
    pub fn inc_human_passed_at(&self, now_unix: u64) {
        let ts = now_unix.max(1);
        self.human_passed_total.fetch_add(1, Ordering::Relaxed);
        self.rolling_60s.record(ts, true);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Passed);
    }

    /// Increments exempted route/protocol hits.
    pub fn inc_exempt_passed(&self) {
        self.inc_exempt_passed_at(current_unix_sec());
    }

    /// Increments exempted route/protocol hits attributed to `now_unix`.
    pub fn inc_exempt_passed_at(&self, now_unix: u64) {
        let ts = now_unix.max(1);
        self.exempt_passed_total.fetch_add(1, Ordering::Relaxed);
        self.rolling_60s.record(ts, true);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Passed);
    }

    /// Records issuance of a visitor challenge (`Silent` or `Checkbox`).
    pub fn inc_challenge_issued(&self, level: GateLevel) {
        self.inc_challenge_issued_at(current_unix_sec(), level);
    }

    /// Records issuance of a visitor challenge (`Silent` or `Checkbox`) attributed to `now_unix`.
    pub fn inc_challenge_issued_at(&self, now_unix: u64, level: GateLevel) {
        let ts = now_unix.max(1);
        self.rolling_60s.record(ts, false);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Challenged);
        match level {
            GateLevel::Checkbox => {
                self.checkbox_challenges_issued
                    .fetch_add(1, Ordering::Relaxed);
            }
            GateLevel::Exempt | GateLevel::Silent => {
                self.silent_challenges_issued
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records a solved visitor challenge (`Silent` or `Checkbox`).
    pub fn inc_challenge_solved(&self, level: GateLevel) {
        match level {
            GateLevel::Checkbox => {
                self.checkbox_challenges_solved
                    .fetch_add(1, Ordering::Relaxed);
            }
            GateLevel::Exempt | GateLevel::Silent => {
                self.silent_challenges_solved
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Records a zero-false-positive escalation from `Silent` to `Checkbox`.
    pub fn inc_challenge_escalated(&self) {
        self.challenges_escalated.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a pre-challenge `Silent -> Checkbox` escalation caused by a cloud datacenter ASN.
    pub fn inc_datacenter_escalation(&self) {
        self.datacenter_escalations_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a `Silent -> Checkbox` escalation caused by a `[geoip]` country rule.
    pub fn inc_country_escalation(&self) {
        self.country_escalations_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records traffic volume by ASN and ISO country within strictly bounded `256`-entry maps.
    pub fn record_asn_traffic(&self, identity: &IpNetworkIdentity, outcome: AsnTrafficOutcome) {
        if let Some(country) = CountryCode::from_normalized_ascii(&identity.country_code) {
            // `CountryCode` has at most 250 valid ISO values (< MAX_TRACKED_COUNTRIES = 256).
            self.countries.entry(country).or_default().record(outcome);
        }
        let Some(asn) = identity.asn else {
            return;
        };
        if let Some(existing) = self.asns.get(&asn) {
            existing.record(outcome);
            return;
        }
        if self.asns.len() >= MAX_TRACKED_ASNS {
            return;
        }
        self.asns
            .entry(asn)
            .or_insert_with(|| AsnAtomicStats::new(identity))
            .record(outcome);
    }

    /// Records a rejected challenge verification attempt.
    pub fn inc_challenge_rejected(&self) {
        self.inc_challenge_rejected_at(current_unix_sec());
    }

    /// Records a rejected challenge verification attempt attributed to `now_unix`.
    pub fn inc_challenge_rejected_at(&self, now_unix: u64) {
        let ts = now_unix.max(1);
        self.challenges_rejected.fetch_add(1, Ordering::Relaxed);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Blocked);
    }

    /// Records an explicit IP or ASN `403` policy denial into rolling pulse and trend buckets.
    pub fn inc_policy_denied(&self) {
        self.inc_policy_denied_at(current_unix_sec());
    }

    /// Records an explicit IP or ASN `403` policy denial attributed to `now_unix`.
    pub fn inc_policy_denied_at(&self, now_unix: u64) {
        let ts = now_unix.max(1);
        self.rolling_60s.record(ts, false);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Blocked);
    }

    /// Records a blocked cookie-export attempt (`AES-256-GCM` protocol binding mismatch).
    pub fn inc_cookie_export_blocked(&self) {
        self.cookie_exports_blocked.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a blocked nonce replay or multi-subnet proxy-pool session.
    pub fn inc_replay_or_pool_blocked(&self) {
        self.replays_or_pools_blocked
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records an API request rejected by `X-Silkgate-Sig` per-request dynamic signature verification.
    pub fn inc_dynamic_sig_blocked(&self) {
        self.inc_dynamic_sig_blocked_at(current_unix_sec());
    }

    /// Records an `X-Silkgate-Sig` rejection attributed to `now_unix`.
    pub fn inc_dynamic_sig_blocked_at(&self, now_unix: u64) {
        let ts = now_unix.max(1);
        self.rolling_60s.record(ts, false);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Blocked);
        self.dynamic_sigs_blocked.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a per-session (`session_id`) route rate-limit (`429`) hit.
    pub fn inc_session_rate_limited(&self) {
        self.inc_session_rate_limited_at(current_unix_sec());
    }

    /// Records a per-session (`session_id`) route rate-limit (`429`) hit attributed to `now_unix`.
    pub fn inc_session_rate_limited_at(&self, now_unix: u64) {
        let ts = now_unix.max(1);
        self.rolling_60s.record(ts, false);
        self.trends
            .record_global_traffic(ts, TrendTrafficKind::Blocked);
        self.session_rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a passive upstream origin error (`502/503/504` or connect failure).
    pub fn inc_upstream_error(&self) {
        self.inc_upstream_error_at(current_unix_sec());
    }

    /// Records a passive upstream origin error attributed to `now_unix`.
    pub fn inc_upstream_error_at(&self, now_unix: u64) {
        self.upstream_errors_total.fetch_add(1, Ordering::Relaxed);
        self.trends.record_global_upstream_error(now_unix.max(1));
    }

    /// Records a per-site request disposition into the `24h` (`1m`) and `7d` (`1h`) site trend rings.
    pub fn record_site_trend(&self, site_key: &str, kind: TrendTrafficKind) {
        self.trends
            .record_site_traffic(current_unix_sec(), site_key, kind);
    }

    /// Records a per-site request disposition at an explicit `timestamp_unix`.
    pub fn record_site_trend_at(
        &self,
        timestamp_unix: u64,
        site_key: &str,
        kind: TrendTrafficKind,
    ) {
        self.trends
            .record_site_traffic(timestamp_unix.max(1), site_key, kind);
    }

    /// Records a per-site upstream `5xx` or connection error into the site trend rings.
    pub fn record_site_upstream_error(&self, site_key: &str) {
        self.record_site_upstream_error_at(current_unix_sec(), site_key);
    }

    /// Records a per-site upstream `5xx` or connection error attributed to `timestamp_unix`.
    pub fn record_site_upstream_error_at(&self, timestamp_unix: u64, site_key: &str) {
        self.trends
            .record_site_upstream_error(timestamp_unix.max(1), site_key);
    }

    /// Prunes per-site trend rings whose keys are no longer active after a configuration hot-reload.
    pub fn reconcile_site_trends(&self, active_site_keys: &[String]) {
        self.trends.reconcile_configured_sites(active_site_keys);
    }

    /// Exports the lightweight global and per-site trend snapshot at `now_sec` without sorting
    /// route/ASN/country maps (used by the cold-path anomaly alert evaluator).
    #[must_use]
    pub fn trends_snapshot(&self, now_sec: u64) -> TrendsSnapshot {
        self.trends.snapshot_at(now_sec)
    }

    /// Records a fine-grained anomaly signal (`5xx`, `403`, `429`, `sig_403`, `challenge`) into
    /// `10s × 30` sliding alert rings for global, per-site, and custom `[[alerts.rules]]` matchers.
    pub fn record_alert_signal(
        &self,
        event: AlertSignalEvent<'_>,
        custom_rules: &[CompiledCustomAlertRule],
    ) {
        self.alert_signals.record_event(event, custom_rules);
    }

    /// Records an enforced intercept into fine-grained alert rings when its action is non-`observe_*`.
    pub fn record_alert_intercept_event(
        &self,
        event: &InterceptEvent<'_>,
        site_key: Option<&str>,
        custom_rules: &[CompiledCustomAlertRule],
    ) {
        let Some(kind) = classify_intercept_action_for_alert(event.action) else {
            return;
        };
        let source_summary = match event.network {
            Some(net) if !net.country_code.is_empty() => match net.asn {
                Some(asn) => format!("{} · {} AS{asn}", event.category, net.country_code),
                None => format!("{} · {}", event.category, net.country_code),
            },
            _ => event.category.to_owned(),
        };
        self.alert_signals.record_event(
            AlertSignalEvent {
                now_sec: event.timestamp_unix.max(1),
                kind,
                site_key,
                host: event.host,
                path: event.path,
                source: Some(&source_summary),
            },
            custom_rules,
        );
    }

    /// Records a failed Web Console login or invalid admin Bearer attempt (`1m` brute-force alert signal).
    pub fn record_admin_auth_failure(&self, now_sec: u64, client_ip_label: &str) {
        self.alert_signals
            .record_admin_login_failure(now_sec, client_ip_label);
    }

    /// Exports global, per-site (`1m`), and custom-rule (`1m`/`5m`) fine-grained alert signal counts.
    #[must_use]
    pub fn alert_signals_snapshot(
        &self,
        now_sec: u64,
        custom_rules: &[CompiledCustomAlertRule],
    ) -> AlertSignalsSnapshot {
        self.alert_signals.snapshot_at(now_sec, custom_rules)
    }

    /// Prunes removed sites and deleted custom alert rules from `alert_signals`.
    pub fn reconcile_alert_signals(
        &self,
        active_site_keys: &[String],
        custom_rules: &[CompiledCustomAlertRule],
    ) {
        self.alert_signals.reconcile(active_site_keys, custom_rules);
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn trends_snapshot_at(&self, now_sec: u64) -> TrendsSnapshot {
        self.trends.snapshot_at(now_sec)
    }

    /// Records a dropped non-blocking `JSONL` security stream line when the bounded queue is full.
    pub fn inc_event_log_dropped(&self) {
        self.inc_event_logs_dropped(1);
    }

    /// Records `count` dropped or failed `JSONL` audit records (`O(1)` atomic add).
    pub fn inc_event_logs_dropped(&self, count: u64) {
        if count > 0 {
            self.event_logs_dropped_total
                .fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Records a classified crawler hit and its policy disposition.
    pub fn record_crawler(&self, kind: CrawlerKind, action: BotAction) {
        self.record_crawler_at(current_unix_sec(), kind, action);
    }

    /// Records a classified crawler hit and its policy disposition attributed to `now_unix`.
    pub fn record_crawler_at(&self, now_unix: u64, kind: CrawlerKind, action: BotAction) {
        let ts = now_unix.max(1);
        self.rolling_60s.record(ts, action == BotAction::Allow);
        match action {
            BotAction::Allow => {
                self.trends
                    .record_global_traffic(ts, TrendTrafficKind::Passed);
            }
            BotAction::Deny => {
                self.trends
                    .record_global_traffic(ts, TrendTrafficKind::Blocked);
            }
            BotAction::Challenge => {}
        }
        match kind {
            CrawlerKind::VerifiedSeo => self.verified_seo.record(action),
            CrawlerKind::SocialPreview => self.social_preview.record(action),
            CrawlerKind::AiSearch => self.ai_search.record(action),
            CrawlerKind::AiCoding => self.ai_coding.record(action),
            CrawlerKind::AiTraining => self.ai_training.record(action),
            CrawlerKind::SpoofedSeo => self.spoofed_seo.record(action),
        }
    }

    /// Passively records upstream origin latency for `path` within a strictly bounded `256`-route table.
    pub fn record_route_latency(&self, path: &str, latency_us: u64) {
        let key = truncate_str(path, 256);
        if let Some(existing) = self.routes.get(key.as_str()) {
            existing.hits.fetch_add(1, Ordering::Relaxed);
            existing
                .total_latency_us
                .fetch_add(latency_us, Ordering::Relaxed);
            existing
                .max_latency_us
                .fetch_max(latency_us, Ordering::Relaxed);
            return;
        }
        if self.routes.len() >= MAX_TRACKED_ROUTES {
            return;
        }
        let stats = RouteAtomicStats::default();
        stats.hits.store(1, Ordering::Relaxed);
        stats.total_latency_us.store(latency_us, Ordering::Relaxed);
        stats.max_latency_us.store(latency_us, Ordering::Relaxed);
        self.routes.insert(key, stats);
    }

    /// Appends an entry to the 200-item live intercept ring buffer (evicting oldest when full)
    /// and returns its monotonic sequence `id`.
    pub fn record_intercept(&self, event: InterceptEvent<'_>) -> u64 {
        self.record_intercept_for_site(event, None)
    }

    /// Appends an intercept entry while attributing per-site trend spikes directly to `site_key`.
    pub fn record_intercept_for_site(
        &self,
        event: InterceptEvent<'_>,
        site_key: Option<&str>,
    ) -> u64 {
        let id = self.next_intercept_id.fetch_add(1, Ordering::Relaxed);
        let (asn, as_org, country, is_datacenter) = match event.network {
            Some(network) => (
                network.asn,
                truncate_str(&network.as_org, 48),
                truncate_str(&network.country_code, 4),
                network.is_datacenter,
            ),
            None => (None, String::new(), String::new(), false),
        };
        let record = InterceptRecord {
            id,
            timestamp_unix: event.timestamp_unix,
            client_ip: truncate_str(event.client_ip, 64),
            asn,
            as_org,
            country,
            is_datacenter,
            host: truncate_str(event.host, 255),
            method: truncate_str(event.method, 12),
            path: truncate_str(event.path, 160),
            user_agent: truncate_str(event.user_agent, 160),
            category: truncate_str(event.category, 32),
            reason: truncate_str(event.reason, 48),
            action: truncate_str(event.action, 32),
            verify_detail: None,
            challenge_nonce: None,
        };

        self.trends.record_intercept_spike_for_site(
            record.timestamp_unix.max(1),
            site_key,
            &record.host,
            &record.path,
            &record.category,
            &record.country,
            record.asn,
        );

        let mut ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.len() >= INTERCEPT_RING_CAPACITY {
            ring.pop_front();
        }
        ring.push_back(record);
        id
    }

    /// Returns the live intercept log ordered newest-first (`<= 200` items).
    #[must_use]
    pub fn recent_intercepts(&self) -> Vec<InterceptRecord> {
        let ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ring.iter().rev().cloned().collect()
    }

    /// Captures a consistent atomic telemetry snapshot for the Admin UI or `silkgate top`.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut top_routes: Vec<RouteTelemetryItem> = self
            .routes
            .iter()
            .map(|entry| {
                let hits = entry.value().hits.load(Ordering::Relaxed);
                let total_us = entry.value().total_latency_us.load(Ordering::Relaxed);
                let max_us = entry.value().max_latency_us.load(Ordering::Relaxed);
                let avg_ms = total_us.checked_div(hits).map_or(0, |us| us / 1_000);
                RouteTelemetryItem {
                    path: entry.key().clone(),
                    hits,
                    avg_latency_ms: avg_ms,
                    max_latency_ms: max_us / 1_000,
                }
            })
            .collect();
        top_routes.sort_by(|left, right| {
            right
                .hits
                .cmp(&left.hits)
                .then_with(|| left.path.cmp(&right.path))
        });
        top_routes.truncate(16);

        let mut top_asns: Vec<AsnTelemetryItem> = self
            .asns
            .iter()
            .map(|entry| AsnTelemetryItem {
                asn: *entry.key(),
                as_org: entry.value().as_org.clone(),
                country: entry.value().country.clone(),
                is_datacenter: entry.value().is_datacenter,
                allowed: entry.value().allowed.load(Ordering::Relaxed),
                challenged: entry.value().challenged.load(Ordering::Relaxed),
                denied: entry.value().denied.load(Ordering::Relaxed),
            })
            .collect();
        top_asns.sort_by(|left, right| {
            let left_intercepted = left.challenged.saturating_add(left.denied);
            let right_intercepted = right.challenged.saturating_add(right.denied);
            right_intercepted
                .cmp(&left_intercepted)
                .then_with(|| right.allowed.cmp(&left.allowed))
                .then_with(|| left.asn.cmp(&right.asn))
        });
        top_asns.truncate(12);

        let mut top_countries: Vec<CountryTelemetryItem> = self
            .countries
            .iter()
            .map(|entry| CountryTelemetryItem {
                country: entry.key().as_str().to_owned(),
                allowed: entry.value().allowed.load(Ordering::Relaxed),
                challenged: entry.value().challenged.load(Ordering::Relaxed),
                denied: entry.value().denied.load(Ordering::Relaxed),
            })
            .collect();
        top_countries.sort_by(|left, right| {
            let left_intercepted = left.challenged.saturating_add(left.denied);
            let right_intercepted = right.challenged.saturating_add(right.denied);
            right_intercepted
                .cmp(&left_intercepted)
                .then_with(|| right.allowed.cmp(&left.allowed))
                .then_with(|| left.country.cmp(&right.country))
        });
        top_countries.truncate(12);

        let now_sec = current_unix_sec();
        let (recent_60s_passed, recent_60s_intercepted) = self.rolling_60s.sum_recent_60s(now_sec);

        MetricsSnapshot {
            cumulative_since_unix: self.cumulative_since_unix.load(Ordering::Relaxed),
            human_passed_total: self.human_passed_total.load(Ordering::Relaxed),
            exempt_passed_total: self.exempt_passed_total.load(Ordering::Relaxed),
            recent_60s_passed,
            recent_60s_intercepted,
            silent_challenges_issued: self.silent_challenges_issued.load(Ordering::Relaxed),
            checkbox_challenges_issued: self.checkbox_challenges_issued.load(Ordering::Relaxed),
            silent_challenges_solved: self.silent_challenges_solved.load(Ordering::Relaxed),
            checkbox_challenges_solved: self.checkbox_challenges_solved.load(Ordering::Relaxed),
            challenges_escalated: self.challenges_escalated.load(Ordering::Relaxed),
            datacenter_escalations_total: self.datacenter_escalations_total.load(Ordering::Relaxed),
            country_escalations_total: self.country_escalations_total.load(Ordering::Relaxed),
            challenges_rejected: self.challenges_rejected.load(Ordering::Relaxed),
            cookie_exports_blocked: self.cookie_exports_blocked.load(Ordering::Relaxed),
            replays_or_pools_blocked: self.replays_or_pools_blocked.load(Ordering::Relaxed),
            dynamic_sigs_blocked: self.dynamic_sigs_blocked.load(Ordering::Relaxed),
            session_rate_limited_total: self.session_rate_limited_total.load(Ordering::Relaxed),
            upstream_errors_total: self.upstream_errors_total.load(Ordering::Relaxed),
            event_logs_dropped_total: self.event_logs_dropped_total.load(Ordering::Relaxed),
            verified_seo: self.verified_seo.load(),
            social_preview: self.social_preview.load(),
            ai_search: self.ai_search.load(),
            ai_coding: self.ai_coding.load(),
            ai_training: self.ai_training.load(),
            spoofed_seo: self.spoofed_seo.load(),
            top_routes,
            top_asns,
            top_countries,
            gearbox: self.gearbox.snapshot(),
            trends: self.trends.snapshot_at(now_sec),
        }
    }
}
