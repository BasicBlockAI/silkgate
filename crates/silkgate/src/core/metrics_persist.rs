//! Pure deterministic serialization, restoration, activity fingerprinting, and cumulative reset
//! logic for [`GatewayMetrics`] cold-path snapshots (`0` disk or network I/O in `src/core/`).

use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use super::asn::AsnTelemetryItem;
use super::country::{CountryCode, CountryTelemetryItem};
use super::metrics::{
    AsnAtomicStats, CountryAtomicStats, CrawlerBucketCounts, GatewayMetrics,
    INTERCEPT_RING_CAPACITY, InterceptRecord, MAX_TRACKED_ASNS, MAX_TRACKED_COUNTRIES,
    MAX_TRACKED_ROUTES, MetricsSnapshot, RouteAtomicStats, current_unix_sec, truncate_str,
};
use super::metrics_trends::TrendsSnapshot;

/// Schema version for [`PersistedTelemetry`].
pub const PERSISTED_TELEMETRY_VERSION: u32 = 1;

/// Raw route latency accumulator entry preserved across restarts so mean & peak latency remain exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedRouteStats {
    /// Normalized route path (`<= 96` characters).
    pub path: String,
    /// Cumulative proxied request count.
    pub hits: u64,
    /// Cumulative upstream latency in microseconds.
    pub total_latency_us: u64,
    /// Peak observed upstream latency in microseconds.
    pub max_latency_us: u64,
}

/// Strictly bounded cumulative telemetry snapshot persisted on the cold path (`telemetry.json`, `0600`).
///
/// Rolling 60-second live pulse counters (`recent_60s_*`) are intentionally excluded so post-restart
/// health indicators reflect live traffic immediately without stale historical pulses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedTelemetry {
    /// Wire schema version (`1`).
    #[serde(default = "default_version")]
    pub version: u32,
    /// Unix timestamp (seconds) marking when cumulative statistics started accruing.
    #[serde(default)]
    pub cumulative_since_unix: u64,
    /// Verified human pass-cookie requests forwarded to origin.
    #[serde(default)]
    pub human_passed_total: u64,
    /// Protocol/route-exempted requests forwarded to origin.
    #[serde(default)]
    pub exempt_passed_total: u64,
    /// Level 1 Silent WASM challenges served.
    #[serde(default)]
    pub silent_challenges_issued: u64,
    /// Level 2 Checkbox challenges served.
    #[serde(default)]
    pub checkbox_challenges_issued: u64,
    /// Silent challenges solved directly.
    #[serde(default)]
    pub silent_challenges_solved: u64,
    /// Checkbox challenges solved by physical interaction.
    #[serde(default)]
    pub checkbox_challenges_solved: u64,
    /// Silent challenges escalated gently to Level 2 Checkbox.
    #[serde(default)]
    pub challenges_escalated: u64,
    /// Pre-challenge `Silent -> Checkbox` escalations triggered by cloud datacenter ASNs.
    #[serde(default)]
    pub datacenter_escalations_total: u64,
    /// `Silent -> Checkbox` escalations triggered by `[geoip]` country rules.
    #[serde(default)]
    pub country_escalations_total: u64,
    /// Challenge submissions rejected.
    #[serde(default)]
    pub challenges_rejected: u64,
    /// Pass cookies rejected due to protocol fingerprint mismatch.
    #[serde(default)]
    pub cookie_exports_blocked: u64,
    /// Multi-subnet proxy-pool sessions or replayed nonces blocked.
    #[serde(default)]
    pub replays_or_pools_blocked: u64,
    /// API requests rejected by `X-Silkgate-Sig` verification.
    #[serde(default)]
    pub dynamic_sigs_blocked: u64,
    /// Per-session route rate-limit (`429`) triggers.
    #[serde(default)]
    pub session_rate_limited_total: u64,
    /// Passive upstream origin connection or `5xx` errors.
    #[serde(default)]
    pub upstream_errors_total: u64,
    /// Cumulative `VerifiedSeo` breakdown.
    #[serde(default)]
    pub verified_seo: CrawlerBucketCounts,
    /// Cumulative `SocialPreview` breakdown.
    #[serde(default)]
    pub social_preview: CrawlerBucketCounts,
    /// Cumulative `AiSearch` breakdown.
    #[serde(default)]
    pub ai_search: CrawlerBucketCounts,
    /// Cumulative `AiCoding` breakdown.
    #[serde(default)]
    pub ai_coding: CrawlerBucketCounts,
    /// Cumulative `AiTraining` breakdown.
    #[serde(default)]
    pub ai_training: CrawlerBucketCounts,
    /// Cumulative `SpoofedSeo` breakdown.
    #[serde(default)]
    pub spoofed_seo: CrawlerBucketCounts,
    /// Bounded route latency table (`<= 256` entries).
    #[serde(default)]
    pub routes: Vec<PersistedRouteStats>,
    /// Bounded Autonomous System aggregation table (`<= 256` entries).
    #[serde(default)]
    pub asns: Vec<AsnTelemetryItem>,
    /// Bounded ISO country aggregation table (`<= 256` entries).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub countries: Vec<CountryTelemetryItem>,
    /// Next monotonic sequence ID for `intercepts`.
    #[serde(default)]
    pub next_intercept_id: u64,
    /// Bounded recent intercept log ordered oldest-to-newest (`<= 200` entries, preserving real client IPs).
    #[serde(default)]
    pub intercepts: Vec<InterceptRecord>,
    /// Bounded trailing `24h` (`1m`) and `7d` (`1h`) global and per-site traffic trend rings.
    #[serde(default, skip_serializing_if = "TrendsSnapshot::is_empty")]
    pub trends: TrendsSnapshot,
}

const fn default_version() -> u32 {
    PERSISTED_TELEMETRY_VERSION
}

impl GatewayMetrics {
    /// Computes a zero-allocation `O(1)` fingerprint of cumulative activity so idle 30-second
    /// background checks skip serialization and disk writes completely.
    #[must_use]
    pub fn activity_fingerprint(&self) -> u64 {
        let mut acc = 0x9e37_79b9_7f4a_7c15_u64;
        let mut mix = |word: u64| {
            acc ^= word.wrapping_mul(0xbf58_476d_1ce4_e5b9);
            acc = acc.rotate_left(27).wrapping_mul(0x94d0_49bb_1331_11eb);
        };

        mix(self.persist_generation.load(Ordering::Relaxed));
        mix(self.cumulative_since_unix.load(Ordering::Relaxed));
        mix(self.human_passed_total.load(Ordering::Relaxed));
        mix(self.exempt_passed_total.load(Ordering::Relaxed));
        mix(self.silent_challenges_issued.load(Ordering::Relaxed));
        mix(self.checkbox_challenges_issued.load(Ordering::Relaxed));
        mix(self.silent_challenges_solved.load(Ordering::Relaxed));
        mix(self.checkbox_challenges_solved.load(Ordering::Relaxed));
        mix(self.challenges_escalated.load(Ordering::Relaxed));
        mix(self.datacenter_escalations_total.load(Ordering::Relaxed));
        mix(self.country_escalations_total.load(Ordering::Relaxed));
        mix(self.challenges_rejected.load(Ordering::Relaxed));
        mix(self.cookie_exports_blocked.load(Ordering::Relaxed));
        mix(self.replays_or_pools_blocked.load(Ordering::Relaxed));
        mix(self.dynamic_sigs_blocked.load(Ordering::Relaxed));
        mix(self.session_rate_limited_total.load(Ordering::Relaxed));
        mix(self.upstream_errors_total.load(Ordering::Relaxed));
        mix(self.next_intercept_id.load(Ordering::Relaxed));
        mix(self.trends.activity_sequence());

        for bucket in [
            self.verified_seo.load(),
            self.social_preview.load(),
            self.ai_search.load(),
            self.ai_coding.load(),
            self.ai_training.load(),
            self.spoofed_seo.load(),
        ] {
            mix(bucket.allowed);
            mix(bucket.challenged);
            mix(bucket.denied);
        }
        acc
    }

    /// Exports all bounded cumulative counters, route latencies, ASN totals, and the 200-entry
    /// real-IP intercept log for cold-path atomic snapshot persistence.
    #[must_use]
    pub fn export_persisted(&self) -> PersistedTelemetry {
        let mut routes: Vec<PersistedRouteStats> = self
            .routes
            .iter()
            .map(|entry| PersistedRouteStats {
                path: entry.key().clone(),
                hits: entry.value().hits.load(Ordering::Relaxed),
                total_latency_us: entry.value().total_latency_us.load(Ordering::Relaxed),
                max_latency_us: entry.value().max_latency_us.load(Ordering::Relaxed),
            })
            .collect();
        routes.sort_by(|left, right| {
            right
                .hits
                .cmp(&left.hits)
                .then_with(|| left.path.cmp(&right.path))
        });
        routes.truncate(MAX_TRACKED_ROUTES);

        let mut asns: Vec<AsnTelemetryItem> = self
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
        asns.sort_by_key(|item| item.asn);
        asns.truncate(MAX_TRACKED_ASNS);

        let mut countries: Vec<CountryTelemetryItem> = self
            .countries
            .iter()
            .map(|entry| CountryTelemetryItem {
                country: entry.key().as_str().to_owned(),
                allowed: entry.value().allowed.load(Ordering::Relaxed),
                challenged: entry.value().challenged.load(Ordering::Relaxed),
                denied: entry.value().denied.load(Ordering::Relaxed),
            })
            .collect();
        countries.sort_by(|left, right| left.country.cmp(&right.country));
        countries.truncate(MAX_TRACKED_COUNTRIES);

        let intercepts: Vec<InterceptRecord> = {
            let ring = self
                .intercepts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            ring.iter().cloned().collect()
        };

        PersistedTelemetry {
            version: PERSISTED_TELEMETRY_VERSION,
            cumulative_since_unix: self.cumulative_since_unix.load(Ordering::Relaxed),
            human_passed_total: self.human_passed_total.load(Ordering::Relaxed),
            exempt_passed_total: self.exempt_passed_total.load(Ordering::Relaxed),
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
            verified_seo: self.verified_seo.load(),
            social_preview: self.social_preview.load(),
            ai_search: self.ai_search.load(),
            ai_coding: self.ai_coding.load(),
            ai_training: self.ai_training.load(),
            spoofed_seo: self.spoofed_seo.load(),
            routes,
            asns,
            countries,
            next_intercept_id: self.next_intercept_id.load(Ordering::Relaxed),
            intercepts,
            trends: self.trends.snapshot_at(current_unix_sec()),
        }
    }

    /// Restores bounded cumulative counters, route latencies, ASN totals, and recent intercepts
    /// from a cold-path snapshot while leaving the live 60-second pulse clean.
    pub fn restore_persisted(&self, saved: PersistedTelemetry) {
        if saved.cumulative_since_unix > 0 {
            self.cumulative_since_unix
                .store(saved.cumulative_since_unix, Ordering::Relaxed);
        }
        self.human_passed_total
            .store(saved.human_passed_total, Ordering::Relaxed);
        self.exempt_passed_total
            .store(saved.exempt_passed_total, Ordering::Relaxed);
        self.silent_challenges_issued
            .store(saved.silent_challenges_issued, Ordering::Relaxed);
        self.checkbox_challenges_issued
            .store(saved.checkbox_challenges_issued, Ordering::Relaxed);
        self.silent_challenges_solved
            .store(saved.silent_challenges_solved, Ordering::Relaxed);
        self.checkbox_challenges_solved
            .store(saved.checkbox_challenges_solved, Ordering::Relaxed);
        self.challenges_escalated
            .store(saved.challenges_escalated, Ordering::Relaxed);
        self.datacenter_escalations_total
            .store(saved.datacenter_escalations_total, Ordering::Relaxed);
        self.country_escalations_total
            .store(saved.country_escalations_total, Ordering::Relaxed);
        self.challenges_rejected
            .store(saved.challenges_rejected, Ordering::Relaxed);
        self.cookie_exports_blocked
            .store(saved.cookie_exports_blocked, Ordering::Relaxed);
        self.replays_or_pools_blocked
            .store(saved.replays_or_pools_blocked, Ordering::Relaxed);
        self.dynamic_sigs_blocked
            .store(saved.dynamic_sigs_blocked, Ordering::Relaxed);
        self.session_rate_limited_total
            .store(saved.session_rate_limited_total, Ordering::Relaxed);
        self.upstream_errors_total
            .store(saved.upstream_errors_total, Ordering::Relaxed);

        self.verified_seo.store(saved.verified_seo);
        self.social_preview.store(saved.social_preview);
        self.ai_search.store(saved.ai_search);
        self.ai_coding.store(saved.ai_coding);
        self.ai_training.store(saved.ai_training);
        self.spoofed_seo.store(saved.spoofed_seo);

        self.routes.clear();
        for item in saved.routes.into_iter().take(MAX_TRACKED_ROUTES) {
            if item.path.is_empty() {
                continue;
            }
            self.routes.insert(
                truncate_str(&item.path, 256),
                RouteAtomicStats {
                    hits: AtomicU64::new(item.hits),
                    total_latency_us: AtomicU64::new(item.total_latency_us),
                    max_latency_us: AtomicU64::new(item.max_latency_us),
                },
            );
        }

        self.asns.clear();
        for item in saved.asns.into_iter().take(MAX_TRACKED_ASNS) {
            if item.asn == 0 {
                continue;
            }
            self.asns.insert(
                item.asn,
                AsnAtomicStats {
                    as_org: truncate_str(&item.as_org, 48),
                    country: truncate_str(&item.country, 4),
                    is_datacenter: item.is_datacenter,
                    allowed: AtomicU64::new(item.allowed),
                    challenged: AtomicU64::new(item.challenged),
                    denied: AtomicU64::new(item.denied),
                },
            );
        }

        self.countries.clear();
        for item in saved.countries.into_iter().take(MAX_TRACKED_COUNTRIES) {
            let Some(code) = CountryCode::from_normalized_ascii(&item.country)
                .or_else(|| CountryCode::parse(&item.country).ok())
            else {
                continue;
            };
            self.countries.insert(
                code,
                CountryAtomicStats {
                    allowed: AtomicU64::new(item.allowed),
                    challenged: AtomicU64::new(item.challenged),
                    denied: AtomicU64::new(item.denied),
                },
            );
        }

        let mut max_seen_id = 0_u64;
        let skip_count = saved
            .intercepts
            .len()
            .saturating_sub(INTERCEPT_RING_CAPACITY);
        let mut ring = self
            .intercepts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ring.clear();
        for record in saved.intercepts.into_iter().skip(skip_count) {
            max_seen_id = max_seen_id.max(record.id);
            ring.push_back(InterceptRecord {
                id: record.id,
                timestamp_unix: record.timestamp_unix,
                client_ip: truncate_str(&record.client_ip, 64),
                asn: record.asn,
                as_org: truncate_str(&record.as_org, 48),
                country: truncate_str(&record.country, 4),
                is_datacenter: record.is_datacenter,
                host: truncate_str(&record.host, 255),
                method: truncate_str(&record.method, 12),
                path: truncate_str(&record.path, 160),
                user_agent: truncate_str(&record.user_agent, 160),
                category: truncate_str(&record.category, 32),
                reason: truncate_str(&record.reason, 48),
                action: truncate_str(&record.action, 32),
                verify_detail: record
                    .verify_detail
                    .filter(|val| !val.is_empty())
                    .map(|val| truncate_str(&val, 48)),
                challenge_nonce: None,
            });
        }
        drop(ring);

        let next_id = saved
            .next_intercept_id
            .max(max_seen_id.saturating_add(1))
            .max(1);
        self.next_intercept_id.store(next_id, Ordering::Relaxed);
        self.trends.restore_at(&saved.trends, current_unix_sec());
    }

    /// Manually resets all cumulative counters, crawler breakdowns, route/ASN tables, and the
    /// intercept log while preserving the live 60-second pulse and updating `cumulative_since_unix`.
    #[must_use]
    pub fn reset_cumulative(&self) -> MetricsSnapshot {
        self.restore_persisted(PersistedTelemetry {
            version: PERSISTED_TELEMETRY_VERSION,
            cumulative_since_unix: current_unix_sec().max(1),
            human_passed_total: 0,
            exempt_passed_total: 0,
            silent_challenges_issued: 0,
            checkbox_challenges_issued: 0,
            silent_challenges_solved: 0,
            checkbox_challenges_solved: 0,
            challenges_escalated: 0,
            datacenter_escalations_total: 0,
            country_escalations_total: 0,
            challenges_rejected: 0,
            cookie_exports_blocked: 0,
            replays_or_pools_blocked: 0,
            dynamic_sigs_blocked: 0,
            session_rate_limited_total: 0,
            upstream_errors_total: 0,
            verified_seo: CrawlerBucketCounts::default(),
            social_preview: CrawlerBucketCounts::default(),
            ai_search: CrawlerBucketCounts::default(),
            ai_coding: CrawlerBucketCounts::default(),
            ai_training: CrawlerBucketCounts::default(),
            spoofed_seo: CrawlerBucketCounts::default(),
            routes: Vec::new(),
            asns: Vec::new(),
            countries: Vec::new(),
            next_intercept_id: 1,
            intercepts: Vec::new(),
            trends: TrendsSnapshot::default(),
        });
        self.diagnostics.reset();
        self.alert_signals.reset();
        self.persist_generation.fetch_add(1, Ordering::Relaxed);
        self.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use silkgate_proto::{BotAction, GateLevel};

    use super::*;
    use crate::core::asn::{AsnTrafficOutcome, IpNetworkIdentity};
    use crate::core::bots::CrawlerKind;
    use crate::core::metrics::InterceptEvent;

    #[test]
    fn persisted_telemetry_round_trips_real_ips_and_reset_preserves_live_60s_pulse() {
        let source = GatewayMetrics::new();
        source.inc_human_passed();
        source.inc_exempt_passed();
        source.inc_challenge_issued(GateLevel::Checkbox);
        source.inc_challenge_solved(GateLevel::Checkbox);
        source.inc_datacenter_escalation();
        source.record_crawler(CrawlerKind::AiTraining, BotAction::Deny);
        source.record_crawler(CrawlerKind::SpoofedSeo, BotAction::Deny);
        source.record_route_latency("/api/v1/chat", 14_000);
        let net = IpNetworkIdentity {
            asn: Some(24940),
            as_org: String::from("Hetzner Online GmbH"),
            country_code: String::from("DE"),
            is_datacenter: true,
        };
        source.record_asn_traffic(&net, AsnTrafficOutcome::Denied);
        source.record_intercept(InterceptEvent {
            timestamp_unix: 1_797_250_000,
            client_ip: "203.0.113.42",
            host: "blog.example.com",
            method: "GET",
            path: "/.env",
            user_agent: "Googlebot/2.1",
            category: "spoofed_seo",
            reason: "fcrdns_failed",
            action: "deny_403",
            network: Some(&net),
        });

        let exported = source.export_persisted();
        assert_eq!(exported.intercepts.len(), 1);
        assert_eq!(
            exported.intercepts.first().map(|r| r.client_ip.as_str()),
            Some("203.0.113.42")
        );

        let restored = GatewayMetrics::new();
        restored.restore_persisted(exported);
        let snap = restored.snapshot();
        assert_eq!(snap.human_passed_total, 1);
        assert_eq!(snap.exempt_passed_total, 1);
        assert_eq!(snap.ai_training.denied, 1);
        assert_eq!(snap.spoofed_seo.denied, 1);
        assert_eq!(snap.recent_60s_passed, 0);
        assert_eq!(snap.recent_60s_intercepted, 0);
        assert_eq!(snap.top_routes.first().map(|r| r.avg_latency_ms), Some(14));
        assert_eq!(snap.top_asns.first().map(|a| a.asn), Some(24940));
        assert_eq!(
            restored
                .recent_intercepts()
                .first()
                .map(|r| r.client_ip.as_str()),
            Some("203.0.113.42")
        );

        // Live pulse recorded right before manual cumulative reset stays intact while cumulative totals zero out.
        restored.inc_human_passed();
        let before_fp = restored.activity_fingerprint();
        let after_reset = restored.reset_cumulative();
        assert_ne!(restored.activity_fingerprint(), before_fp);
        assert_eq!(after_reset.human_passed_total, 0);
        assert_eq!(after_reset.ai_training.denied, 0);
        assert_eq!(after_reset.top_asns.len(), 0);
        assert_eq!(restored.recent_intercepts().len(), 0);
        assert_eq!(after_reset.recent_60s_passed, 1);
    }
}
