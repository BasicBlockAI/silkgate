//! Unit tests for 24-hour (`1m`) and 7-day (`1h`) global/per-site traffic trend rings,
//! rollover safety, spike heavy-hitter attribution, and `telemetry.json` persistence restoration.

use super::metrics::GatewayMetrics;
use super::metrics_trends::{
    HOUR_BUCKET_SECS, MAX_TRACKED_SITE_TRENDS, MINUTE_BUCKET_SECS, TrafficTrendsCollector,
    TrendTrafficKind, WINDOW_7D_SECS, WINDOW_24H_SECS,
};

#[test]
fn global_and_site_trends_roll_over_attribute_spikes_and_round_trip_persistence() {
    let collector = TrafficTrendsCollector::new();
    let base_ts = 1_780_000_020_u64; // 20s into a minute bucket

    collector.record_global_traffic(base_ts, TrendTrafficKind::Passed);
    collector.record_global_traffic(base_ts + 5, TrendTrafficKind::Passed);
    collector.record_global_traffic(base_ts + 10, TrendTrafficKind::Challenged);
    collector.record_global_traffic(base_ts + 15, TrendTrafficKind::Blocked);
    collector.record_global_traffic(base_ts + 16, TrendTrafficKind::Blocked);
    collector.record_global_upstream_error(base_ts + 18);

    collector.record_site_traffic(base_ts, "chat.example.com", TrendTrafficKind::Blocked);
    collector.record_site_traffic(base_ts + 2, "chat.example.com", TrendTrafficKind::Blocked);
    collector.record_site_upstream_error(base_ts + 3, "chat.example.com");

    // Record dominant spike target (2 hits on `/api/v1/chat` vs 1 hit on `/robots`):
    collector.record_intercept_spike(
        base_ts + 10,
        "chat.example.com",
        "/api/v1/chat",
        "ai_training",
        "DE",
        Some(24940),
    );
    collector.record_intercept_spike(
        base_ts + 15,
        "chat.example.com",
        "/api/v1/chat",
        "ai_training",
        "DE",
        Some(24940),
    );
    collector.record_intercept_spike(
        base_ts + 16,
        "blog.example.com",
        "/feed.xml",
        "spoofed_seo",
        "US",
        None,
    );

    // Record a point 2 hours earlier (outside 1h, inside 24h & 7d) and 3 days earlier (outside 24h, inside 7d):
    let two_hours_ago = base_ts - 2 * HOUR_BUCKET_SECS;
    let three_days_ago = base_ts - 3 * WINDOW_24H_SECS;
    collector.record_global_traffic(two_hours_ago, TrendTrafficKind::Passed);
    collector.record_global_traffic(three_days_ago, TrendTrafficKind::Blocked);

    let snap = collector.snapshot_at(base_ts + 20);
    assert_eq!(snap.minutes_24h.len(), 2);
    assert_eq!(snap.hours_7d.len(), 3);

    let latest_min = snap.minutes_24h.last();
    assert!(latest_min.is_some());
    if let Some(point) = latest_min {
        assert_eq!(
            point.ts,
            (base_ts / MINUTE_BUCKET_SECS) * MINUTE_BUCKET_SECS
        );
        assert_eq!(point.passed, 2);
        assert_eq!(point.challenged, 1);
        assert_eq!(point.blocked, 2);
        assert_eq!(point.upstream_errors, 1);
        assert_eq!(
            point.top_target.as_deref(),
            Some("chat.example.com/api/v1/chat")
        );
        assert_eq!(
            point.top_source.as_deref(),
            Some("ai_training · DE AS24940")
        );
    }

    let chat_site = snap.sites.get("chat.example.com");
    assert!(chat_site.is_some());
    if let Some(site_view) = chat_site {
        assert_eq!(site_view.minutes_24h.len(), 1);
        assert_eq!(
            site_view
                .minutes_24h
                .first()
                .and_then(|p| p.top_target.as_deref()),
            Some("/api/v1/chat")
        );
    }

    // Restore 10 minutes later (simulating upgrade/restart downtime):
    let restored = TrafficTrendsCollector::new();
    let restart_ts = base_ts + 10 * MINUTE_BUCKET_SECS;
    restored.restore_at(&snap, restart_ts);
    let after_restart = restored.snapshot_at(restart_ts);
    assert_eq!(after_restart.minutes_24h.len(), 2);
    assert_eq!(after_restart.hours_7d.len(), 3);
    assert!(after_restart.sites.contains_key("chat.example.com"));

    // Restore 8 days later -> all old 24h and 7d points expire cleanly to 0:
    let expired = TrafficTrendsCollector::new();
    expired.restore_at(&snap, base_ts + WINDOW_7D_SECS + HOUR_BUCKET_SECS);
    let after_expiry = expired.snapshot_at(base_ts + WINDOW_7D_SECS + HOUR_BUCKET_SECS);
    assert_eq!(after_expiry.minutes_24h.len(), 0);
    assert_eq!(after_expiry.hours_7d.len(), 0);
    assert!(after_expiry.sites.is_empty());
}

#[test]
fn per_site_trend_map_is_strictly_bounded_and_gateway_metrics_persists_trends() {
    let collector = TrafficTrendsCollector::new();
    let now = 1_780_100_000_u64;
    for idx in 0..(MAX_TRACKED_SITE_TRENDS + 20) {
        let host = format!("site-{idx}.example.com");
        collector.record_site_traffic(now, &host, TrendTrafficKind::Passed);
    }
    let snap = collector.snapshot_at(now);
    assert_eq!(snap.sites.len(), MAX_TRACKED_SITE_TRENDS);

    let metrics = GatewayMetrics::new();
    metrics.inc_human_passed();
    metrics.inc_policy_denied();
    metrics.inc_upstream_error();
    metrics.record_site_trend("api.example.com", TrendTrafficKind::Passed);
    let exported = metrics.export_persisted();
    assert_ne!(exported.trends.minutes_24h.len(), 0);
    assert!(exported.trends.sites.contains_key("api.example.com"));

    let restored_metrics = GatewayMetrics::new();
    restored_metrics.restore_persisted(exported);
    let live = restored_metrics.snapshot();
    assert_ne!(live.trends.minutes_24h.len(), 0);
    assert!(live.trends.sites.contains_key("api.example.com"));

    let reset_snap = restored_metrics.reset_cumulative();
    assert_eq!(reset_snap.trends.minutes_24h.len(), 0);
    assert!(reset_snap.trends.sites.is_empty());
}

#[test]
fn concurrent_site_creation_respects_cap_reconciles_reloads_and_matches_longest_wildcard() {
    use std::sync::Arc;
    use std::thread;

    let collector = Arc::new(TrafficTrendsCollector::new());
    let now = 1_780_200_040_u64;

    let mut handles = Vec::new();
    for worker in 0..16_usize {
        let c = Arc::clone(&collector);
        handles.push(thread::spawn(move || {
            for idx in 0..64_usize {
                let host = format!("race-{}.example.com", (worker * 7 + idx) % 64);
                c.record_site_traffic(now, &host, TrendTrafficKind::Passed);
            }
        }));
    }
    for handle in handles {
        assert!(handle.join().is_ok());
    }
    assert_eq!(
        collector.snapshot_at(now).sites.len(),
        MAX_TRACKED_SITE_TRENDS
    );

    // Reconcile down to two overlapping wildcard sites + one new exact site:
    let active = vec![
        String::from("*.example.com"),
        String::from("*.api.example.com"),
        String::from("fresh.example.com"),
    ];
    collector.reconcile_configured_sites(&active);
    collector.record_site_traffic(now, "fresh.example.com", TrendTrafficKind::Blocked);

    // First-hit intercept on `*.api.example.com` creates its series immediately;
    // fallback host matching also picks longest wildcard `*.api.example.com` over `*.example.com`:
    collector.record_site_traffic(now, "*.example.com", TrendTrafficKind::Challenged);
    collector.record_intercept_spike_for_site(
        now,
        Some("*.api.example.com"),
        "v1.api.example.com",
        "/v1/completions",
        "ai_training",
        "DE",
        Some(24940),
    );
    collector.record_site_traffic(now, "*.api.example.com", TrendTrafficKind::Blocked);
    collector.record_intercept_spike_for_site(
        now + 1,
        None,
        "v2.api.example.com",
        "/v1/completions",
        "ai_training",
        "DE",
        Some(24940),
    );

    let snap = collector.snapshot_at(now + 2);
    assert!(snap.sites.contains_key("fresh.example.com"));
    let api_wild = snap.sites.get("*.api.example.com");
    assert!(api_wild.is_some());
    if let Some(series) = api_wild {
        assert_eq!(
            series
                .minutes_24h
                .first()
                .and_then(|p| p.top_target.as_deref()),
            Some("/v1/completions")
        );
    }
    let root_wild = snap.sites.get("*.example.com");
    assert!(root_wild.is_some_and(|s| {
        s.minutes_24h
            .first()
            .and_then(|p| p.top_target.as_deref())
            .is_none()
    }));

    // Stale in-flight requests referencing a removed site (`race-0.example.com`) MUST NOT resurrect its ring:
    collector.record_site_traffic(now + 3, "race-0.example.com", TrendTrafficKind::Passed);
    collector.record_site_upstream_error(now + 3, "race-0.example.com");
    assert!(
        !collector
            .snapshot_at(now + 3)
            .sites
            .contains_key("race-0.example.com")
    );
}

#[test]
fn canonical_timestamp_attribution_keeps_global_and_site_buckets_aligned_across_minute_boundary() {
    let metrics = GatewayMetrics::new();
    let now = super::metrics_types::current_unix_sec();
    let minute_start = (now / MINUTE_BUCKET_SECS) * MINUTE_BUCKET_SECS;
    let prev_minute_ingress = minute_start.saturating_sub(1); // XX:59s before boundary

    metrics.reconcile_site_trends(&[String::from("app.example.com")]);
    metrics.inc_human_passed_at(prev_minute_ingress);
    metrics.record_site_trend_at(
        prev_minute_ingress,
        "app.example.com",
        TrendTrafficKind::Passed,
    );
    metrics.inc_upstream_error_at(prev_minute_ingress);
    metrics.record_site_upstream_error_at(prev_minute_ingress, "app.example.com");

    let snap = metrics.trends.snapshot_at(minute_start + 5);
    let expected_bucket = (prev_minute_ingress / MINUTE_BUCKET_SECS) * MINUTE_BUCKET_SECS;
    assert_eq!(snap.minutes_24h.len(), 1);
    assert_eq!(
        snap.minutes_24h
            .first()
            .map(|b| (b.ts, b.passed, b.upstream_errors)),
        Some((expected_bucket, 1, 1))
    );
    let site_pts = snap.sites.get("app.example.com").map(|s| &s.minutes_24h);
    assert_eq!(
        site_pts
            .and_then(|pts| pts.first())
            .map(|b| (b.ts, b.passed, b.upstream_errors)),
        Some((expected_bucket, 1, 1))
    );
}
