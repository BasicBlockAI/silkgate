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
