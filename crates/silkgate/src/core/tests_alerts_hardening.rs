//! Regression tests for priority-ordered alert incident capacity, chat-platform mention
//! neutralization (`Discord` `allowed_mentions` & `Slack` mrkdwn escaping), and isolated
//! per-signal source attribution (`AdminAuthFailed` vs. visitor traffic).

use std::collections::BTreeMap;

use super::alerts::{
    AlertEvaluationInput, AlertEvaluator, AlertThresholds, CertHealthObservation,
    MAX_TRACKED_ALERT_INCIDENTS,
};
use super::alerts_format::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertMetricsPayload, AlertNotification,
    WebhookFormat, prepare_webhook_request,
};
use super::alerts_signals::{
    AlertChannelTarget, AlertSignalCollector, AlertSignalEvent, AlertSignalSampleKind,
    CompiledCustomAlertRule, CustomAlertRuleSpec, CustomAlertSignal,
};
use super::metrics_trends::{SiteTrendSeriesView, TrendBucketPoint, TrendsSnapshot};

#[test]
fn thirty_two_sites_saturating_traffic_alerts_never_suppress_cert_admin_or_custom_rule_alerts() {
    let collector = AlertSignalCollector::new();
    let mut sites = BTreeMap::new();
    for idx in 0..32_u32 {
        let host = format!("site-{idx:02}.example.com");
        sites.insert(
            host.clone(),
            SiteTrendSeriesView {
                minutes_24h: vec![TrendBucketPoint {
                    ts: 30_000,
                    passed: 10,
                    challenged: 50,
                    blocked: 80,
                    upstream_errors: 0,
                    top_target: None,
                    top_source: None,
                }],
                hours_7d: Vec::new(),
            },
        );
        for _ in 0..80 {
            collector.record_event(
                AlertSignalEvent {
                    now_sec: 30_010,
                    kind: AlertSignalSampleKind::Blocked403,
                    site_key: Some(&host),
                    host: &host,
                    path: "/scan",
                    source: Some("ip_policy · DE"),
                },
                &[],
            );
        }
        for _ in 0..40 {
            collector.record_event(
                AlertSignalEvent {
                    now_sec: 30_010,
                    kind: AlertSignalSampleKind::RateLimit429,
                    site_key: Some(&host),
                    host: &host,
                    path: "/api/chat",
                    source: Some("api_shield · US"),
                },
                &[],
            );
        }
    }
    for _ in 0..6 {
        collector.record_admin_login_failure(30_012, "203.0.113.99");
    }

    let sms_rule = CompiledCustomAlertRule::compile(CustomAlertRuleSpec {
        index: 0,
        name: String::from("SMS flood"),
        signal: CustomAlertSignal::ApiAbuse,
        host: None,
        path: Some(String::from("/api/sms/*")),
        window_secs: 60,
        threshold: 3,
        cooldown_secs: 300,
        channels: AlertChannelTarget::All,
    });
    let rules = vec![sms_rule];
    for _ in 0..4 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 30_012,
                kind: AlertSignalSampleKind::DynamicSig403,
                site_key: None,
                host: "api.example.com",
                path: "/api/sms/send",
                source: Some("api_shield · SG"),
            },
            &rules,
        );
    }

    let trends = TrendsSnapshot {
        now_unix: 30_015,
        minutes_24h: vec![TrendBucketPoint {
            ts: 30_000,
            passed: 320,
            challenged: 1_600,
            blocked: 2_560,
            upstream_errors: 0,
            top_target: None,
            top_source: None,
        }],
        hours_7d: Vec::new(),
        sites,
    };
    let certs = vec![CertHealthObservation {
        domain: String::from("critical.example.com"),
        expires_at_unix: Some(30_015 + 2 * 86_400),
        consecutive_failures: 0,
        last_error: None,
    }];
    let thresholds = AlertThresholds {
        block_spike_per_min: 100,
        ..AlertThresholds::default()
    };
    let snap = collector.snapshot_at(30_015, &rules);
    let mut evaluator = AlertEvaluator::new();
    let actions = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 30_015,
        thresholds,
        trends: &trends,
        signals: Some(&snap),
        custom_rules: &rules,
        has_configured_sites: true,
        certs: &certs,
    });

    assert!(actions.len() >= 99);
    assert!(evaluator.active_incident_count() <= MAX_TRACKED_ALERT_INCIDENTS);
    assert!(
        actions
            .iter()
            .any(|a| a.notification.event == AlertEventKind::TlsCert
                && a.notification.site.as_deref() == Some("critical.example.com"))
    );
    assert!(
        actions
            .iter()
            .any(|a| a.notification.event == AlertEventKind::AdminAuthFailed
                && a.notification.metrics.top_source.as_deref() == Some("203.0.113.99"))
    );
    assert!(
        actions
            .iter()
            .any(|a| a.notification.event == AlertEventKind::CustomRule)
    );
}

#[test]
fn crafted_request_paths_with_chat_mentions_are_neutralized_and_discord_sets_empty_allowed_mentions()
 {
    let notif = AlertNotification {
        event: AlertEventKind::Blocked403,
        lifecycle: AlertLifecycle::Firing,
        locale: AlertLocale::En,
        timestamp_unix: 40_000,
        site: Some(String::from("decoy.example")),
        metrics: AlertMetricsPayload {
            blocked_per_min: 80,
            observed_count: 80,
            threshold: 60,
            top_target: Some(String::from(
                "decoy.example/@everyone/@HERE/<@12345>/<@&999>/<!channel>/<at id=all>",
            )),
            top_source: Some(String::from("spoofed_seo\nforged_line")),
            ..AlertMetricsPayload::default()
        },
    };

    let lines = notif.render_summary_lines();
    let joined = lines.join("\n");
    assert!(!joined.contains("@everyone"));
    assert!(!joined.to_ascii_lowercase().contains("@here"));
    assert!(!joined.contains("<@"));
    assert!(!joined.contains("<!"));
    assert!(!joined.contains("<at"));
    assert!(!joined.contains("\nforged_line"));
    assert!(joined.contains("%40everyone"));

    let discord_outcome = prepare_webhook_request(
        "https://discord.com/api/webhooks/123456789/abcdef_token",
        None,
        WebhookFormat::Auto,
        &notif,
        40_000_000,
    );
    assert!(discord_outcome.is_ok());
    let Ok(discord_prepared) = discord_outcome else {
        return;
    };
    let parsed_discord = serde_json::from_slice::<serde_json::Value>(&discord_prepared.body);
    assert!(parsed_discord.is_ok());
    let Ok(discord_json) = parsed_discord else {
        return;
    };
    assert_eq!(
        discord_json.get("allowed_mentions"),
        Some(&serde_json::json!({ "parse": [] }))
    );

    let slack_outcome = prepare_webhook_request(
        "https://hooks.slack.com/services/T000/B000/XXXX",
        None,
        WebhookFormat::Auto,
        &notif,
        40_000_000,
    );
    assert!(slack_outcome.is_ok());
    let Ok(slack_prepared) = slack_outcome else {
        return;
    };
    let slack_body = String::from_utf8_lossy(&slack_prepared.body);
    assert!(!slack_body.contains("<!channel>"));
}

#[test]
fn unrelated_visitor_challenges_and_blocks_never_overwrite_admin_login_or_api_abuse_attribution() {
    let collector = AlertSignalCollector::new();
    for _ in 0..5 {
        collector.record_admin_login_failure(50_010, "198.51.100.44");
    }
    for _ in 0..35 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 50_011,
                kind: AlertSignalSampleKind::DynamicSig403,
                site_key: None,
                host: "api.example.com",
                path: "/api/v1/checkout",
                source: Some("api_shield · NL AS14061"),
            },
            &[],
        );
    }
    for _ in 0..20 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 50_013,
                kind: AlertSignalSampleKind::ChallengeIssued,
                site_key: None,
                host: "www.example.com",
                path: "/blog",
                source: Some("visitor · JP AS2516"),
            },
            &[],
        );
        collector.record_event(
            AlertSignalEvent {
                now_sec: 50_014,
                kind: AlertSignalSampleKind::Blocked403,
                site_key: None,
                host: "www.example.com",
                path: "/.env",
                source: Some("ip_policy · RU AS12389"),
            },
            &[],
        );
    }

    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds {
        blocked_403_per_min: 60,
        api_abuse_per_min: 30,
        admin_login_failed_per_min: 5,
        ..AlertThresholds::default()
    };
    let empty_trends = TrendsSnapshot::default();
    let snap = collector.snapshot_at(50_015, &[]);
    let actions = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 50_015,
        thresholds,
        trends: &empty_trends,
        signals: Some(&snap),
        custom_rules: &[],
        has_configured_sites: false,
        certs: &[],
    });

    let admin_act = actions
        .iter()
        .find(|a| a.notification.event == AlertEventKind::AdminAuthFailed);
    assert!(admin_act.is_some());
    assert_eq!(
        admin_act.and_then(|a| a.notification.metrics.top_source.as_deref()),
        Some("198.51.100.44")
    );

    let api_act = actions
        .iter()
        .find(|a| a.notification.event == AlertEventKind::ApiAbuse);
    assert!(api_act.is_some());
    assert_eq!(
        api_act.and_then(|a| a.notification.metrics.top_target.as_deref()),
        Some("api.example.com/api/v1/checkout")
    );
    assert_eq!(
        api_act.and_then(|a| a.notification.metrics.top_source.as_deref()),
        Some("api_shield · NL AS14061")
    );
}
