//! Unit tests for fine-grained `10s × 30` anomaly signal rings, viral-traffic zero-false-positive
//! separation (`Blocked403` vs. `Silent` challenges), `ApiAbuse` & `AdminAuthFailed` detectors,
//! per-domain / per-path `[[alerts.rules]]`, per-channel partial-failure retries, and MIME email encoding.

use std::collections::BTreeMap;

use super::alerts::{
    AlertEvaluationInput, AlertEvaluator, AlertThresholds, CertHealthObservation, IncidentKey,
};
use super::alerts_email::{build_alert_mime_message, validate_email_address, validate_smtp_host};
use super::alerts_format::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertNotification, WebhookFormat,
    prepare_webhook_request, validate_webhook_url_and_format,
};
use super::alerts_signals::{
    AlertChannelTarget, AlertSignalCollector, AlertSignalEvent, AlertSignalSampleKind, ChannelMask,
    CompiledCustomAlertRule, CustomAlertRuleSpec, CustomAlertSignal,
    classify_intercept_action_for_alert,
};
use super::metrics_trends::TrendsSnapshot;

#[test]
fn viral_silent_challenges_do_not_trigger_blocked_403_while_hard_blocks_and_admin_failures_fire() {
    let collector = AlertSignalCollector::new();
    // 500 legitimate new visitors hitting `challenge_silent` + 300 `observe_deny_403` dry-run hits:
    assert_eq!(
        classify_intercept_action_for_alert("observe_deny_403"),
        None
    );
    for _ in 0..500 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 10_000,
                kind: AlertSignalSampleKind::ChallengeIssued,
                site_key: None,
                host: "blog.example.com",
                path: "/viral-post",
                source: Some("visitor · CN"),
            },
            &[],
        );
    }

    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds {
        locale: AlertLocale::ZhCn,
        active_channels: ChannelMask::ALL,
        blocked_403_per_min: 60,
        api_abuse_per_min: 30,
        admin_login_failed_per_min: 5,
        ..AlertThresholds::default()
    };
    let empty_trends = TrendsSnapshot::default();
    let snap_viral = collector.snapshot_at(10_005, &[]);

    let viral_actions = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 10_005,
        thresholds,
        trends: &empty_trends,
        signals: Some(&snap_viral),
        custom_rules: &[],
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(
        viral_actions.len(),
        0,
        "normal browser challenges must never page operators under Blocked403"
    );

    // Now record 32 API Shield rejections (20 `429` + 12 `sig_403`) and 5 failed admin logins:
    for _ in 0..20 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 10_010,
                kind: AlertSignalSampleKind::RateLimit429,
                site_key: None,
                host: "api.example.com",
                path: "/api/chat",
                source: Some("api_shield · US AS14061"),
            },
            &[],
        );
    }
    for _ in 0..12 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 10_012,
                kind: AlertSignalSampleKind::DynamicSig403,
                site_key: None,
                host: "api.example.com",
                path: "/api/chat",
                source: Some("api_shield · US AS14061"),
            },
            &[],
        );
    }
    for _ in 0..5 {
        collector.record_admin_login_failure(10_012, "198.51.100.77");
    }

    let snap_attack = collector.snapshot_at(10_015, &[]);
    let actions = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 10_015,
        thresholds,
        trends: &empty_trends,
        signals: Some(&snap_attack),
        custom_rules: &[],
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(actions.len(), 2);
    assert!(actions.iter().any(|a| {
        a.notification.event == AlertEventKind::ApiAbuse
            && a.notification.metrics.rate_limit_429_per_min == 20
            && a.notification.metrics.dynamic_sig_403_per_min == 12
    }));
    assert!(actions.iter().any(|a| {
        a.notification.event == AlertEventKind::AdminAuthFailed
            && a.notification.metrics.admin_auth_failed_per_min == 5
            && a.notification.metrics.top_source.as_deref() == Some("198.51.100.77")
    }));
}

#[test]
fn custom_5m_domain_and_path_rule_routes_to_email_and_partial_failure_retries_only_failed_channel()
{
    let sms_rule = CompiledCustomAlertRule::compile(CustomAlertRuleSpec {
        index: 0,
        name: String::from("短信接口防刷"),
        signal: CustomAlertSignal::ApiAbuse,
        host: Some(String::from("api.example.com")),
        path: Some(String::from("/api/sms/*")),
        window_secs: 300,
        threshold: 5,
        cooldown_secs: 600,
        channels: AlertChannelTarget::All,
    });
    let rules = vec![sms_rule];
    let collector = AlertSignalCollector::new();

    // Events on a different domain or different path must NOT increment the `/api/sms/*` rule:
    for _ in 0..10 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 20_000,
                kind: AlertSignalSampleKind::RateLimit429,
                site_key: None,
                host: "www.example.com",
                path: "/api/sms/send",
                source: None,
            },
            &rules,
        );
        collector.record_event(
            AlertSignalEvent {
                now_sec: 20_000,
                kind: AlertSignalSampleKind::RateLimit429,
                site_key: None,
                host: "api.example.com",
                path: "/api/profile",
                source: None,
            },
            &rules,
        );
    }

    // Spread 5 hits across a 4-minute span (`20_000` .. `20_240`) on `api.example.com/api/sms/send`:
    for offset in [0_u64, 60, 120, 180, 240] {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 20_000 + offset,
                kind: AlertSignalSampleKind::DynamicSig403,
                site_key: None,
                host: "api.example.com",
                path: "/api/sms/send",
                source: Some("api_shield · HK"),
            },
            &rules,
        );
    }

    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds {
        locale: AlertLocale::ZhCn,
        active_channels: ChannelMask::ALL,
        origin_5xx_per_min: 0,
        blocked_403_per_min: 0,
        api_abuse_per_min: 0,
        admin_login_failed_per_min: 0,
        ..AlertThresholds::default()
    };
    let empty_trends = TrendsSnapshot {
        now_unix: 20_245,
        minutes_24h: Vec::new(),
        hours_7d: Vec::new(),
        sites: BTreeMap::new(),
    };
    let snap = collector.snapshot_at(20_245, &rules);

    let first_tick = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 20_245,
        thresholds,
        trends: &empty_trends,
        signals: Some(&snap),
        custom_rules: &rules,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(first_tick.len(), 1);
    let Some(act) = first_tick.first() else {
        return;
    };
    assert_eq!(act.notification.event, AlertEventKind::CustomRule);
    assert_eq!(act.channels, ChannelMask::ALL);
    assert!(act.notification.render_title().contains("短信接口防刷"));

    // Simulate Webhook succeeding while Email transiently fails:
    evaluator.mark_channel_delivered(
        &act.key,
        AlertLifecycle::Firing,
        ChannelMask::WEBHOOK,
        act.target_channels,
        20_245,
    );
    evaluator.mark_channel_delivery_failed(&act.key, ChannelMask::EMAIL, 20_245);

    // After 30s backoff (`20_280`), retry MUST target ONLY `EMAIL` (zero duplicate Webhook spam!):
    let snap_retry = collector.snapshot_at(20_280, &rules);
    let retry_tick = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 20_280,
        thresholds,
        trends: &empty_trends,
        signals: Some(&snap_retry),
        custom_rules: &rules,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(retry_tick.len(), 1);
    assert_eq!(
        retry_tick.first().map(|a| a.channels),
        Some(ChannelMask::EMAIL)
    );

    // If the operator disables the broken `EMAIL` channel (`active_channels = WEBHOOK`),
    // `WEBHOOK` MUST NOT get stuck forever: once the rule's `600s` cooldown elapses (`20_850`),
    // `WEBHOOK` fires its scheduled repeat reminder cleanly:
    for offset in [560_u64, 580, 600, 602, 604] {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 20_245 + offset,
                kind: AlertSignalSampleKind::DynamicSig403,
                site_key: None,
                host: "api.example.com",
                path: "/api/sms/send",
                source: Some("api_shield · HK"),
            },
            &rules,
        );
    }
    let webhook_only_thresholds = AlertThresholds {
        active_channels: ChannelMask::WEBHOOK,
        ..thresholds
    };
    let snap_repeat = collector.snapshot_at(20_850, &rules);
    let repeat_tick = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 20_850,
        thresholds: webhook_only_thresholds,
        trends: &empty_trends,
        signals: Some(&snap_repeat),
        custom_rules: &rules,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(repeat_tick.len(), 1);
    assert_eq!(
        repeat_tick.first().map(|a| a.channels),
        Some(ChannelMask::WEBHOOK)
    );
}

#[test]
fn custom_rule_24h_cooldown_survives_multi_hour_inactivity_beyond_global_cooldown() {
    let daily_rule = CompiledCustomAlertRule::compile(CustomAlertRuleSpec {
        index: 0,
        name: String::from("Login daily burst"),
        signal: CustomAlertSignal::Blocked403,
        host: Some(String::from("auth.example.com")),
        path: Some(String::from("/login*")),
        window_secs: 60,
        threshold: 3,
        cooldown_secs: 86_400, // 24 hours (much longer than global 900s cooldown)
        channels: AlertChannelTarget::Webhook,
    });
    let rules = vec![daily_rule];
    let collector = AlertSignalCollector::new();
    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds {
        active_channels: ChannelMask::WEBHOOK,
        cooldown_secs: 900,
        origin_5xx_per_min: 0,
        blocked_403_per_min: 0,
        api_abuse_per_min: 0,
        admin_login_failed_per_min: 0,
        ..AlertThresholds::default()
    };
    let empty_trends = TrendsSnapshot::default();

    for _ in 0..3 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 100_000,
                kind: AlertSignalSampleKind::Blocked403,
                site_key: None,
                host: "auth.example.com",
                path: "/login",
                source: None,
            },
            &rules,
        );
    }
    let snap1 = collector.snapshot_at(100_005, &rules);
    let first = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 100_005,
        thresholds,
        trends: &empty_trends,
        signals: Some(&snap1),
        custom_rules: &rules,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(first.len(), 1);
    if let Some(act) = first.first() {
        evaluator.mark_channel_delivered(
            &act.key,
            AlertLifecycle::Firing,
            ChannelMask::WEBHOOK,
            act.target_channels,
            100_005,
        );
    }

    // Quiet ticks transition to inactive and resolve:
    for quiet_ts in [100_120_u64, 100_130, 100_140] {
        let q_snap = collector.snapshot_at(quiet_ts, &rules);
        for act in evaluator.evaluate(AlertEvaluationInput {
            now_unix: quiet_ts,
            thresholds,
            trends: &empty_trends,
            signals: Some(&q_snap),
            custom_rules: &rules,
            has_configured_sites: false,
            certs: &[],
        }) {
            evaluator.mark_channel_delivered(
                &act.key,
                AlertLifecycle::Resolved,
                ChannelMask::WEBHOOK,
                act.target_channels,
                quiet_ts,
            );
        }
    }

    // 3 hours later (`110_800`, well past `2 * 900 = 1_800s` global retention, still inside `86_400s`),
    // another burst MUST still be suppressed by the rule's 24-hour cooldown:
    let idle_snap = collector.snapshot_at(110_700, &rules);
    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 110_700,
                thresholds,
                trends: &empty_trends,
                signals: Some(&idle_snap),
                custom_rules: &rules,
                has_configured_sites: false,
                certs: &[],
            })
            .len(),
        0
    );
    for _ in 0..4 {
        collector.record_event(
            AlertSignalEvent {
                now_sec: 110_800,
                kind: AlertSignalSampleKind::Blocked403,
                site_key: None,
                host: "auth.example.com",
                path: "/login",
                source: None,
            },
            &rules,
        );
    }
    let burst_snap = collector.snapshot_at(110_805, &rules);
    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 110_805,
                thresholds,
                trends: &empty_trends,
                signals: Some(&burst_snap),
                custom_rules: &rules,
                has_configured_sites: false,
                certs: &[],
            })
            .len(),
        0,
        "24h custom-rule cooldown must survive multi-hour inactivity"
    );
}

#[test]
fn email_validators_block_header_injection_and_mime_builder_encodes_utf8_multipart() {
    assert_eq!(
        validate_email_address("  Ops.Team@Example.COM "),
        Ok(String::from("Ops.Team@example.com"))
    );
    assert!(validate_email_address("victim@example.com\r\nBcc:evil@attacker.com").is_err());
    assert!(validate_email_address("<admin@example.com>").is_err());
    assert!(validate_smtp_host("smtp.qq.com").is_ok());
    assert!(validate_smtp_host("169.254.169.254").is_err());
    assert!(validate_smtp_host("metadata.google.internal").is_err());
    assert!(validate_smtp_host("smtp.qq.com:465").is_err());

    let probe = AlertNotification::test_email_probe(AlertLocale::ZhCn, 1_798_761_600);
    let mime_bytes = build_alert_mime_message(
        "alerts@example.com",
        Some("SilkGate 网关 (Oncall)"),
        &[
            String::from("ops@example.com"),
            String::from("oncall@example.com"),
        ],
        &probe,
    );
    assert!(mime_bytes.is_ok(), "unexpected MIME error: {mime_bytes:?}");
    let mime = String::from_utf8_lossy(&mime_bytes.unwrap_or_default()).into_owned();
    assert!(mime.contains("ops@example.com"));
    assert!(mime.contains("oncall@example.com"));
    assert!(mime.contains("Date: Fri, 01 Jan 2027 00:00:00 +0000"));
    assert!(
        mime.to_ascii_lowercase()
            .contains("message-id: <sg-1798761600-")
    );
    assert!(mime.contains("@example.com>"));
    assert!(
        mime.to_ascii_lowercase()
            .contains("content-type: multipart/alternative")
    );

    // Malformed webhook URL errors MUST NOT echo capability tokens embedded in the raw URL:
    let bad_url_res = validate_webhook_url_and_format(
        "https://hooks.slack.com:badport/services/T00/B00/TOP_SECRET_WEBHOOK_CAPABILITY",
        WebhookFormat::Auto,
    );
    assert!(bad_url_res.is_err());
    if let Err(bad_url_err) = bad_url_res {
        assert!(
            !bad_url_err.contains("TOP_SECRET_WEBHOOK_CAPABILITY"),
            "URL parse error leaked webhook token: {bad_url_err}"
        );
    }
    assert!(
        mime.to_ascii_lowercase()
            .contains("content-type: text/plain; charset=utf-8")
    );
    assert!(
        mime.to_ascii_lowercase()
            .contains("content-type: text/html; charset=utf-8")
    );
    assert!(mime.to_ascii_lowercase().contains("=?utf-8?b?"));
}

#[test]
fn discord_requests_append_wait_true_and_failed_resolved_notices_retry_after_backoff() {
    let probe = AlertNotification::test_probe(AlertLocale::En, 1_700_000_000);
    if let Ok(dc_plain) = prepare_webhook_request(
        "https://discord.com/api/webhooks/12345/token_abc",
        None,
        WebhookFormat::Auto,
        &probe,
        1_700_000_000_000,
    ) {
        assert_eq!(
            dc_plain.target_url,
            "https://discord.com/api/webhooks/12345/token_abc?wait=true"
        );
    }
    if let Ok(dc_thread) = prepare_webhook_request(
        "https://discord.com/api/webhooks/12345/token_abc?thread_id=99",
        None,
        WebhookFormat::Auto,
        &probe,
        1_700_000_000_000,
    ) {
        assert_eq!(
            dc_thread.target_url,
            "https://discord.com/api/webhooks/12345/token_abc?thread_id=99&wait=true"
        );
    }

    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds::default();
    let empty_trends = TrendsSnapshot {
        now_unix: 5_000,
        minutes_24h: Vec::new(),
        hours_7d: Vec::new(),
        sites: BTreeMap::new(),
    };
    let expiring = vec![CertHealthObservation {
        domain: String::from("retry.example.com"),
        expires_at_unix: Some(5_000 + 3 * 86_400),
        consecutive_failures: 0,
        last_error: None,
    }];
    let firing = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 5_000,
        thresholds,
        trends: &empty_trends,
        signals: None,
        custom_rules: &[],
        has_configured_sites: false,
        certs: &expiring,
    });
    assert_eq!(firing.len(), 1);
    let key = firing.first().map_or_else(
        || IncidentKey {
            kind: AlertEventKind::TlsCert,
            scope: String::new(),
        },
        |a| a.key.clone(),
    );
    evaluator.mark_delivered(&key, AlertLifecycle::Firing, 5_000);

    let renewed = vec![CertHealthObservation {
        domain: String::from("retry.example.com"),
        expires_at_unix: Some(5_000 + 80 * 86_400),
        consecutive_failures: 0,
        last_error: None,
    }];
    for t in [5_010_u64, 5_020] {
        assert_eq!(
            evaluator
                .evaluate(AlertEvaluationInput {
                    now_unix: t,
                    thresholds,
                    trends: &empty_trends,
                    signals: None,
                    custom_rules: &[],
                    has_configured_sites: false,
                    certs: &renewed,
                })
                .len(),
            0
        );
    }
    let resolved_attempt_1 = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 5_030,
        thresholds,
        trends: &empty_trends,
        signals: None,
        custom_rules: &[],
        has_configured_sites: false,
        certs: &renewed,
    });
    assert_eq!(resolved_attempt_1.len(), 1);
    evaluator.mark_delivery_failed(&key, 5_030);

    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 5_045,
                thresholds,
                trends: &empty_trends,
                signals: None,
                custom_rules: &[],
                has_configured_sites: false,
                certs: &renewed,
            })
            .len(),
        0
    );

    let resolved_attempt_2 = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 5_060,
        thresholds,
        trends: &empty_trends,
        signals: None,
        custom_rules: &[],
        has_configured_sites: false,
        certs: &renewed,
    });
    assert_eq!(resolved_attempt_2.len(), 1);
    assert!(
        resolved_attempt_2
            .first()
            .is_some_and(|a| a.notification.lifecycle == AlertLifecycle::Resolved)
    );
    evaluator.mark_delivered(&key, AlertLifecycle::Resolved, 5_060);

    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 5_095,
                thresholds,
                trends: &empty_trends,
                signals: None,
                custom_rules: &[],
                has_configured_sites: false,
                certs: &renewed,
            })
            .len(),
        0
    );
}
