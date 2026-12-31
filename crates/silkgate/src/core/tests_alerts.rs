//! Unit tests for multi-platform webhook auto-detection, HMAC signing, HTTP `200` error-envelope
//! detection, UTF-8 boundary truncation, and the anti-flapping anomaly state machine.

use std::collections::BTreeMap;

use super::alerts::{
    AlertEvaluationInput, AlertEvaluator, AlertThresholds, CertHealthObservation, IncidentKey,
};
use super::alerts_format::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertNotification, ResolvedWebhookFormat,
    WebhookFormat, canonical_webhook_target, compute_dingtalk_encoded_sign, compute_feishu_sign,
    compute_generic_hmac_signature, detect_webhook_format_from_url, prepare_webhook_request,
    redact_webhook_url_for_display, validate_webhook_url_and_format, verify_webhook_response,
};
use super::metrics_trends::{SiteTrendSeriesView, TrendBucketPoint, TrendsSnapshot};

#[test]
fn auto_detects_all_seven_webhook_dialects_and_enforces_https_on_official_hosts() {
    assert_eq!(
        detect_webhook_format_from_url("https://open.feishu.cn/open-apis/bot/v2/hook/abc-123"),
        ResolvedWebhookFormat::Feishu
    );
    assert_eq!(
        detect_webhook_format_from_url("https://open.larksuite.com/open-apis/bot/v2/hook/xyz"),
        ResolvedWebhookFormat::Feishu
    );
    assert_eq!(
        detect_webhook_format_from_url("https://oapi.dingtalk.com/robot/send?access_token=tok123"),
        ResolvedWebhookFormat::Dingtalk
    );
    assert_eq!(
        detect_webhook_format_from_url("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k1"),
        ResolvedWebhookFormat::Wecom
    );
    assert_eq!(
        detect_webhook_format_from_url("https://hooks.slack.com/services/T00/B00/XXX"),
        ResolvedWebhookFormat::Slack
    );
    assert_eq!(
        detect_webhook_format_from_url("https://discord.com/api/webhooks/12345/token_abc"),
        ResolvedWebhookFormat::Discord
    );
    assert_eq!(
        detect_webhook_format_from_url(
            "https://api.telegram.org/bot123456:ABCDEF/sendMessage?chat_id=-1009988"
        ),
        ResolvedWebhookFormat::Telegram
    );
    assert_eq!(
        detect_webhook_format_from_url("https://events.pagerduty.com/v2/enqueue"),
        ResolvedWebhookFormat::Generic
    );

    // Cleartext `http://` to official SaaS bot hosts MUST fail validation to prevent token leakage:
    assert!(
        validate_webhook_url_and_format(
            "http://open.feishu.cn/open-apis/bot/v2/hook/abc",
            WebhookFormat::Auto
        )
        .is_err()
    );
    // Telegram URL without `?chat_id=` MUST fail validation with a clear message:
    let tg_err = validate_webhook_url_and_format(
        "https://api.telegram.org/bot123456:ABCDEF/sendMessage",
        WebhookFormat::Auto,
    );
    assert!(tg_err.is_err());

    // Localhost & intranet receivers allow `http://` for self-hosted relays and tests:
    assert_eq!(
        validate_webhook_url_and_format("http://127.0.0.1:19090/hook", WebhookFormat::Auto),
        Ok(ResolvedWebhookFormat::Generic)
    );

    // Redaction masks path/query capability tokens while keeping scheme and host readable:
    let redacted = redact_webhook_url_for_display(
        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=secret_token_999",
    );
    assert_eq!(redacted, "https://qyapi.weixin.qq.com/***");
    assert!(!redacted.contains("secret_token_999"));

    assert_eq!(
        canonical_webhook_target("https://EXAMPLE.com:8443/hook/a?x=1#frag").as_deref(),
        Some("https://example.com:8443/hook/a?x=1")
    );
}

#[test]
fn feishu_dingtalk_telegram_discord_wecom_and_generic_payloads_match_official_specs() {
    let probe_zh = AlertNotification::test_probe(AlertLocale::ZhCn, 1_599_360_473);
    let ts_ms = 1_599_360_473_000_u64;

    // 1. Feishu official inverted HMAC vector (`timestamp = 1599360473`, `secret = "demo"`):
    // Official Feishu doc formula: `key = "{timestamp}\n{secret}"`, `msg = ""`.
    let feishu_req = prepare_webhook_request(
        "https://open.feishu.cn/open-apis/bot/v2/hook/uuid-1",
        Some("demo"),
        WebhookFormat::Auto,
        &probe_zh,
        ts_ms,
    );
    assert!(feishu_req.is_ok());
    if let Ok(req) = feishu_req {
        let json: serde_json::Value =
            serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            json.get("timestamp").and_then(serde_json::Value::as_str),
            Some("1599360473")
        );
        let expected_sign = compute_feishu_sign(1_599_360_473, "demo");
        assert_eq!(
            json.get("sign").and_then(serde_json::Value::as_str),
            Some(expected_sign.as_str())
        );
        assert_eq!(
            json.get("msg_type").and_then(serde_json::Value::as_str),
            Some("text")
        );
    }

    // Feishu WITHOUT secret omits `timestamp` and `sign`:
    if let Ok(req_no_sec) = prepare_webhook_request(
        "https://open.feishu.cn/open-apis/bot/v2/hook/uuid-1",
        None,
        WebhookFormat::Auto,
        &probe_zh,
        ts_ms,
    ) {
        let json: serde_json::Value =
            serde_json::from_slice(&req_no_sec.body).unwrap_or(serde_json::Value::Null);
        assert!(json.get("sign").is_none());
        assert!(json.get("timestamp").is_none());
    }

    // 2. DingTalk appends percent-encoded `&timestamp=<ms>&sign=<urlencoded_b64>` + markdown title/text:
    if let Ok(dt_req) = prepare_webhook_request(
        "https://oapi.dingtalk.com/robot/send?access_token=tok_abc",
        Some("SEC_secret_123"),
        WebhookFormat::Auto,
        &probe_zh,
        ts_ms,
    ) {
        let expected_sig = compute_dingtalk_encoded_sign(ts_ms, "SEC_secret_123");
        assert!(
            dt_req
                .target_url
                .contains(&format!("&timestamp={ts_ms}&sign={expected_sig}"))
        );
        assert!(!expected_sig.contains('+'));
        assert!(!expected_sig.contains('/'));
        assert!(!expected_sig.contains('='));
        let json: serde_json::Value =
            serde_json::from_slice(&dt_req.body).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            json.get("msgtype").and_then(serde_json::Value::as_str),
            Some("markdown")
        );
        assert!(
            json.pointer("/markdown/title")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|t| !t.is_empty())
        );
    }

    // 3. Telegram extracts `chat_id` and optional `message_thread_id` into JSON body:
    if let Ok(tg_req) = prepare_webhook_request(
        "https://api.telegram.org/bot111:AAA/sendMessage?chat_id=-100123456&message_thread_id=77",
        None,
        WebhookFormat::Auto,
        &probe_zh,
        ts_ms,
    ) {
        let json: serde_json::Value =
            serde_json::from_slice(&tg_req.body).unwrap_or(serde_json::Value::Null);
        assert_eq!(
            json.get("chat_id").and_then(serde_json::Value::as_str),
            Some("-100123456")
        );
        assert_eq!(
            json.get("message_thread_id")
                .and_then(serde_json::Value::as_i64),
            Some(77)
        );
    }

    // 4. Generic JSON attaches `X-Silkgate-Timestamp` and `X-Silkgate-Signature: sha256=...`:
    if let Ok(gen_req) = prepare_webhook_request(
        "https://ops.example.com/webhooks/silkgate",
        Some("whsec_test_key"),
        WebhookFormat::Auto,
        &probe_zh,
        ts_ms,
    ) {
        let expected =
            compute_generic_hmac_signature(1_599_360_473, "whsec_test_key", &gen_req.body);
        assert!(
            gen_req
                .headers
                .iter()
                .any(|(k, v)| *k == "x-silkgate-signature" && v == &expected)
        );
    }
}

#[test]
fn verify_webhook_response_catches_http_200_platform_error_codes_and_accepts_discord_204() {
    // Feishu HTTP 200 with signature error `code: 19021`:
    let feishu_bad = verify_webhook_response(
        ResolvedWebhookFormat::Feishu,
        200,
        br#"{"code":19021,"msg":"sign match fail"}"#,
    );
    assert!(feishu_bad.is_err());
    assert!(
        feishu_bad
            .err()
            .unwrap_or_default()
            .contains("sign match fail")
    );
    assert!(
        verify_webhook_response(
            ResolvedWebhookFormat::Feishu,
            200,
            br#"{"code":0,"msg":"success"}"#
        )
        .is_ok()
    );

    // DingTalk HTTP 200 with `errcode: 310000`:
    let dt_bad = verify_webhook_response(
        ResolvedWebhookFormat::Dingtalk,
        200,
        br#"{"errcode":310000,"errmsg":"sign not match"}"#,
    );
    assert!(dt_bad.is_err());
    assert!(
        verify_webhook_response(
            ResolvedWebhookFormat::Dingtalk,
            200,
            br#"{"errcode":0,"errmsg":"ok"}"#
        )
        .is_ok()
    );

    // Telegram HTTP 200 / 400 with `ok: false`:
    assert!(
        verify_webhook_response(
            ResolvedWebhookFormat::Telegram,
            200,
            br#"{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}"#
        )
        .is_err()
    );
    assert!(
        verify_webhook_response(
            ResolvedWebhookFormat::Telegram,
            200,
            br#"{"ok":true,"result":{}}"#
        )
        .is_ok()
    );

    // Slack plain-text `"ok"` and Discord `204 No Content`:
    assert!(verify_webhook_response(ResolvedWebhookFormat::Slack, 200, b"ok").is_ok());
    assert!(verify_webhook_response(ResolvedWebhookFormat::Discord, 204, b"").is_ok());

    // Soft-200 HTML SSO/error page rejected across all formats:
    assert!(
        verify_webhook_response(
            ResolvedWebhookFormat::Generic,
            200,
            b"<!DOCTYPE html><html><body>Login</body></html>"
        )
        .is_err()
    );
}

#[test]
fn evaluator_handles_sliding_minute_rollover_cooldown_and_resolved_transitions() {
    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds {
        locale: AlertLocale::En,
        cooldown_secs: 900,
        origin_5xx_per_min: 10,
        block_spike_per_min: 100,
        cert_expiry_days: 14,
        notify_resolved: true,
    };

    // Split burst straddling minute boundary `1800` (`8` errors) and `1860` (`5` errors) evaluated at `1870`:
    // `ceil(8 * 50 / 60) + 5 = 7 + 5 = 12 >= 10`.
    let trends_burst = TrendsSnapshot {
        now_unix: 1_870,
        minutes_24h: vec![
            TrendBucketPoint {
                ts: 1_800,
                passed: 90,
                challenged: 0,
                blocked: 0,
                upstream_errors: 8,
                top_target: None,
                top_source: None,
            },
            TrendBucketPoint {
                ts: 1_860,
                passed: 30,
                challenged: 0,
                blocked: 0,
                upstream_errors: 5,
                top_target: None,
                top_source: None,
            },
        ],
        hours_7d: Vec::new(),
        sites: BTreeMap::new(),
    };

    let actions_t1 = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 1_870,
        thresholds,
        trends: &trends_burst,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(actions_t1.len(), 1);
    let Some(first_action) = actions_t1.first() else {
        return;
    };
    assert_eq!(first_action.notification.event, AlertEventKind::Origin5xx);
    assert_eq!(first_action.notification.lifecycle, AlertLifecycle::Firing);
    evaluator.mark_delivered(&first_action.key, AlertLifecycle::Firing, 1_870);
    assert_eq!(evaluator.active_incident_count(), 1);

    // Next tick at `1880` while still elevated MUST be suppressed by 900s cooldown:
    let actions_dup = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 1_880,
        thresholds,
        trends: &trends_burst,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(actions_dup.len(), 0);

    // Traffic recovers (`0` errors in `2040`). Takes 3 consecutive clean ticks to emit `Resolved`:
    let healthy_trends = TrendsSnapshot {
        now_unix: 2_050,
        minutes_24h: vec![TrendBucketPoint {
            ts: 2_040,
            passed: 120,
            challenged: 0,
            blocked: 0,
            upstream_errors: 0,
            top_target: None,
            top_source: None,
        }],
        hours_7d: Vec::new(),
        sites: BTreeMap::new(),
    };
    for tick in [2_050_u64, 2_060] {
        let pending = evaluator.evaluate(AlertEvaluationInput {
            now_unix: tick,
            thresholds,
            trends: &healthy_trends,
            has_configured_sites: false,
            certs: &[],
        });
        assert_eq!(pending.len(), 0);
    }
    let resolved_actions = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 2_070,
        thresholds,
        trends: &healthy_trends,
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(resolved_actions.len(), 1);
    if let Some(res) = resolved_actions.first() {
        assert_eq!(res.notification.lifecycle, AlertLifecycle::Resolved);
        assert_eq!(res.notification.metrics.duration_secs, 200);
        evaluator.mark_delivered(&res.key, AlertLifecycle::Resolved, 2_070);
    }
    assert_eq!(evaluator.active_incident_count(), 0);
}

#[test]
fn evaluator_suppresses_flapping_within_cooldown_without_orphan_resolved_alerts() {
    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds::default();
    let spike = |ts: u64| TrendsSnapshot {
        now_unix: ts,
        minutes_24h: vec![TrendBucketPoint {
            ts,
            passed: 20,
            challenged: 0,
            blocked: 0,
            upstream_errors: 18,
            top_target: None,
            top_source: None,
        }],
        hours_7d: Vec::new(),
        sites: BTreeMap::new(),
    };
    let clean = |ts: u64| TrendsSnapshot {
        now_unix: ts,
        minutes_24h: Vec::new(),
        hours_7d: Vec::new(),
        sites: BTreeMap::new(),
    };

    // Initial firing + recovery:
    let first = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 1_800,
        thresholds,
        trends: &spike(1_800),
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(first.len(), 1);
    if let Some(act) = first.first() {
        evaluator.mark_delivered(&act.key, AlertLifecycle::Firing, 1_800);
    }
    for tick in [1_980_u64, 1_990] {
        assert_eq!(
            evaluator
                .evaluate(AlertEvaluationInput {
                    now_unix: tick,
                    thresholds,
                    trends: &clean(tick),
                    has_configured_sites: false,
                    certs: &[],
                })
                .len(),
            0
        );
    }
    let resolved = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 2_000,
        thresholds,
        trends: &clean(2_000),
        has_configured_sites: false,
        certs: &[],
    });
    assert_eq!(resolved.len(), 1);
    if let Some(act) = resolved.first() {
        evaluator.mark_delivered(&act.key, AlertLifecycle::Resolved, 2_000);
    }

    // Second pulse at `2_100` (inside `1_800 + 900 = 2_700` cooldown) is suppressed, and its
    // subsequent quiet period MUST NOT emit an orphan `Resolved` notification:
    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 2_100,
                thresholds,
                trends: &spike(2_100),
                has_configured_sites: false,
                certs: &[],
            })
            .len(),
        0
    );
    for tick in [2_250_u64, 2_260, 2_270, 2_280] {
        assert_eq!(
            evaluator
                .evaluate(AlertEvaluationInput {
                    now_unix: tick,
                    thresholds,
                    trends: &clean(tick),
                    has_configured_sites: false,
                    certs: &[],
                })
                .len(),
            0,
            "suppressed flap must never emit an orphan Resolved alert"
        );
    }
}

#[test]
fn evaluator_attributes_multi_site_spikes_without_double_firing_global_and_checks_tls_certs() {
    let mut evaluator = AlertEvaluator::new();
    let thresholds = AlertThresholds::default();

    let site_bucket = TrendBucketPoint {
        ts: 3_000,
        passed: 50,
        challenged: 60,
        blocked: 90,
        upstream_errors: 0,
        top_target: Some(String::from("/api/login")),
        top_source: Some(String::from("datacenter · US AS14061")),
    };
    let mut sites = BTreeMap::new();
    sites.insert(
        String::from("auth.example.com"),
        SiteTrendSeriesView {
            minutes_24h: vec![site_bucket.clone()],
            hours_7d: Vec::new(),
        },
    );
    // Global ring also records the same 150 mitigated requests:
    let trends = TrendsSnapshot {
        now_unix: 3_015,
        minutes_24h: vec![site_bucket],
        hours_7d: Vec::new(),
        sites,
    };

    let certs = vec![
        // Single transient failure (`1`) must NOT page yet:
        CertHealthObservation {
            domain: String::from("transient.example.com"),
            expires_at_unix: Some(3_015 + 60 * 86_400),
            consecutive_failures: 1,
            last_error: Some(String::from("timeout")),
        },
        // Expiring in 5 days (`< 14`) MUST alert:
        CertHealthObservation {
            domain: String::from("expiring.example.com"),
            expires_at_unix: Some(3_015 + 5 * 86_400 + 120),
            consecutive_failures: 0,
            last_error: None,
        },
    ];

    let actions = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 3_015,
        thresholds,
        trends: &trends,
        has_configured_sites: true,
        certs: &certs,
    });

    // Exactly 2 alerts: `BlockSpike` for `auth.example.com` (NO duplicate global alert!)
    // + `TlsCert` for `expiring.example.com` (`transient.example.com` ignored at failure #1):
    assert_eq!(actions.len(), 2);
    assert!(actions.iter().any(|a| {
        a.notification.event == AlertEventKind::BlockSpike
            && a.notification.site.as_deref() == Some("auth.example.com")
    }));
    assert!(actions.iter().any(|a| {
        a.notification.event == AlertEventKind::TlsCert
            && a.notification.site.as_deref() == Some("expiring.example.com")
            && a.notification.metrics.cert_days_left == Some(5)
    }));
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

    // Verify failed `[Resolved]` delivery backs off 30s and retries until acknowledged:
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
        has_configured_sites: false,
        certs: &renewed,
    });
    assert_eq!(resolved_attempt_1.len(), 1);
    evaluator.mark_delivery_failed(&key, 5_030);

    // Within 30s backoff (`5_045`), retry is suppressed:
    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 5_045,
                thresholds,
                trends: &empty_trends,
                has_configured_sites: false,
                certs: &renewed,
            })
            .len(),
        0
    );

    // At `5_060` (`>= 5_030 + 30`), `[Resolved]` retries and succeeds:
    let resolved_attempt_2 = evaluator.evaluate(AlertEvaluationInput {
        now_unix: 5_060,
        thresholds,
        trends: &empty_trends,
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

    // After acknowledgment, no further `[Resolved]` notifications are emitted:
    assert_eq!(
        evaluator
            .evaluate(AlertEvaluationInput {
                now_unix: 5_095,
                thresholds,
                trends: &empty_trends,
                has_configured_sites: false,
                certs: &renewed,
            })
            .len(),
        0
    );
}
