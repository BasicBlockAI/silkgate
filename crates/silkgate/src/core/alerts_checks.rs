//! Signal check collectors for built-in traffic/security metrics, custom `[[alerts.rules]]`,
//! and TLS certificate expiry/renewal observations (`0` network or OS imports).

use super::alerts::{
    AlertEvaluationInput, AlertThresholds, IncidentKey, MIN_ACME_FAILURES_TO_ALERT,
};
use super::alerts_signals::{
    AlertSignalSampleKind, ChannelMask, SignalAttribution, SignalWindowCounts,
};
use super::alerts_types::{AlertEventKind, AlertLocale, AlertMetricsPayload};
use super::metrics_trends::{MINUTE_BUCKET_SECS, TrendBucketPoint};

#[derive(Debug)]
pub(super) struct EvaluatedCheck {
    pub(super) key: IncidentKey,
    pub(super) site: Option<String>,
    pub(super) breached: bool,
    pub(super) cleared: bool,
    pub(super) observed_primary: u64,
    pub(super) cooldown_secs: u64,
    pub(super) target_channels: ChannelMask,
    pub(super) metrics: AlertMetricsPayload,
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

pub(super) fn collect_traffic_and_security_checks(
    input: &AlertEvaluationInput<'_>,
    now_unix: u64,
    out: &mut Vec<EvaluatedCheck>,
) {
    let global_trend = estimate_sliding_minute(&input.trends.minutes_24h, now_unix);
    let global_sig = input.signals.map(|s| &s.global_1m);

    if input.has_configured_sites && !input.trends.sites.is_empty() {
        let mut sites_passed = 0_u64;
        let mut sites_challenged = 0_u64;
        let mut sites_blocked = 0_u64;
        let mut sites_errors = 0_u64;
        let mut sites_sig_sum = SignalWindowCounts::default();

        for (site_host, series) in &input.trends.sites {
            let sample = estimate_sliding_minute(&series.minutes_24h, now_unix);
            sites_passed = sites_passed.saturating_add(sample.passed);
            sites_challenged = sites_challenged.saturating_add(sample.challenged);
            sites_blocked = sites_blocked.saturating_add(sample.blocked);
            sites_errors = sites_errors.saturating_add(sample.upstream_errors);

            let site_sig = input.signals.and_then(|s| s.sites_1m.get(site_host));
            if let Some(ss) = site_sig {
                sites_sig_sum.origin_5xx = sites_sig_sum.origin_5xx.saturating_add(ss.origin_5xx);
                sites_sig_sum.blocked_403 =
                    sites_sig_sum.blocked_403.saturating_add(ss.blocked_403);
                sites_sig_sum.rate_limit_429 = sites_sig_sum
                    .rate_limit_429
                    .saturating_add(ss.rate_limit_429);
                sites_sig_sum.dynamic_sig_403 = sites_sig_sum
                    .dynamic_sig_403
                    .saturating_add(ss.dynamic_sig_403);
            }

            push_scope_builtin_checks(
                input.thresholds,
                site_host,
                Some(site_host.clone()),
                &sample,
                site_sig,
                out,
            );
        }

        let unattributed_trend = SlidingMinuteSample {
            passed: global_trend.passed.saturating_sub(sites_passed),
            challenged: global_trend.challenged.saturating_sub(sites_challenged),
            blocked: global_trend.blocked.saturating_sub(sites_blocked),
            upstream_errors: global_trend.upstream_errors.saturating_sub(sites_errors),
            top_target: global_trend.top_target,
            top_source: global_trend.top_source,
        };
        let unattributed_sig = global_sig.map(|gs| {
            let mut by_kind = gs.by_kind.clone();
            if let Some(admin_attr) =
                by_kind.get_mut(AlertSignalSampleKind::AdminLoginFailed.slot_index())
            {
                *admin_attr = SignalAttribution::default();
            }
            SignalWindowCounts {
                origin_5xx: gs.origin_5xx.saturating_sub(sites_sig_sum.origin_5xx),
                blocked_403: gs.blocked_403.saturating_sub(sites_sig_sum.blocked_403),
                rate_limit_429: gs
                    .rate_limit_429
                    .saturating_sub(sites_sig_sum.rate_limit_429),
                dynamic_sig_403: gs
                    .dynamic_sig_403
                    .saturating_sub(sites_sig_sum.dynamic_sig_403),
                challenged: gs.challenged.saturating_sub(sites_challenged),
                admin_login_failed: 0,
                top_target: gs.top_target.clone(),
                top_source: gs.top_source.clone(),
                by_kind,
            }
        });
        push_scope_builtin_checks(
            input.thresholds,
            "",
            None,
            &unattributed_trend,
            unattributed_sig.as_ref(),
            out,
        );
    } else {
        push_scope_builtin_checks(input.thresholds, "", None, &global_trend, global_sig, out);
    }
}

pub(super) fn collect_admin_auth_check(
    input: &AlertEvaluationInput<'_>,
    out: &mut Vec<EvaluatedCheck>,
) {
    if input.thresholds.admin_login_failed_per_min == 0 {
        return;
    }
    let global_sig = input.signals.map(|s| &s.global_1m);
    let limit = u64::from(input.thresholds.admin_login_failed_per_min);
    let failed = global_sig.map_or(0, |gs| gs.admin_login_failed);
    out.push(EvaluatedCheck {
        key: IncidentKey {
            kind: AlertEventKind::AdminAuthFailed,
            scope: String::new(),
        },
        site: None,
        breached: failed >= limit,
        cleared: failed == 0,
        observed_primary: failed,
        cooldown_secs: u64::from(input.thresholds.cooldown_secs.max(60)),
        target_channels: input.thresholds.active_channels,
        metrics: AlertMetricsPayload {
            admin_auth_failed_per_min: failed,
            observed_count: failed,
            threshold: limit,
            top_source: global_sig.and_then(|gs| gs.admin_login_source().map(str::to_owned)),
            ..AlertMetricsPayload::default()
        },
    });
}

fn push_scope_builtin_checks(
    thresholds: AlertThresholds,
    scope_key: &str,
    site_label: Option<String>,
    trend: &SlidingMinuteSample,
    sig: Option<&SignalWindowCounts>,
    out: &mut Vec<EvaluatedCheck>,
) {
    let default_cooldown = u64::from(thresholds.cooldown_secs.max(60));
    let channels = thresholds.active_channels;
    let resolve_attr = |specific: Option<&SignalAttribution>| -> (Option<String>, Option<String>) {
        match (specific, sig) {
            (Some(attr), _) => (attr.target.clone(), attr.source.clone()),
            (None, Some(_)) => (None, None),
            (None, None) => (trend.top_target.clone(), trend.top_source.clone()),
        }
    };

    if thresholds.origin_5xx_per_min > 0 {
        let limit = u64::from(thresholds.origin_5xx_per_min);
        let errs = sig.map_or(0, |s| s.origin_5xx).max(trend.upstream_errors);
        let (err_target, err_source) = resolve_attr(
            sig.and_then(|s| s.attribution_for_sample(AlertSignalSampleKind::Origin5xx)),
        );
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::Origin5xx,
                scope: scope_key.to_owned(),
            },
            site: site_label.clone(),
            breached: errs >= limit,
            cleared: errs == 0,
            observed_primary: errs,
            cooldown_secs: default_cooldown,
            target_channels: channels,
            metrics: AlertMetricsPayload {
                origin_5xx_per_min: errs,
                passed_per_min: trend.passed,
                blocked_per_min: trend.blocked,
                challenged_per_min: trend.challenged,
                observed_count: errs,
                threshold: limit,
                top_target: err_target,
                top_source: err_source,
                ..AlertMetricsPayload::default()
            },
        });
    }

    if thresholds.blocked_403_per_min > 0 {
        let limit = u64::from(thresholds.blocked_403_per_min);
        let hard_403 = sig.map_or(trend.blocked, |s| s.blocked_403);
        let clear_ceiling = (limit / 2).max(1);
        let (blk_target, blk_source) = resolve_attr(
            sig.and_then(|s| s.attribution_for_sample(AlertSignalSampleKind::Blocked403)),
        );
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::Blocked403,
                scope: scope_key.to_owned(),
            },
            site: site_label.clone(),
            breached: hard_403 >= limit,
            cleared: hard_403 < clear_ceiling,
            observed_primary: hard_403,
            cooldown_secs: default_cooldown,
            target_channels: channels,
            metrics: AlertMetricsPayload {
                blocked_per_min: hard_403,
                challenged_per_min: trend.challenged,
                passed_per_min: trend.passed,
                observed_count: hard_403,
                threshold: limit,
                top_target: blk_target,
                top_source: blk_source,
                ..AlertMetricsPayload::default()
            },
        });
    }

    if thresholds.api_abuse_per_min > 0 {
        let limit = u64::from(thresholds.api_abuse_per_min);
        let rl_429 = sig.map_or(0, |s| s.rate_limit_429);
        let dsig_403 = sig.map_or(0, |s| s.dynamic_sig_403);
        let abuse = rl_429.saturating_add(dsig_403);
        let clear_ceiling = (limit / 2).max(1);
        let (api_target, api_source) =
            resolve_attr(sig.and_then(SignalWindowCounts::attribution_for_api_abuse));
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::ApiAbuse,
                scope: scope_key.to_owned(),
            },
            site: site_label.clone(),
            breached: abuse >= limit,
            cleared: abuse < clear_ceiling,
            observed_primary: abuse,
            cooldown_secs: default_cooldown,
            target_channels: channels,
            metrics: AlertMetricsPayload {
                api_abuse_per_min: abuse,
                rate_limit_429_per_min: rl_429,
                dynamic_sig_403_per_min: dsig_403,
                passed_per_min: trend.passed,
                observed_count: abuse,
                threshold: limit,
                top_target: api_target,
                top_source: api_source,
                ..AlertMetricsPayload::default()
            },
        });
    }

    if thresholds.block_spike_per_min > 0 {
        let limit = u64::from(thresholds.block_spike_per_min);
        let mitigated = trend.blocked.saturating_add(trend.challenged);
        let clear_ceiling = (limit / 2).max(1);
        let spike_target = sig
            .and_then(|s| s.top_target.clone())
            .or_else(|| trend.top_target.clone());
        let spike_source = sig
            .and_then(|s| s.top_source.clone())
            .or_else(|| trend.top_source.clone());
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::BlockSpike,
                scope: scope_key.to_owned(),
            },
            site: site_label,
            breached: mitigated >= limit,
            cleared: mitigated < clear_ceiling,
            observed_primary: mitigated,
            cooldown_secs: default_cooldown,
            target_channels: channels,
            metrics: AlertMetricsPayload {
                origin_5xx_per_min: trend.upstream_errors,
                passed_per_min: trend.passed,
                blocked_per_min: trend.blocked,
                challenged_per_min: trend.challenged,
                observed_count: mitigated,
                threshold: limit,
                top_target: spike_target,
                top_source: spike_source,
                ..AlertMetricsPayload::default()
            },
        });
    }
}

pub(super) fn collect_custom_rule_checks(
    input: &AlertEvaluationInput<'_>,
    out: &mut Vec<EvaluatedCheck>,
) {
    let zh = input.thresholds.locale == AlertLocale::ZhCn;
    for rule in input.custom_rules {
        let target_channels = rule.channels.resolve_mask(input.thresholds.active_channels);
        if target_channels.is_empty() {
            continue;
        }
        let counts = input
            .signals
            .and_then(|s| s.custom_rules.get(&rule.id_hash))
            .cloned()
            .unwrap_or_default();
        let observed = counts.count_for_custom_signal(rule.signal);
        let rule_attr = counts.attribution_for_custom_signal(rule.signal);
        let rule_target = rule_attr.and_then(|a| a.target.clone());
        let rule_source = rule_attr.and_then(|a| a.source.clone());
        let limit = u64::from(rule.threshold.max(1));
        let clear_ceiling = if rule.signal == super::alerts_signals::CustomAlertSignal::Origin5xx {
            1
        } else {
            (limit / 2).max(1)
        };
        out.push(EvaluatedCheck {
            key: IncidentKey {
                kind: AlertEventKind::CustomRule,
                scope: rule.scope_key.clone(),
            },
            site: rule.host.clone(),
            breached: observed >= limit,
            cleared: observed < clear_ceiling,
            observed_primary: observed,
            cooldown_secs: u64::from(rule.cooldown_secs.max(60)),
            target_channels,
            metrics: AlertMetricsPayload {
                origin_5xx_per_min: counts.origin_5xx,
                blocked_per_min: counts.blocked_403,
                api_abuse_per_min: counts.api_abuse_total(),
                rate_limit_429_per_min: counts.rate_limit_429,
                dynamic_sig_403_per_min: counts.dynamic_sig_403,
                challenged_per_min: counts.challenged,
                window_secs: rule.window_secs,
                observed_count: observed,
                threshold: limit,
                rule_name: Some(rule.name.clone()),
                signal_name: Some(rule.signal.as_str().to_owned()),
                path_filter: rule.path.clone(),
                top_target: rule_target,
                top_source: rule_source,
                detail: Some(rule.signal.label(zh).to_owned()),
                ..AlertMetricsPayload::default()
            },
        });
    }
}

pub(super) fn collect_cert_checks(
    input: &AlertEvaluationInput<'_>,
    now_unix: u64,
    out: &mut Vec<EvaluatedCheck>,
) {
    let warn_days = u64::from(input.thresholds.cert_expiry_days);
    let default_cooldown = u64::from(input.thresholds.cooldown_secs.max(60));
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
            cooldown_secs: default_cooldown,
            target_channels: input.thresholds.active_channels,
            metrics: AlertMetricsPayload {
                threshold: warn_days,
                cert_days_left: days_left,
                detail,
                ..AlertMetricsPayload::default()
            },
        });
    }
}

/// Computes a smooth 60-second sliding rate across the previous and current 1-minute ring buckets.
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
