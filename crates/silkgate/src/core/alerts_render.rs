//! Localized (`en` / `zh-CN`) human-readable title and summary renderers for [`AlertNotification`]
//! across multi-platform chat webhooks and RFC 5322 plain/HTML emails (`0` network imports).

use super::alerts_types::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertMetricsPayload, AlertNotification,
};

impl AlertNotification {
    /// Constructs a synthetic webhook connectivity-probe notification (`POST /api/alerts/test`).
    #[must_use]
    pub fn test_probe(locale: AlertLocale, timestamp_unix: u64) -> Self {
        Self {
            event: AlertEventKind::Test,
            lifecycle: AlertLifecycle::Firing,
            locale,
            timestamp_unix,
            site: None,
            metrics: AlertMetricsPayload::default(),
        }
    }

    /// Constructs a synthetic SMTP email connectivity-probe notification (`POST /api/alerts/email/test`).
    #[must_use]
    pub fn test_email_probe(locale: AlertLocale, timestamp_unix: u64) -> Self {
        Self {
            event: AlertEventKind::Test,
            lifecycle: AlertLifecycle::Firing,
            locale,
            timestamp_unix,
            site: None,
            metrics: AlertMetricsPayload {
                detail: Some(String::from("email")),
                ..AlertMetricsPayload::default()
            },
        }
    }

    /// Concise single-line notification title localized to `self.locale`.
    #[must_use]
    pub fn render_title(&self) -> String {
        let zh = self.locale == AlertLocale::ZhCn;
        let firing = self.lifecycle == AlertLifecycle::Firing;
        let scope_prefix = self
            .site
            .as_deref()
            .filter(|s| !s.is_empty())
            .map_or_else(String::new, |host| format!("{host} "));

        match self.event {
            AlertEventKind::Test => {
                let is_email = self.metrics.detail.as_deref() == Some("email");
                match (zh, is_email) {
                    (true, true) => String::from("[SilkGate 测试] 邮件告警通道连通正常"),
                    (false, true) => String::from("[SilkGate Test] Email alert channel connected"),
                    (true, false) => String::from("[SilkGate 测试] 异常告警通道连通正常"),
                    (false, false) => {
                        String::from("[SilkGate Test] Webhook alert channel connected")
                    }
                }
            }
            AlertEventKind::Origin5xx => match (zh, firing) {
                (true, true) => format!("[SilkGate 告警] {scope_prefix}源站 5xx 错误激增"),
                (false, true) => format!("[SilkGate Alert] {scope_prefix}origin 5xx error spike"),
                (true, false) => format!("[SilkGate 已恢复] {scope_prefix}源站 5xx 错误已平息"),
                (false, false) => {
                    format!("[SilkGate Resolved] {scope_prefix}origin 5xx errors cleared")
                }
            },
            AlertEventKind::Blocked403 => match (zh, firing) {
                (true, true) => format!("[SilkGate 告警] {scope_prefix}恶意请求 403 硬拦截激增"),
                (false, true) => format!("[SilkGate Alert] {scope_prefix}HTTP 403 block spike"),
                (true, false) => format!("[SilkGate 已恢复] {scope_prefix}403 硬拦截流量已回落"),
                (false, false) => {
                    format!("[SilkGate Resolved] {scope_prefix}HTTP 403 blocks normalized")
                }
            },
            AlertEventKind::ApiAbuse => match (zh, firing) {
                (true, true) => format!("[SilkGate 告警] {scope_prefix}接口限流与验签拦截激增"),
                (false, true) => {
                    format!("[SilkGate Alert] {scope_prefix}API rate-limit & signature blocks")
                }
                (true, false) => format!("[SilkGate 已恢复] {scope_prefix}接口异常调用已回落"),
                (false, false) => {
                    format!("[SilkGate Resolved] {scope_prefix}API Shield blocks normalized")
                }
            },
            AlertEventKind::BlockSpike => match (zh, firing) {
                (true, true) => format!("[SilkGate 告警] {scope_prefix}异常拦截流量激增"),
                (false, true) => format!("[SilkGate Alert] {scope_prefix}mitigated traffic spike"),
                (true, false) => format!("[SilkGate 已恢复] {scope_prefix}异常流量已回落"),
                (false, false) => {
                    format!("[SilkGate Resolved] {scope_prefix}mitigated traffic normalized")
                }
            },
            AlertEventKind::TlsCert => match (zh, firing, self.metrics.detail.is_some()) {
                (true, true, true) => format!("[SilkGate 告警] {scope_prefix}HTTPS 证书续期失败"),
                (true, true, false) => format!("[SilkGate 告警] {scope_prefix}HTTPS 证书即将到期"),
                (false, true, true) => {
                    format!("[SilkGate Alert] {scope_prefix}HTTPS certificate renewal failed")
                }
                (false, true, false) => {
                    format!("[SilkGate Alert] {scope_prefix}HTTPS certificate expiring soon")
                }
                (true, false, _) => format!("[SilkGate 已恢复] {scope_prefix}HTTPS 证书状态正常"),
                (false, false, _) => {
                    format!("[SilkGate Resolved] {scope_prefix}HTTPS certificate healthy")
                }
            },
            AlertEventKind::AdminAuthFailed => match (zh, firing) {
                (true, true) => String::from("[SilkGate 告警] 管理后台连续登录失败"),
                (false, true) => String::from("[SilkGate Alert] Web Console failed login spike"),
                (true, false) => String::from("[SilkGate 已恢复] 管理后台异常登录尝试已停止"),
                (false, false) => {
                    String::from("[SilkGate Resolved] Web Console login attempts cleared")
                }
            },
            AlertEventKind::CustomRule => {
                let name = self.metrics.rule_name.as_deref().unwrap_or("custom");
                let scope_note = format_custom_scope_suffix(
                    self.site.as_deref(),
                    self.metrics.path_filter.as_deref(),
                );
                match (zh, firing) {
                    (true, true) => format!("[SilkGate 告警] {name}{scope_note}"),
                    (false, true) => format!("[SilkGate Alert] {name}{scope_note}"),
                    (true, false) => format!("[SilkGate 已恢复] {name}{scope_note}"),
                    (false, false) => format!("[SilkGate Resolved] {name}{scope_note}"),
                }
            }
        }
    }

    /// Multi-line plain-text details body localized to `self.locale` (free of fragile Markdown escapes).
    #[must_use]
    pub fn render_summary_lines(&self) -> Vec<String> {
        let zh = self.locale == AlertLocale::ZhCn;
        let mut lines = Vec::with_capacity(6);

        if self.event == AlertEventKind::Test {
            let is_email = self.metrics.detail.as_deref() == Some("email");
            lines.push(match (zh, is_email) {
                (true, true) => String::from(
                    "收到此邮件说明 SilkGate 控制台 SMTP 服务器、TLS 加密与账号鉴权均已正常工作。",
                ),
                (false, true) => String::from(
                    "Test email from SilkGate Web Console. SMTP host, TLS encryption, and authentication are working.",
                ),
                (true, false) => {
                    String::from("收到此消息说明 SilkGate 控制台 Webhook 地址与签名校验均已正常工作。")
                }
                (false, false) => String::from(
                    "Test notification from SilkGate Web Console. Webhook URL and signature setup are working.",
                ),
            });
            return lines;
        }

        lines.push(render_scope_line(
            zh,
            self.site.as_deref(),
            self.metrics.path_filter.as_deref(),
        ));

        match self.lifecycle {
            AlertLifecycle::Firing => self.append_firing_lines(zh, &mut lines),
            AlertLifecycle::Resolved => self.append_resolved_lines(zh, &mut lines),
        }

        lines.push(if zh {
            format!("时间：{}", format_utc_timestamp(self.timestamp_unix))
        } else {
            format!("Time: {}", format_utc_timestamp(self.timestamp_unix))
        });
        lines
    }

    fn append_firing_lines(&self, zh: bool, lines: &mut Vec<String>) {
        let metrics = &self.metrics;
        match self.event {
            AlertEventKind::Origin5xx => {
                if zh {
                    lines.push(format!(
                        "最近 1 分钟源站错误：{} 次（阈值：{} 次/分）",
                        metrics.origin_5xx_per_min, metrics.threshold
                    ));
                    lines.push(format!("同期正常转发：{} 次", metrics.passed_per_min));
                } else {
                    lines.push(format!(
                        "Origin 5xx / connect errors (1m): {} (threshold: {}/min)",
                        metrics.origin_5xx_per_min, metrics.threshold
                    ));
                    lines.push(format!(
                        "Forwarded requests (1m): {}",
                        metrics.passed_per_min
                    ));
                }
            }
            AlertEventKind::Blocked403 => {
                lines.push(if zh {
                    format!(
                        "最近 1 分钟 403 硬拦截：{} 次（阈值：{} 次/分）",
                        metrics.blocked_per_min, metrics.threshold
                    )
                } else {
                    format!(
                        "HTTP 403 hard blocks (1m): {} (threshold: {}/min)",
                        metrics.blocked_per_min, metrics.threshold
                    )
                });
                append_attribution_lines(zh, metrics, lines);
            }
            AlertEventKind::ApiAbuse => {
                lines.push(if zh {
                    format!(
                        "最近 1 分钟接口防刷拦截：{} 次（429 限流 {} / 验签拒绝 {}，阈值：{} 次/分）",
                        metrics.api_abuse_per_min,
                        metrics.rate_limit_429_per_min,
                        metrics.dynamic_sig_403_per_min,
                        metrics.threshold
                    )
                } else {
                    format!(
                        "API Shield blocks (1m): {} (429 rate-limited: {} / signature rejected: {}, threshold: {}/min)",
                        metrics.api_abuse_per_min,
                        metrics.rate_limit_429_per_min,
                        metrics.dynamic_sig_403_per_min,
                        metrics.threshold
                    )
                });
                append_attribution_lines(zh, metrics, lines);
            }
            AlertEventKind::BlockSpike => {
                let total = metrics
                    .blocked_per_min
                    .saturating_add(metrics.challenged_per_min);
                lines.push(if zh {
                    format!(
                        "最近 1 分钟拦截与验证：{total} 次（拦截 {} / 验证 {}，阈值：{} 次/分）",
                        metrics.blocked_per_min, metrics.challenged_per_min, metrics.threshold
                    )
                } else {
                    format!(
                        "Mitigated traffic (1m): {total} ({} blocked / {} challenged, threshold: {}/min)",
                        metrics.blocked_per_min, metrics.challenged_per_min, metrics.threshold
                    )
                });
                append_attribution_lines(zh, metrics, lines);
            }
            AlertEventKind::TlsCert => {
                if let Some(days) = metrics.cert_days_left {
                    lines.push(if zh {
                        format!("证书剩余有效期：{days} 天（预警线：{} 天）", metrics.threshold)
                    } else {
                        format!(
                            "Certificate validity remaining: {days} days (warning threshold: {} days)",
                            metrics.threshold
                        )
                    });
                }
                if let Some(err) = metrics.detail.as_deref().filter(|s| !s.is_empty()) {
                    let clean_err = sanitize_untrusted_attribution(err, false);
                    lines.push(if zh {
                        format!("最近错误：{clean_err}")
                    } else {
                        format!("Last error: {clean_err}")
                    });
                }
            }
            AlertEventKind::AdminAuthFailed => {
                lines.push(if zh {
                    format!(
                        "最近 1 分钟后台登录或鉴权失败：{} 次（阈值：{} 次/分）",
                        metrics.admin_auth_failed_per_min, metrics.threshold
                    )
                } else {
                    format!(
                        "Failed admin login / token attempts (1m): {} (threshold: {}/min)",
                        metrics.admin_auth_failed_per_min, metrics.threshold
                    )
                });
                if let Some(src) = metrics.top_source.as_deref().filter(|s| !s.is_empty()) {
                    let clean_src = sanitize_untrusted_attribution(src, false);
                    lines.push(if zh {
                        format!("最近来源 IP：{clean_src}")
                    } else {
                        format!("Latest source IP: {clean_src}")
                    });
                }
            }
            AlertEventKind::CustomRule => {
                let win_mins = (metrics.window_secs / 60).max(1);
                let sig = metrics.detail.as_deref().unwrap_or("events");
                lines.push(if zh {
                    format!(
                        "最近 {win_mins} 分钟{sig}：{} 次（规则阈值：{} 次）",
                        metrics.observed_count, metrics.threshold
                    )
                } else {
                    format!(
                        "Observed {sig} ({win_mins}m): {} (rule threshold: {})",
                        metrics.observed_count, metrics.threshold
                    )
                });
                append_attribution_lines(zh, metrics, lines);
            }
            AlertEventKind::Test => {}
        }
    }

    fn append_resolved_lines(&self, zh: bool, lines: &mut Vec<String>) {
        let metrics = &self.metrics;
        let dur = format_duration_human(metrics.duration_secs, zh);
        if self.event == AlertEventKind::TlsCert {
            if let Some(days) = metrics.cert_days_left {
                lines.push(if zh {
                    format!("当前证书剩余有效期：{days} 天")
                } else {
                    format!("Active certificate validity: {days} days remaining")
                });
            }
            return;
        }
        let win_mins = (metrics.window_secs / 60).max(1);
        let unit = if win_mins > 1 {
            if zh {
                format!("{win_mins}分")
            } else {
                format!("{win_mins}m")
            }
        } else if zh {
            String::from("分")
        } else {
            String::from("min")
        };
        if zh {
            lines.push(format!(
                "持续时长：{dur}（期间峰值：{} 次/{unit}）",
                metrics.peak_per_min
            ));
            lines.push(format!("当前窗口计数：{} 次", metrics.observed_count));
        } else {
            lines.push(format!(
                "Duration: {dur} (peak: {}/{unit})",
                metrics.peak_per_min
            ));
            lines.push(format!("Current window count: {}", metrics.observed_count));
        }
    }
}

fn format_custom_scope_suffix(site: Option<&str>, path: Option<&str>) -> String {
    let site_label = site.filter(|v| !v.is_empty());
    let path_label = path.filter(|v| !v.is_empty() && *v != "/*");
    match (site_label, path_label) {
        (Some(host), Some(pat)) => format!(" ({host}{pat})"),
        (Some(host), None) => format!(" ({host})"),
        (None, Some(pat)) => format!(" ({pat})"),
        (None, None) => String::new(),
    }
}

fn render_scope_line(zh: bool, site: Option<&str>, path: Option<&str>) -> String {
    let site_label = site.filter(|v| !v.is_empty());
    let path_label = path.filter(|v| !v.is_empty() && *v != "/*");
    match (zh, site_label, path_label) {
        (true, Some(host), Some(pat)) => format!("监控范围：{host} · {pat}"),
        (true, Some(host), None) => format!("站点：{host}"),
        (true, None, Some(pat)) => format!("监控路径：{pat}"),
        (true, None, None) => String::from("范围：网关全局"),
        (false, Some(host), Some(pat)) => format!("Scope: {host} · {pat}"),
        (false, Some(host), None) => format!("Site: {host}"),
        (false, None, Some(pat)) => format!("Path: {pat}"),
        (false, None, None) => String::from("Scope: gateway global"),
    }
}

fn append_attribution_lines(zh: bool, metrics: &AlertMetricsPayload, lines: &mut Vec<String>) {
    if let Some(target) = metrics.top_target.as_deref().filter(|s| !s.is_empty()) {
        let clean_target = sanitize_untrusted_attribution(target, true);
        lines.push(if zh {
            format!("高频路径：{clean_target}")
        } else {
            format!("Top target: {clean_target}")
        });
    }
    if let Some(source) = metrics.top_source.as_deref().filter(|s| !s.is_empty()) {
        let clean_source = sanitize_untrusted_attribution(source, false);
        lines.push(if zh {
            format!("主要来源：{clean_source}")
        } else {
            format!("Top source: {clean_source}")
        });
    }
}

/// Neutralizes control characters and chat-platform broadcast/mention tokens (`@everyone`,
/// `@here`, `<@...`, `<!...`, `<at...`) inside untrusted request attribution strings without
/// inserting invisible zero-width characters.
fn sanitize_untrusted_attribution(raw: &str, is_url_target: bool) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            cleaned.push(' ');
        } else if ch == '<' {
            cleaned.push_str(if is_url_target { "%3C" } else { "[" });
        } else if ch == '>' {
            cleaned.push_str(if is_url_target { "%3E" } else { "]" });
        } else {
            cleaned.push(ch);
        }
    }
    neutralize_at_broadcast_tokens(&cleaned, if is_url_target { "%40" } else { "@ " })
}

fn neutralize_at_broadcast_tokens(input: &str, at_replacement: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('@') {
        out.push_str(rest.get(..pos).unwrap_or(""));
        let after_at = rest.get(pos + 1..).unwrap_or("");
        let is_everyone = after_at
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("everyone"));
        let is_here = after_at
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("here"));
        if is_everyone || is_here {
            out.push_str(at_replacement);
        } else {
            out.push('@');
        }
        rest = after_at;
    }
    out.push_str(rest);
    out
}

fn format_duration_human(secs: u64, zh: bool) -> String {
    let mins = secs / 60;
    let rem_secs = secs % 60;
    if mins >= 60 {
        let hours = mins / 60;
        let rem_mins = mins % 60;
        if zh {
            format!("{hours} 小时 {rem_mins} 分")
        } else {
            format!("{hours}h {rem_mins}m")
        }
    } else if mins > 0 {
        if zh {
            format!("{mins} 分 {rem_secs} 秒")
        } else {
            format!("{mins}m {rem_secs}s")
        }
    } else if zh {
        format!("{rem_secs} 秒")
    } else {
        format!("{rem_secs}s")
    }
}

/// Formats a Unix epoch timestamp (`seconds`) as `YYYY-MM-DD HH:MM:SS UTC` via [`time`].
#[must_use]
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    const UTC_FORMAT: &[time::format_description::BorrowedFormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second] UTC");
    let clamped = i64::try_from(unix_secs).unwrap_or(i64::MAX);
    time::OffsetDateTime::from_unix_timestamp(clamped)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
        .format(UTC_FORMAT)
        .unwrap_or_else(|_| String::from("1970-01-01 00:00:00 UTC"))
}
