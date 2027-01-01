//! Localized (`en` / `zh-CN`) human-readable title and summary renderers for [`AlertNotification`]
//! across multi-platform chat webhooks and RFC 5322 plain/HTML emails (`0` network imports).

use super::alerts_types::{
    AlertEventKind, AlertLifecycle, AlertLocale, AlertMetricsPayload, AlertNotification,
};

/// Target text dialect for escaping dynamic fragments inside alert titles and summary lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlertTextEncoding {
    /// Plain text (used for RFC 5322 text/HTML email inputs, Telegram, Feishu text, Slack, Generic JSON).
    Plain,
    /// Markdown text (used for `Discord` `content`, `DingTalk` `markdown`, and `WeCom` `markdown`).
    Markdown,
}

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
        self.render_title_with_encoding(AlertTextEncoding::Plain)
    }

    /// Concise single-line notification title with dynamic fragments escaped for Markdown sinks.
    #[must_use]
    pub(super) fn render_markdown_title(&self) -> String {
        self.render_title_with_encoding(AlertTextEncoding::Markdown)
    }

    fn render_title_with_encoding(&self, encoding: AlertTextEncoding) -> String {
        let zh = self.locale == AlertLocale::ZhCn;
        let firing = self.lifecycle == AlertLifecycle::Firing;
        let scope_prefix = self
            .site
            .as_deref()
            .filter(|s| !s.is_empty())
            .map_or_else(String::new, |host| {
                format!("{} ", encode_dynamic_fragment(host, false, encoding))
            });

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
                let raw_name = self.metrics.rule_name.as_deref().unwrap_or("custom");
                let name = encode_dynamic_fragment(raw_name, false, encoding);
                let scope_note = format_custom_scope_suffix(
                    self.site.as_deref(),
                    self.metrics.path_filter.as_deref(),
                    encoding,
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
        self.render_summary_lines_with_encoding(AlertTextEncoding::Plain)
    }

    /// Multi-line details body with all untrusted and dynamic fragments contextually escaped for Markdown sinks.
    #[must_use]
    pub(super) fn render_markdown_summary_lines(&self) -> Vec<String> {
        self.render_summary_lines_with_encoding(AlertTextEncoding::Markdown)
    }

    fn render_summary_lines_with_encoding(&self, encoding: AlertTextEncoding) -> Vec<String> {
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
            encoding,
        ));

        match self.lifecycle {
            AlertLifecycle::Firing => self.append_firing_lines(zh, encoding, &mut lines),
            AlertLifecycle::Resolved => self.append_resolved_lines(zh, &mut lines),
        }

        lines.push(if zh {
            format!("时间：{}", format_utc_timestamp(self.timestamp_unix))
        } else {
            format!("Time: {}", format_utc_timestamp(self.timestamp_unix))
        });
        lines
    }

    fn append_firing_lines(&self, zh: bool, encoding: AlertTextEncoding, lines: &mut Vec<String>) {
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
                append_attribution_lines(zh, metrics, encoding, lines);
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
                append_attribution_lines(zh, metrics, encoding, lines);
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
                append_attribution_lines(zh, metrics, encoding, lines);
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
                    let clean_err = encode_dynamic_fragment(err, false, encoding);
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
                    let clean_src = encode_dynamic_fragment(src, false, encoding);
                    lines.push(if zh {
                        format!("最近来源 IP：{clean_src}")
                    } else {
                        format!("Latest source IP: {clean_src}")
                    });
                }
            }
            AlertEventKind::CustomRule => {
                let win_mins = (metrics.window_secs / 60).max(1);
                let raw_sig = metrics.detail.as_deref().unwrap_or("events");
                let sig = encode_dynamic_fragment(raw_sig, false, encoding);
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
                append_attribution_lines(zh, metrics, encoding, lines);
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

fn format_custom_scope_suffix(
    site: Option<&str>,
    path: Option<&str>,
    encoding: AlertTextEncoding,
) -> String {
    let site_label = site
        .filter(|v| !v.is_empty())
        .map(|host| encode_dynamic_fragment(host, false, encoding));
    let path_label = path
        .filter(|v| !v.is_empty() && *v != "/*")
        .map(|pat| encode_dynamic_fragment(pat, false, encoding));
    match (site_label, path_label) {
        (Some(host), Some(pat)) => format!(" ({host}{pat})"),
        (Some(host), None) => format!(" ({host})"),
        (None, Some(pat)) => format!(" ({pat})"),
        (None, None) => String::new(),
    }
}

fn render_scope_line(
    zh: bool,
    site: Option<&str>,
    path: Option<&str>,
    encoding: AlertTextEncoding,
) -> String {
    let site_label = site
        .filter(|v| !v.is_empty())
        .map(|host| encode_dynamic_fragment(host, false, encoding));
    let path_label = path
        .filter(|v| !v.is_empty() && *v != "/*")
        .map(|pat| encode_dynamic_fragment(pat, false, encoding));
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

fn append_attribution_lines(
    zh: bool,
    metrics: &AlertMetricsPayload,
    encoding: AlertTextEncoding,
    lines: &mut Vec<String>,
) {
    if let Some(target) = metrics.top_target.as_deref().filter(|s| !s.is_empty()) {
        let clean_target = encode_dynamic_fragment(target, true, encoding);
        lines.push(if zh {
            format!("高频路径：{clean_target}")
        } else {
            format!("Top target: {clean_target}")
        });
    }
    if let Some(source) = metrics.top_source.as_deref().filter(|s| !s.is_empty()) {
        let clean_source = encode_dynamic_fragment(source, false, encoding);
        lines.push(if zh {
            format!("主要来源：{clean_source}")
        } else {
            format!("Top source: {clean_source}")
        });
    }
}

fn encode_dynamic_fragment(raw: &str, is_url_target: bool, encoding: AlertTextEncoding) -> String {
    let base = sanitize_untrusted_attribution(raw, is_url_target);
    match encoding {
        AlertTextEncoding::Plain => base,
        AlertTextEncoding::Markdown => escape_markdown_fragment(&base),
    }
}

/// Neutralizes control characters, Markdown/URL link delimiters, bare URL schemes inside paths,
/// and chat-platform broadcast/mention tokens (`@everyone`, `@here`, `<@...`, `<!...`, `<at...`)
/// inside untrusted request attribution strings without inserting invisible zero-width characters.
fn sanitize_untrusted_attribution(raw: &str, is_url_target: bool) -> String {
    let mut cleaned = String::with_capacity(raw.len());
    let mut in_path = false;
    for ch in raw.chars() {
        if ch.is_control() {
            cleaned.push(' ');
            continue;
        }
        if is_url_target {
            if ch == '/' {
                in_path = true;
            }
            match ch {
                '<' => cleaned.push_str("%3C"),
                '>' => cleaned.push_str("%3E"),
                '[' => cleaned.push_str("%5B"),
                ']' => cleaned.push_str("%5D"),
                '(' => cleaned.push_str("%28"),
                ')' => cleaned.push_str("%29"),
                '\\' => cleaned.push_str("%5C"),
                '`' => cleaned.push_str("%60"),
                '"' => cleaned.push_str("%22"),
                '\'' => cleaned.push_str("%27"),
                ':' if in_path => cleaned.push_str("%3A"),
                _ => cleaned.push(ch),
            }
        } else {
            match ch {
                '<' => cleaned.push('{'),
                '>' => cleaned.push('}'),
                _ => cleaned.push(ch),
            }
        }
    }
    neutralize_at_broadcast_tokens(&cleaned, if is_url_target { "%40" } else { "@ " })
}

/// Escapes all `CommonMark` / GFM / `Discord` / `DingTalk` / `WeCom` Markdown syntax
/// metacharacters on a dynamic fragment while leaving trusted surrounding template markup untouched.
fn escape_markdown_fragment(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_add(16));
    for ch in input.chars() {
        if matches!(
            ch,
            '\\' | '`'
                | '*'
                | '_'
                | '{'
                | '}'
                | '['
                | ']'
                | '('
                | ')'
                | '#'
                | '+'
                | '!'
                | '|'
                | '~'
                | '<'
                | '>'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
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
