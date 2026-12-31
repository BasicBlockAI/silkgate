//! Pure domain types and localized message templates (`en` / `zh-CN`) for anomaly webhook alerts.

use serde::{Deserialize, Serialize};

use super::alerts_format::detect_webhook_format_from_url;

/// Operator-configured webhook dialect (`"auto"` detects from the webhook URL hostname/path).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    /// Automatically select the platform dialect from the webhook URL (`Generic` fallback).
    #[default]
    Auto,
    /// Structured `SilkGate` JSON v1 payload (`X-Silkgate-Timestamp` + `X-Silkgate-Signature`).
    Generic,
    /// Feishu / Lark custom group bot (`open.feishu.cn`, `open.larksuite.com`).
    #[serde(alias = "lark")]
    Feishu,
    /// `DingTalk` custom group robot (`oapi.dingtalk.com`, `api.dingtalk.com`).
    Dingtalk,
    /// `WeCom` / Enterprise `WeChat` group bot (`qyapi.weixin.qq.com`).
    #[serde(alias = "wework", alias = "qyweixin")]
    Wecom,
    /// Slack Incoming Webhook (`hooks.slack.com`).
    Slack,
    /// Discord channel webhook (`discord.com/api/webhooks/...`).
    Discord,
    /// Telegram Bot API `sendMessage` (`api.telegram.org/bot<TOKEN>/sendMessage?chat_id=...`).
    Telegram,
}

impl WebhookFormat {
    /// Canonical `snake_case` TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Generic => "generic",
            Self::Feishu => "feishu",
            Self::Dingtalk => "dingtalk",
            Self::Wecom => "wecom",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
        }
    }

    /// Resolves `Auto` against `raw_url` or returns the explicit format override.
    #[must_use]
    pub fn resolve(self, raw_url: &str) -> ResolvedWebhookFormat {
        match self {
            Self::Auto => detect_webhook_format_from_url(raw_url),
            Self::Generic => ResolvedWebhookFormat::Generic,
            Self::Feishu => ResolvedWebhookFormat::Feishu,
            Self::Dingtalk => ResolvedWebhookFormat::Dingtalk,
            Self::Wecom => ResolvedWebhookFormat::Wecom,
            Self::Slack => ResolvedWebhookFormat::Slack,
            Self::Discord => ResolvedWebhookFormat::Discord,
            Self::Telegram => ResolvedWebhookFormat::Telegram,
        }
    }
}

/// Concrete wire dialect used to serialize, sign, and validate an outbound webhook delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedWebhookFormat {
    /// Standard `SilkGate` JSON v1 webhook.
    Generic,
    /// Feishu / Lark custom bot v2 webhook.
    Feishu,
    /// `DingTalk` custom robot webhook.
    Dingtalk,
    /// `WeCom` custom robot markdown webhook.
    Wecom,
    /// Slack Incoming Webhook.
    Slack,
    /// Discord Webhook.
    Discord,
    /// Telegram Bot API `sendMessage`.
    Telegram,
}

impl ResolvedWebhookFormat {
    /// Canonical `snake_case` identifier reported in API responses and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Feishu => "feishu",
            Self::Dingtalk => "dingtalk",
            Self::Wecom => "wecom",
            Self::Slack => "slack",
            Self::Discord => "discord",
            Self::Telegram => "telegram",
        }
    }
}

/// Display language used for human-readable chat notifications (`Feishu`, `DingTalk`, `Slack`, etc.).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AlertLocale {
    /// English notification copy.
    #[default]
    #[serde(rename = "en")]
    En,
    /// Simplified Chinese notification copy.
    #[serde(rename = "zh-CN", alias = "zh-cn")]
    ZhCn,
}

/// High-signal gateway anomaly categories emitted by the cold-path alert monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    /// Trailing 1-minute upstream `5xx` or origin connection failure spike.
    Origin5xx,
    /// Trailing 1-minute blocked + challenged traffic spike above configured floor.
    BlockSpike,
    /// Built-in ACME renewal failure or active TLS certificate approaching expiration.
    TlsCert,
    /// Operator-initiated connectivity & signature verification probe (`POST /api/alerts/test`).
    Test,
}

impl AlertEventKind {
    /// Canonical `snake_case` event name serialized in JSON payloads and status views.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Origin5xx => "origin_5xx",
            Self::BlockSpike => "block_spike",
            Self::TlsCert => "tls_cert",
            Self::Test => "test",
        }
    }
}

/// Incident lifecycle transition state (`firing` vs. `resolved`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertLifecycle {
    /// Anomaly threshold is currently breached.
    Firing,
    /// Previously notified anomaly has returned to healthy bounds.
    Resolved,
}

impl AlertLifecycle {
    /// Canonical `snake_case` status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firing => "firing",
            Self::Resolved => "resolved",
        }
    }
}

/// Structured numeric and attribution context attached to an [`AlertNotification`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertMetricsPayload {
    /// Trailing 1-minute upstream `5xx` / connect errors observed.
    pub origin_5xx_per_min: u64,
    /// Trailing 1-minute blocked requests observed.
    pub blocked_per_min: u64,
    /// Trailing 1-minute challenged requests observed.
    pub challenged_per_min: u64,
    /// Trailing 1-minute allowed/forwarded requests observed.
    pub passed_per_min: u64,
    /// Configured threshold that triggered or governed this check.
    pub threshold: u64,
    /// Peak per-minute value recorded while the incident remained active.
    pub peak_per_min: u64,
    /// Elapsed incident duration in seconds (populated on reminders and `resolved` notices).
    pub duration_secs: u64,
    /// Remaining certificate validity in whole days (`TlsCert` expiry alerts).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert_days_left: Option<u64>,
    /// Dominant mitigated target (`host/path` or `/path`) during a traffic spike.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_target: Option<String>,
    /// Dominant mitigated source summary (`category · country ASxxxx`) during a traffic spike.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_source: Option<String>,
    /// Optional supplementary diagnostic message (e.g. ACME CA failure reason).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Platform-agnostic anomaly notification ready to be encoded into any [`ResolvedWebhookFormat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertNotification {
    /// Anomaly event type.
    pub event: AlertEventKind,
    /// `Firing` or `Resolved`.
    pub lifecycle: AlertLifecycle,
    /// Target language for human-readable chat card/text rendering.
    pub locale: AlertLocale,
    /// Event Unix timestamp in seconds.
    pub timestamp_unix: u64,
    /// Specific virtual-host or certificate domain (`None` for gateway-wide global scope).
    pub site: Option<String>,
    /// Structured telemetry snapshot.
    pub metrics: AlertMetricsPayload,
}

impl AlertNotification {
    /// Constructs a synthetic connectivity-probe notification for `POST /api/alerts/test`.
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

    /// Concise single-line notification title localized to `self.locale`.
    #[must_use]
    pub fn render_title(&self) -> String {
        let scope_prefix = self
            .site
            .as_deref()
            .filter(|s| !s.is_empty())
            .map_or_else(String::new, |host| format!("{host} "));

        match (self.locale, self.lifecycle, self.event) {
            (AlertLocale::ZhCn, _, AlertEventKind::Test) => {
                String::from("[SilkGate 测试] 异常告警通道连通正常")
            }
            (AlertLocale::En, _, AlertEventKind::Test) => {
                String::from("[SilkGate Test] Webhook alert channel connected")
            }
            (AlertLocale::ZhCn, AlertLifecycle::Firing, AlertEventKind::Origin5xx) => {
                format!("[SilkGate 告警] {scope_prefix}源站 5xx 错误激增")
            }
            (AlertLocale::En, AlertLifecycle::Firing, AlertEventKind::Origin5xx) => {
                format!("[SilkGate Alert] {scope_prefix}origin 5xx error spike")
            }
            (AlertLocale::ZhCn, AlertLifecycle::Resolved, AlertEventKind::Origin5xx) => {
                format!("[SilkGate 已恢复] {scope_prefix}源站 5xx 错误已平息")
            }
            (AlertLocale::En, AlertLifecycle::Resolved, AlertEventKind::Origin5xx) => {
                format!("[SilkGate Resolved] {scope_prefix}origin 5xx errors cleared")
            }
            (AlertLocale::ZhCn, AlertLifecycle::Firing, AlertEventKind::BlockSpike) => {
                format!("[SilkGate 告警] {scope_prefix}异常拦截流量激增")
            }
            (AlertLocale::En, AlertLifecycle::Firing, AlertEventKind::BlockSpike) => {
                format!("[SilkGate Alert] {scope_prefix}mitigated traffic spike")
            }
            (AlertLocale::ZhCn, AlertLifecycle::Resolved, AlertEventKind::BlockSpike) => {
                format!("[SilkGate 已恢复] {scope_prefix}异常流量已回落")
            }
            (AlertLocale::En, AlertLifecycle::Resolved, AlertEventKind::BlockSpike) => {
                format!("[SilkGate Resolved] {scope_prefix}mitigated traffic normalized")
            }
            (AlertLocale::ZhCn, AlertLifecycle::Firing, AlertEventKind::TlsCert) => {
                if self.metrics.detail.is_some() {
                    format!("[SilkGate 告警] {scope_prefix}HTTPS 证书续期失败")
                } else {
                    format!("[SilkGate 告警] {scope_prefix}HTTPS 证书即将到期")
                }
            }
            (AlertLocale::En, AlertLifecycle::Firing, AlertEventKind::TlsCert) => {
                if self.metrics.detail.is_some() {
                    format!("[SilkGate Alert] {scope_prefix}HTTPS certificate renewal failed")
                } else {
                    format!("[SilkGate Alert] {scope_prefix}HTTPS certificate expiring soon")
                }
            }
            (AlertLocale::ZhCn, AlertLifecycle::Resolved, AlertEventKind::TlsCert) => {
                format!("[SilkGate 已恢复] {scope_prefix}HTTPS 证书状态正常")
            }
            (AlertLocale::En, AlertLifecycle::Resolved, AlertEventKind::TlsCert) => {
                format!("[SilkGate Resolved] {scope_prefix}HTTPS certificate healthy")
            }
        }
    }

    /// Multi-line plain-text details body localized to `self.locale` (free of fragile Markdown escapes).
    #[must_use]
    pub fn render_summary_lines(&self) -> Vec<String> {
        let m = &self.metrics;
        let zh = self.locale == AlertLocale::ZhCn;
        let mut lines = Vec::with_capacity(5);

        if self.event == AlertEventKind::Test {
            lines.push(if zh {
                String::from("收到此消息说明 SilkGate 控制台 Webhook 地址与签名校验均已正常工作。")
            } else {
                String::from(
                    "Test notification from SilkGate Web Console. Webhook URL and signature setup are working.",
                )
            });
            return lines;
        }

        let scope_label = match (zh, self.site.as_deref().filter(|s| !s.is_empty())) {
            (true, Some(host)) => format!("站点：{host}"),
            (true, None) => String::from("范围：网关全局"),
            (false, Some(host)) => format!("Site: {host}"),
            (false, None) => String::from("Scope: gateway global"),
        };
        lines.push(scope_label);

        match (self.lifecycle, self.event) {
            (AlertLifecycle::Firing, AlertEventKind::Origin5xx) => {
                if zh {
                    lines.push(format!(
                        "最近 1 分钟源站错误：{} 次（阈值：{} 次/分）",
                        m.origin_5xx_per_min, m.threshold
                    ));
                    lines.push(format!("同期正常转发：{} 次", m.passed_per_min));
                } else {
                    lines.push(format!(
                        "Origin 5xx / connect errors (1m): {} (threshold: {}/min)",
                        m.origin_5xx_per_min, m.threshold
                    ));
                    lines.push(format!("Forwarded requests (1m): {}", m.passed_per_min));
                }
            }
            (AlertLifecycle::Resolved, AlertEventKind::Origin5xx) => {
                let dur = format_duration_human(m.duration_secs, zh);
                if zh {
                    lines.push(format!(
                        "持续时长：{dur}（期间峰值：{} 次/分）",
                        m.peak_per_min
                    ));
                    lines.push(format!("当前 1 分钟源站错误：{} 次", m.origin_5xx_per_min));
                } else {
                    lines.push(format!("Duration: {dur} (peak: {}/min)", m.peak_per_min));
                    lines.push(format!(
                        "Current origin errors (1m): {}",
                        m.origin_5xx_per_min
                    ));
                }
            }
            (AlertLifecycle::Firing, AlertEventKind::BlockSpike) => {
                let total = m.blocked_per_min.saturating_add(m.challenged_per_min);
                if zh {
                    lines.push(format!(
                        "最近 1 分钟拦截与验证：{total} 次（拦截 {} / 验证 {}，阈值：{} 次/分）",
                        m.blocked_per_min, m.challenged_per_min, m.threshold
                    ));
                } else {
                    lines.push(format!(
                        "Mitigated traffic (1m): {total} ({} blocked / {} challenged, threshold: {}/min)",
                        m.blocked_per_min, m.challenged_per_min, m.threshold
                    ));
                }
                if let Some(target) = m.top_target.as_deref().filter(|s| !s.is_empty()) {
                    lines.push(if zh {
                        format!("高频路径：{target}")
                    } else {
                        format!("Top target: {target}")
                    });
                }
                if let Some(source) = m.top_source.as_deref().filter(|s| !s.is_empty()) {
                    lines.push(if zh {
                        format!("主要来源：{source}")
                    } else {
                        format!("Top source: {source}")
                    });
                }
            }
            (AlertLifecycle::Resolved, AlertEventKind::BlockSpike) => {
                let dur = format_duration_human(m.duration_secs, zh);
                let now_total = m.blocked_per_min.saturating_add(m.challenged_per_min);
                if zh {
                    lines.push(format!("持续时长：{dur}（峰值：{} 次/分）", m.peak_per_min));
                    lines.push(format!("当前 1 分钟拦截与验证：{now_total} 次"));
                } else {
                    lines.push(format!("Duration: {dur} (peak: {}/min)", m.peak_per_min));
                    lines.push(format!("Current mitigated rate (1m): {now_total}/min"));
                }
            }
            (AlertLifecycle::Firing, AlertEventKind::TlsCert) => {
                if let Some(days) = m.cert_days_left {
                    lines.push(if zh {
                        format!("证书剩余有效期：{days} 天（预警线：{} 天）", m.threshold)
                    } else {
                        format!(
                            "Certificate validity remaining: {days} days (warning threshold: {} days)",
                            m.threshold
                        )
                    });
                }
                if let Some(err) = m.detail.as_deref().filter(|s| !s.is_empty()) {
                    lines.push(if zh {
                        format!("最近错误：{err}")
                    } else {
                        format!("Last error: {err}")
                    });
                }
            }
            (AlertLifecycle::Resolved, AlertEventKind::TlsCert) => {
                if let Some(days) = m.cert_days_left {
                    lines.push(if zh {
                        format!("当前证书剩余有效期：{days} 天")
                    } else {
                        format!("Active certificate validity: {days} days remaining")
                    });
                }
            }
            (_, AlertEventKind::Test) => {}
        }

        lines.push(if zh {
            format!("时间：{}", format_utc_timestamp(self.timestamp_unix))
        } else {
            format!("Time: {}", format_utc_timestamp(self.timestamp_unix))
        });
        lines
    }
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

/// Pure civil-from-days (`Howard Hinnant` algorithm) UTC timestamp formatter (`YYYY-MM-DD HH:MM:SS UTC`).
#[must_use]
pub fn format_utc_timestamp(unix_secs: u64) -> String {
    let days_since_epoch = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let rem_of_day = unix_secs % 86_400;
    let hour = rem_of_day / 3_600;
    let minute = (rem_of_day % 3_600) / 60;
    let second = rem_of_day % 60;

    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}
