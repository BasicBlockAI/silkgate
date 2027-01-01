//! Comment-preserving `toml_edit` patcher for `[alerts]`, `[alerts.email]`, and `[[alerts.rules]]`.

use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, value};

use super::alerts::{AlertsPolicyPatch, CustomAlertRuleConfig};
use super::alerts_email::EmailAlertPolicyPatch;
use super::toml_patch::{set_or_remove_optional_str, set_table_item, with_section_table};
use crate::core::alerts_signals::AlertChannelTarget;
use crate::core::route_policy::canonicalize_host_pattern;

pub(super) fn apply_alerts_patch(document: &mut DocumentMut, alerts: &AlertsPolicyPatch) {
    with_section_table(document, "alerts", |alerts_table| {
        if let Some(enabled) = alerts.enabled {
            set_table_item(alerts_table, "enabled", value(enabled));
        }
        if let Some(wh_enabled) = alerts.webhook_enabled {
            set_table_item(alerts_table, "webhook_enabled", value(wh_enabled));
        }
        if let Some(raw_url) = &alerts.webhook_url {
            set_or_remove_optional_str(alerts_table, "webhook_url", Some(raw_url.as_str()));
        }
        if let Some(raw_secret) = &alerts.secret {
            set_or_remove_optional_str(alerts_table, "secret", Some(raw_secret.as_str()));
        }
        if let Some(fmt) = alerts.format {
            set_table_item(alerts_table, "format", value(fmt.as_str()));
        }
        if let Some(locale) = alerts.locale {
            set_table_item(alerts_table, "locale", value(locale.as_str()));
        }
        if let Some(cooldown) = alerts.cooldown_secs {
            set_table_item(alerts_table, "cooldown_secs", value(i64::from(cooldown)));
        }
        if let Some(origin_5xx) = alerts.origin_5xx_per_min {
            set_table_item(
                alerts_table,
                "origin_5xx_per_min",
                value(i64::from(origin_5xx)),
            );
        }
        if let Some(blocked_403) = alerts.blocked_403_per_min {
            set_table_item(
                alerts_table,
                "blocked_403_per_min",
                value(i64::from(blocked_403)),
            );
        }
        if let Some(api_abuse) = alerts.api_abuse_per_min {
            set_table_item(
                alerts_table,
                "api_abuse_per_min",
                value(i64::from(api_abuse)),
            );
        }
        if let Some(admin_login) = alerts.admin_login_failed_per_min {
            set_table_item(
                alerts_table,
                "admin_login_failed_per_min",
                value(i64::from(admin_login)),
            );
        }
        if let Some(block_spike) = alerts.block_spike_per_min {
            set_table_item(
                alerts_table,
                "block_spike_per_min",
                value(i64::from(block_spike)),
            );
        }
        if let Some(cert_days) = alerts.cert_expiry_days {
            set_table_item(
                alerts_table,
                "cert_expiry_days",
                value(i64::from(cert_days)),
            );
        }
        if let Some(notify_resolved) = alerts.notify_resolved {
            set_table_item(alerts_table, "notify_resolved", value(notify_resolved));
        }
        if let Some(email_patch) = &alerts.email {
            apply_email_subtable_patch(alerts_table, email_patch);
        }
        if let Some(rules) = &alerts.rules {
            apply_custom_rules_subtable_patch(alerts_table, rules);
        }
    });
    if let Some(Item::Table(tbl)) = document.get("alerts")
        && tbl.is_empty()
    {
        document.remove("alerts");
    }
}

fn apply_email_subtable_patch(alerts_table: &mut Table, email: &EmailAlertPolicyPatch) {
    match alerts_table.get("email") {
        Some(Item::Table(_)) => {}
        Some(Item::Value(toml_edit::Value::InlineTable(inline))) => {
            let mut sub = inline.clone().into_table();
            sub.set_implicit(false);
            alerts_table.insert("email", Item::Table(sub));
        }
        _ => {
            let mut sub = Table::new();
            sub.set_implicit(false);
            alerts_table.insert("email", Item::Table(sub));
        }
    }
    let Some(Item::Table(email_tbl)) = alerts_table.get_mut("email") else {
        return;
    };
    if let Some(enabled) = email.enabled {
        set_table_item(email_tbl, "enabled", value(enabled));
    }
    if let Some(host) = &email.smtp_host {
        set_or_remove_optional_str(email_tbl, "smtp_host", Some(host.as_str()));
    }
    if let Some(port) = email.smtp_port {
        set_table_item(email_tbl, "smtp_port", value(i64::from(port)));
    }
    if let Some(tls) = email.tls {
        set_table_item(email_tbl, "tls", value(tls.as_str()));
    }
    if let Some(user) = &email.username {
        set_or_remove_optional_str(email_tbl, "username", Some(user.as_str()));
    }
    if let Some(pw) = &email.password {
        set_or_remove_optional_str(email_tbl, "password", Some(pw.as_str()));
    }
    if let Some(from) = &email.from {
        set_or_remove_optional_str(email_tbl, "from", Some(from.as_str()));
    }
    if let Some(from_name) = &email.from_name {
        set_or_remove_optional_str(email_tbl, "from_name", Some(from_name.as_str()));
    }
    if let Some(to_list) = &email.to {
        let mut arr = Array::new();
        for addr in to_list {
            let trimmed = addr.trim();
            if !trimmed.is_empty() {
                arr.push(trimmed);
            }
        }
        if arr.is_empty() {
            email_tbl.remove("to");
        } else {
            set_table_item(email_tbl, "to", value(arr));
        }
    }
    if email_tbl.is_empty() {
        alerts_table.remove("email");
    }
}

fn apply_custom_rules_subtable_patch(alerts_table: &mut Table, rules: &[CustomAlertRuleConfig]) {
    if rules.is_empty() {
        alerts_table.remove("rules");
        return;
    }
    let mut aot = ArrayOfTables::new();
    for rule in rules {
        let mut tbl = Table::new();
        tbl.insert("name", value(rule.name.trim()));
        if !rule.enabled {
            tbl.insert("enabled", value(false));
        }
        tbl.insert("signal", value(rule.signal.as_str()));
        if let Some(raw_host) = rule
            .host
            .as_deref()
            .map(str::trim)
            .filter(|h| !h.is_empty())
        {
            let stored =
                canonicalize_host_pattern(raw_host).unwrap_or_else(|_| raw_host.to_owned());
            tbl.insert("host", value(stored));
        }
        if let Some(raw_path) = rule
            .path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            tbl.insert("path", value(raw_path));
        }
        tbl.insert("window_secs", value(i64::from(rule.window_secs)));
        tbl.insert("threshold", value(i64::from(rule.threshold)));
        if let Some(cd) = rule.cooldown_secs {
            tbl.insert("cooldown_secs", value(i64::from(cd)));
        }
        if rule.channels != AlertChannelTarget::All {
            tbl.insert("channels", value(rule.channels.as_str()));
        }
        aot.push(tbl);
    }
    alerts_table.insert("rules", Item::ArrayOfTables(aot));
}
