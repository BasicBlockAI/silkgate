//! Comment-preserving `toml_edit` document patcher for Web Admin visual policy updates.

use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, value};

use super::alerts::AlertsPolicyPatch;
use super::geoip::GeoIpPolicyPatch;
use super::logging::LoggingPolicyPatch;
use super::schema::{BotsConfig, RouteRule, parse_flexible_ip_net};
use super::server::TlsPolicyPatch;
use super::sites::SiteConfig;
use super::store::AdminConfigPatch;
use crate::core::cookie::canonicalize_cookie_domain;
use crate::core::route_policy::canonicalize_host_pattern;

pub(super) fn set_table_item(table: &mut Table, key: &str, mut new_item: Item) {
    if let Some(existing) = table.get_mut(key) {
        if let (Some(old_val), Some(new_val)) = (existing.as_value(), new_item.as_value_mut()) {
            *new_val.decor_mut() = old_val.decor().clone();
        }
        *existing = new_item;
    } else {
        table.insert(key, new_item);
    }
}

fn set_or_remove_optional_str(table: &mut Table, key: &str, raw_value: Option<&str>) {
    match raw_value
        .map(str::trim)
        .filter(|candidate| !candidate.is_empty())
    {
        Some(non_empty) => set_table_item(table, key, value(non_empty)),
        None => {
            table.remove(key);
        }
    }
}

fn with_section_table(document: &mut DocumentMut, section: &str, update: impl FnOnce(&mut Table)) {
    let converted = match document.get(section) {
        Some(Item::Table(_)) => None,
        Some(Item::Value(toml_edit::Value::InlineTable(inline))) => {
            Some(inline.clone().into_table())
        }
        _ => Some(Table::new()),
    };
    if let Some(new_table) = converted {
        document.insert(section, Item::Table(new_table));
    }
    if let Some(Item::Table(table)) = document.get_mut(section) {
        update(table);
    }
}

pub(super) fn apply_patch_to_document(document: &mut DocumentMut, patch: &AdminConfigPatch) {
    if patch.upstream_target.is_some()
        || patch.expose_identity_headers.is_some()
        || patch.trusted_proxies.is_some()
        || patch.trust_cloudflare_ips.is_some()
        || patch.real_ip_header.is_some()
    {
        with_section_table(document, "server", |server_table| {
            apply_server_patch(server_table, patch);
        });
    }

    if patch.protection_mode.is_some()
        || patch.cookie_ttl_secs.is_some()
        || patch.cookie_domain.is_some()
        || patch.auto_inject_sdk.is_some()
        || patch.api_sig_domains.is_some()
        || patch.strict_ip_binding.is_some()
        || patch.exempt_static_assets.is_some()
        || patch.verify_rate_limit_per_min.is_some()
        || patch.bypass_token.is_some()
        || patch.allow_ips.is_some()
        || patch.deny_ips.is_some()
    {
        with_section_table(document, "security", |security_table| {
            apply_security_patch(security_table, patch);
        });
    }

    if let Some(challenge) = &patch.challenge {
        with_section_table(document, "challenge", |challenge_table| {
            set_or_remove_optional_str(
                challenge_table,
                "contact_email",
                challenge.contact_email.as_deref(),
            );
            set_or_remove_optional_str(
                challenge_table,
                "legal_url",
                challenge.legal_url.as_deref(),
            );
            set_or_remove_optional_str(
                challenge_table,
                "legal_label",
                challenge.legal_label.as_deref(),
            );
        });
    }

    if let Some(bots) = &patch.bots {
        with_section_table(document, "bots", |bots_table| {
            apply_bots_patch(bots_table, bots);
        });
    }

    if let Some(geoip) = &patch.geoip {
        with_section_table(document, "geoip", |geoip_table| {
            apply_geoip_patch(geoip_table, geoip);
        });
    }

    if let Some(gearbox) = &patch.gearbox {
        with_section_table(document, "gearbox", |gearbox_table| {
            set_table_item(gearbox_table, "enabled", value(gearbox.enabled));
            set_table_item(
                gearbox_table,
                "sensitivity",
                value(gearbox.sensitivity.as_str()),
            );
        });
    }

    if let Some(logging) = &patch.logging {
        apply_logging_patch(document, logging);
    }

    if let Some(alerts) = &patch.alerts {
        apply_alerts_patch(document, alerts);
    }

    if let Some(tls) = &patch.tls {
        apply_tls_patch(document, tls);
    }

    if let Some(sites) = &patch.sites {
        apply_sites_patch(document, sites);
    }

    if let Some(routes) = &patch.routes {
        apply_routes_patch(document, routes);
    }
}

fn apply_server_patch(server_table: &mut Table, patch: &AdminConfigPatch) {
    if let Some(raw_target) = &patch.upstream_target {
        set_table_item(server_table, "target", value(raw_target.trim()));
    }
    if let Some(expose_headers) = patch.expose_identity_headers {
        set_table_item(
            server_table,
            "expose_identity_headers",
            value(expose_headers),
        );
    }
    if let Some(trust_cf) = patch.trust_cloudflare_ips {
        set_table_item(server_table, "trust_cloudflare_ips", value(trust_cf));
    }
    if let Some(raw_header) = &patch.real_ip_header {
        set_or_remove_optional_str(server_table, "real_ip_header", Some(raw_header));
    }
    if let Some(proxies) = &patch.trusted_proxies {
        let mut array = Array::new();
        for item in proxies {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                let normalized = parse_flexible_ip_net(trimmed)
                    .map_or_else(|_| trimmed.to_owned(), |net| net.to_string());
                array.push(normalized);
            }
        }
        set_table_item(server_table, "trusted_proxies", value(array));
    }
}

fn apply_geoip_patch(geoip_table: &mut Table, geoip: &GeoIpPolicyPatch) {
    set_table_item(
        geoip_table,
        "escalate_datacenter_asn",
        value(geoip.escalate_datacenter_asn),
    );
    let mut escalate_array = Array::new();
    for &asn in &geoip.escalate_asns {
        escalate_array.push(i64::from(asn));
    }
    set_table_item(geoip_table, "escalate_asns", value(escalate_array));

    let mut deny_array = Array::new();
    for &asn in &geoip.deny_asns {
        deny_array.push(i64::from(asn));
    }
    set_table_item(geoip_table, "deny_asns", value(deny_array));

    if let Some(targets) = &geoip.target_countries {
        let mut arr = Array::new();
        for code in targets {
            arr.push(code.as_str());
        }
        set_table_item(geoip_table, "target_countries", value(arr));
    }
    if let Some(action) = geoip.non_target_action {
        set_table_item(geoip_table, "non_target_action", value(action.as_str()));
    }
    if let Some(escalates) = &geoip.escalate_countries {
        let mut arr = Array::new();
        for code in escalates {
            arr.push(code.as_str());
        }
        set_table_item(geoip_table, "escalate_countries", value(arr));
    }
    if let Some(denies) = &geoip.deny_countries {
        let mut arr = Array::new();
        for code in denies {
            arr.push(code.as_str());
        }
        set_table_item(geoip_table, "deny_countries", value(arr));
    }
}

fn apply_tls_patch(document: &mut DocumentMut, tls: &TlsPolicyPatch) {
    with_section_table(document, "tls", |tls_table| {
        if let Some(cert_raw) = &tls.cert_file {
            set_or_remove_optional_str(tls_table, "cert_file", Some(cert_raw));
        }
        if let Some(key_raw) = &tls.key_file {
            set_or_remove_optional_str(tls_table, "key_file", Some(key_raw));
        }
        if let Some(acme_enabled) = tls.acme_enabled {
            set_table_item(tls_table, "acme_enabled", value(acme_enabled));
        }
        if let Some(email_raw) = &tls.acme_email {
            set_or_remove_optional_str(tls_table, "acme_email", Some(email_raw));
        }
        if let Some(domains) = &tls.acme_domains {
            let mut arr = Array::new();
            for raw in domains {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let stored = crate::core::acme_domain::canonicalize_acme_domain(trimmed)
                        .unwrap_or_else(|_| trimmed.to_owned());
                    arr.push(stored);
                }
            }
            if arr.is_empty() {
                tls_table.remove("acme_domains");
            } else {
                set_table_item(tls_table, "acme_domains", value(arr));
            }
        }
        if let Some(dir_raw) = &tls.acme_directory_url {
            set_or_remove_optional_str(tls_table, "acme_directory_url", Some(dir_raw));
        }
        if let Some(redirect_raw) = &tls.http_redirect_bind {
            set_or_remove_optional_str(tls_table, "http_redirect_bind", Some(redirect_raw));
        }
    });
    if let Some(Item::Table(tbl)) = document.get("tls")
        && tbl.is_empty()
    {
        document.remove("tls");
    }
}

fn apply_alerts_patch(document: &mut DocumentMut, alerts: &AlertsPolicyPatch) {
    with_section_table(document, "alerts", |alerts_table| {
        if let Some(enabled) = alerts.enabled {
            set_table_item(alerts_table, "enabled", value(enabled));
        }
        if let Some(raw_url) = &alerts.webhook_url {
            set_or_remove_optional_str(alerts_table, "webhook_url", Some(raw_url));
        }
        if let Some(raw_secret) = &alerts.secret {
            set_or_remove_optional_str(alerts_table, "secret", Some(raw_secret));
        }
        if let Some(format) = alerts.format {
            set_table_item(alerts_table, "format", value(format.as_str()));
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
    });
    if let Some(Item::Table(tbl)) = document.get("alerts")
        && tbl.is_empty()
    {
        document.remove("alerts");
    }
}

fn apply_logging_patch(document: &mut DocumentMut, logging: &LoggingPolicyPatch) {
    with_section_table(document, "logging", |logging_table| {
        set_table_item(
            logging_table,
            "event_log",
            value(logging.event_log.as_str()),
        );
        if let Some(scope) = logging.scope {
            set_table_item(logging_table, "scope", value(scope.as_str()));
        }
        if let Some(detail) = logging.detail {
            set_table_item(logging_table, "detail", value(detail.as_str()));
        }
        if let Some(file_raw) = &logging.file {
            let trimmed = file_raw.trim();
            if !trimmed.is_empty() {
                set_table_item(logging_table, "file", value(trimmed));
            }
        }
        set_table_item(
            logging_table,
            "max_file_size_mb",
            value(i64::from(logging.max_file_size_mb)),
        );
        if let Some(max_files) = logging.max_files {
            set_table_item(logging_table, "max_files", value(i64::from(max_files)));
        }
        if let Some(compress_rotated) = logging.compress_rotated {
            set_table_item(logging_table, "compress_rotated", value(compress_rotated));
        }
        if let Some(exclude_health_checks) = logging.exclude_health_checks {
            set_table_item(
                logging_table,
                "exclude_health_checks",
                value(exclude_health_checks),
            );
        }
        if let Some(exclude_static_assets) = logging.exclude_static_assets {
            set_table_item(
                logging_table,
                "exclude_static_assets",
                value(exclude_static_assets),
            );
        }
        if let Some(redact_sensitive_query) = logging.redact_sensitive_query {
            set_table_item(
                logging_table,
                "redact_sensitive_query",
                value(redact_sensitive_query),
            );
        }
        if let Some(propagate_request_id) = logging.propagate_request_id {
            set_table_item(
                logging_table,
                "propagate_request_id",
                value(propagate_request_id),
            );
        }
        if let Some(exclude_paths) = &logging.exclude_paths {
            let mut arr = Array::new();
            for entry in exclude_paths {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    arr.push(trimmed);
                }
            }
            if arr.is_empty() {
                logging_table.remove("exclude_paths");
            } else {
                set_table_item(logging_table, "exclude_paths", Item::Value(arr.into()));
            }
        }
    });
}

fn apply_sites_patch(document: &mut DocumentMut, sites: &[SiteConfig]) {
    if sites.is_empty() {
        document.remove("sites");
        return;
    }
    let mut existing_tables: Vec<(Option<String>, Table)> = match document.get("sites") {
        Some(Item::ArrayOfTables(aot)) => aot
            .iter()
            .map(|tbl| {
                let canon = tbl
                    .get("host")
                    .and_then(Item::as_str)
                    .and_then(|raw| canonicalize_host_pattern(raw).ok());
                (canon, tbl.clone())
            })
            .collect(),
        _ => Vec::new(),
    };

    let mut sites_array = ArrayOfTables::new();
    for site in sites {
        let raw_host = site.host.trim();
        let stored_host =
            canonicalize_host_pattern(raw_host).unwrap_or_else(|_| raw_host.to_owned());
        let matched_idx = existing_tables
            .iter()
            .position(|(canon, _)| canon.as_deref() == Some(stored_host.as_str()));
        let mut site_table = matched_idx
            .map(|idx| existing_tables.remove(idx).1)
            .unwrap_or_default();

        set_table_item(&mut site_table, "host", value(stored_host));
        set_table_item(&mut site_table, "target", value(site.target.trim()));
        match site.preserve_host {
            Some(preserve) => set_table_item(&mut site_table, "preserve_host", value(preserve)),
            None => {
                site_table.remove("preserve_host");
            }
        }
        set_or_remove_optional_str(&mut site_table, "target_host", site.target_host.as_deref());
        set_or_remove_optional_str(&mut site_table, "target_sni", site.target_sni.as_deref());
        set_or_remove_optional_str(
            &mut site_table,
            "cert_file",
            site.cert_file.as_deref().and_then(|p| p.to_str()),
        );
        set_or_remove_optional_str(
            &mut site_table,
            "key_file",
            site.key_file.as_deref().and_then(|p| p.to_str()),
        );
        sites_array.push(site_table);
    }
    document.insert("sites", Item::ArrayOfTables(sites_array));
}

fn apply_routes_patch(document: &mut DocumentMut, routes: &[RouteRule]) {
    let mut array = ArrayOfTables::new();
    for rule in routes {
        let mut route_table = Table::new();
        if let Some(raw_host) = rule
            .host
            .as_deref()
            .map(str::trim)
            .filter(|candidate| !candidate.is_empty())
        {
            let stored_host =
                canonicalize_host_pattern(raw_host).unwrap_or_else(|_| raw_host.to_owned());
            route_table.insert("host", value(stored_host));
        }
        route_table.insert("pattern", value(rule.pattern.as_str()));
        route_table.insert("level", value(rule.level.as_str()));
        if let Some(rpm) = rule.session_rpm {
            route_table.insert("session_rpm", value(i64::from(rpm)));
        }
        if rule.require_dynamic_sig {
            route_table.insert("require_dynamic_sig", value(true));
        }
        array.push(route_table);
    }
    document.insert("routes", Item::ArrayOfTables(array));
}

fn apply_security_patch(security_table: &mut Table, patch: &AdminConfigPatch) {
    if let Some(mode) = patch.protection_mode {
        set_table_item(security_table, "protection_mode", value(mode.as_str()));
    }
    if let Some(ttl) = patch.cookie_ttl_secs {
        set_table_item(security_table, "cookie_ttl_secs", value(i64::from(ttl)));
    }
    if let Some(raw_domain) = &patch.cookie_domain {
        let trimmed = raw_domain.trim();
        if trimmed.is_empty() {
            security_table.remove("cookie_domain");
        } else {
            let stored = canonicalize_cookie_domain(trimmed).unwrap_or_else(|_| trimmed.to_owned());
            set_table_item(security_table, "cookie_domain", value(stored));
        }
    }
    if let Some(auto_inject) = patch.auto_inject_sdk {
        set_table_item(security_table, "auto_inject_sdk", value(auto_inject));
    }
    if let Some(sig_domains) = &patch.api_sig_domains {
        let mut array = Array::new();
        for raw in sig_domains {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let stored =
                    canonicalize_cookie_domain(trimmed).unwrap_or_else(|_| trimmed.to_owned());
                array.push(stored);
            }
        }
        if array.is_empty() {
            security_table.remove("api_sig_domains");
        } else {
            set_table_item(security_table, "api_sig_domains", value(array));
        }
    }
    if let Some(strict) = patch.strict_ip_binding {
        set_table_item(security_table, "strict_ip_binding", value(strict));
    }
    if let Some(exempt_static) = patch.exempt_static_assets {
        set_table_item(security_table, "exempt_static_assets", value(exempt_static));
    }
    if let Some(rpm) = patch.verify_rate_limit_per_min {
        set_table_item(
            security_table,
            "verify_rate_limit_per_min",
            value(i64::from(rpm)),
        );
    }
    if let Some(raw_bypass) = &patch.bypass_token {
        set_or_remove_optional_str(security_table, "bypass_token", Some(raw_bypass.as_str()));
    }
    if let Some(allow_ips) = &patch.allow_ips {
        let mut array = Array::new();
        for item in allow_ips {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                array.push(trimmed);
            }
        }
        set_table_item(security_table, "allow_ips", value(array));
    }
    if let Some(deny_ips) = &patch.deny_ips {
        let mut array = Array::new();
        for item in deny_ips {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                array.push(trimmed);
            }
        }
        set_table_item(security_table, "deny_ips", value(array));
    }
}

fn apply_bots_patch(bots_table: &mut Table, bots: &BotsConfig) {
    set_table_item(bots_table, "seo_engines", value(bots.seo_engines.as_str()));
    set_table_item(
        bots_table,
        "social_previews",
        value(bots.social_previews.as_str()),
    );
    set_table_item(
        bots_table,
        "social_preview_rpm",
        value(i64::from(bots.social_preview_rpm)),
    );
    set_table_item(bots_table, "ai_search", value(bots.ai_search.as_str()));
    set_table_item(bots_table, "ai_coding", value(bots.ai_coding.as_str()));
    set_table_item(
        bots_table,
        "ai_coding_rpm",
        value(i64::from(bots.ai_coding_rpm)),
    );
    set_table_item(bots_table, "ai_training", value(bots.ai_training.as_str()));
    set_table_item(
        bots_table,
        "spoofed_bots",
        value(bots.spoofed_bots.as_str()),
    );
    let mut cidrs = Array::new();
    for network in &bots.verified_bot_cidrs {
        cidrs.push(network.to_string());
    }
    set_table_item(bots_table, "verified_bot_cidrs", value(cidrs));
    set_table_item(
        bots_table,
        "auto_sync_official_feeds",
        value(bots.auto_sync_official_feeds),
    );
    set_table_item(
        bots_table,
        "emit_content_signals",
        value(bots.emit_content_signals),
    );
    set_table_item(
        bots_table,
        "feed_refresh_secs",
        value(i64::from(bots.feed_refresh_secs)),
    );
    if !bots.remote_feeds.is_empty() || bots_table.contains_key("remote_feeds") {
        let mut feeds_array = ArrayOfTables::new();
        for feed in &bots.remote_feeds {
            let mut feed_table = Table::new();
            feed_table.insert("name", value(feed.name.as_str()));
            feed_table.insert("url", value(feed.url.as_str()));
            feed_table.insert("target", value(feed.target.as_str()));
            feeds_array.push(feed_table);
        }
        bots_table.insert("remote_feeds", Item::ArrayOfTables(feeds_array));
    }
}
