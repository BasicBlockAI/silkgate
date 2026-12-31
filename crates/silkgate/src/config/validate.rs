//! Semantic and security boundary validation rules for [`SilkGateConfig`].

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;

use http::uri::Authority;
use http::{HeaderName, HeaderValue, Uri};
use ipnet::IpNet;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

use super::bot_feeds::RemoteBotFeedConfig;
use super::schema::{ConfigError, RouteGateLevel, RouteRule, SilkGateConfig, SiteConfig};
use super::security::{MAX_BYPASS_TOKEN_LEN, MIN_BYPASS_TOKEN_LEN};
use super::server::{ServerConfig, UpstreamTarget};
use crate::core::asn::is_private_or_reserved_asn;
use crate::core::cookie::canonicalize_cookie_domain;
use crate::core::route_policy::canonicalize_host_pattern;

impl SilkGateConfig {
    /// Enforces all structural and security invariants before activation.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] describing the exact offending field.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_server_config(&self.server)?;

        match (&self.tls.cert_file, &self.tls.key_file) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(ConfigError::Validation(
                    "`tls.cert_file` and `tls.key_file` must both be set or both omitted"
                        .to_owned(),
                ));
            }
            (Some(_), Some(_)) | (None, None) => {}
        }
        validate_tls_acme_config(&self.tls, &self.server)?;

        if let Some(admin_token) = self.admin.effective_auth_token() {
            validate_secret_api_token(&admin_token, "admin.auth_token")?;
        }
        if let Some(metrics_token) = self.admin.effective_metrics_token() {
            validate_secret_api_token(&metrics_token, "admin.metrics_token")?;
        }

        validate_cookie_name(&self.security.cookie_name)?;
        if let Some(domain) = &self.security.cookie_domain {
            canonicalize_cookie_domain(domain).map_err(|reason| {
                ConfigError::Validation(format!(
                    "`security.cookie_domain` `{domain}` is invalid: {reason}"
                ))
            })?;
        }
        if self.security.api_sig_domains.len() > 64 {
            return Err(ConfigError::Validation(
                "`security.api_sig_domains` must not exceed 64 domains".to_owned(),
            ));
        }
        for domain in &self.security.api_sig_domains {
            canonicalize_cookie_domain(domain).map_err(|reason| {
                ConfigError::Validation(format!(
                    "`security.api_sig_domains` entry `{domain}` is invalid: {reason}"
                ))
            })?;
        }
        if !(60..=604_800).contains(&self.security.cookie_ttl_secs) {
            return Err(ConfigError::Validation(
                "`security.cookie_ttl_secs` must be between 60 and 604800 seconds".to_owned(),
            ));
        }
        if self.security.spa_grace_secs > 3_600 {
            return Err(ConfigError::Validation(
                "`security.spa_grace_secs` must not exceed 3600 seconds".to_owned(),
            ));
        }
        if self.security.verify_rate_limit_per_min > 10_000 {
            return Err(ConfigError::Validation(
                "`security.verify_rate_limit_per_min` must be between 0 (disabled) and 10000"
                    .to_owned(),
            ));
        }
        if let Some(token) = &self.security.bypass_token {
            validate_secret_api_token(token, "security.bypass_token")?;
        }
        validate_ip_access_lists(&self.security.allow_ips, &self.security.deny_ips)?;
        if !(1..=10_000).contains(&self.bots.social_preview_rpm) {
            return Err(ConfigError::Validation(
                "`bots.social_preview_rpm` must be between 1 and 10000".to_owned(),
            ));
        }
        if !(1..=10_000).contains(&self.bots.ai_coding_rpm) {
            return Err(ConfigError::Validation(
                "`bots.ai_coding_rpm` must be between 1 and 10000".to_owned(),
            ));
        }
        if !(300..=604_800).contains(&self.bots.feed_refresh_secs) {
            return Err(ConfigError::Validation(
                "`bots.feed_refresh_secs` must be between 300 and 604800 seconds".to_owned(),
            ));
        }
        validate_remote_feeds(&self.bots.remote_feeds)?;
        validate_sites(&self.sites)?;
        validate_route_rules(&self.routes)?;
        validate_asn_list(&self.geoip.escalate_asns, "geoip.escalate_asns")?;
        validate_asn_list(&self.geoip.deny_asns, "geoip.deny_asns")?;
        validate_geoip_countries(&self.geoip)?;
        self.challenge.validate()?;
        self.logging.validate()?;
        self.alerts.validate()?;
        Ok(())
    }
}

fn validate_server_config(server: &ServerConfig) -> Result<(), ConfigError> {
    if server.bind.trim().parse::<SocketAddr>().is_err() {
        return Err(ConfigError::Validation(format!(
            "`server.bind` must be a valid IP:port socket address (got `{}`)",
            server.bind
        )));
    }
    UpstreamTarget::parse(&server.target)?;

    if let Some(target_host) = &server.target_host {
        validate_target_host(target_host, "server.target_host")?;
    }
    if let Some(target_sni) = &server.target_sni {
        validate_target_sni(target_sni, "server.target_sni")?;
    }
    if let Some(ca_path) = &server.target_ca_cert_file {
        validate_target_ca_cert_file(ca_path)?;
    }
    if let Some(real_ip_header) = &server.real_ip_header {
        validate_real_ip_header(real_ip_header)?;
    }
    for trusted_net in &server.trusted_proxies {
        let too_broad = match trusted_net {
            IpNet::V4(v4) => v4.prefix_len() < 8,
            IpNet::V6(v6) => v6.prefix_len() < 16,
        };
        if too_broad {
            return Err(ConfigError::Validation(format!(
                "`server.trusted_proxies` entry `{trusted_net}` is dangerously broad (minimum `/8` for IPv4, `/16` for IPv6)"
            )));
        }
    }
    Ok(())
}

fn validate_real_ip_header(raw_header: &str) -> Result<(), ConfigError> {
    let trimmed = raw_header.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(ConfigError::Validation(
            "`server.real_ip_header` must be a non-empty HTTP header name (`1..=64` ASCII chars)"
                .to_owned(),
        ));
    }
    let Ok(parsed) = HeaderName::from_str(trimmed) else {
        return Err(ConfigError::Validation(format!(
            "`server.real_ip_header` is not a valid HTTP header name (got `{raw_header}`)"
        )));
    };
    if matches!(
        parsed.as_str(),
        "host"
            | "cookie"
            | "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "content-length"
            | "content-type"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "origin"
            | "referer"
            | "user-agent"
            | "forwarded"
            | "x-forwarded-proto"
            | "x-forwarded-host"
            | "x-forwarded-scheme"
            | "x-client-scheme"
            | "cloudfront-forwarded-proto"
            | "x-silkgate-sig"
            | "x-silkgate-admin"
            | "x-silkgate-bypass"
            | "x-silkgate-tls-ciphers"
            | "x-silkgate-tls-curves"
            | "x-silkgate-tls-peer"
            | "x-silkgate-http-proto"
    ) {
        return Err(ConfigError::Validation(format!(
            "`server.real_ip_header` `{trimmed}` cannot reference a reserved protocol, auth, or scheme header"
        )));
    }
    Ok(())
}

fn validate_target_host(raw_host: &str, field_name: &str) -> Result<(), ConfigError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
        || Authority::from_str(trimmed).is_err()
        || HeaderValue::from_str(trimmed).is_err()
    {
        return Err(ConfigError::Validation(format!(
            "`{field_name}` must be a valid `host[:port]` authority without userinfo or paths (got `{raw_host}`)"
        )));
    }
    Ok(())
}

fn validate_target_sni(raw_sni: &str, field_name: &str) -> Result<(), ConfigError> {
    let trimmed = raw_sni.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(ConfigError::Validation(format!(
            "`{field_name}` must be a non-empty DNS hostname (`1..=253` chars)"
        )));
    }
    match ServerName::try_from(trimmed) {
        Ok(ServerName::DnsName(_)) => Ok(()),
        Ok(_) | Err(_) => Err(ConfigError::Validation(format!(
            "`{field_name}` must be a valid DNS hostname without port or IP literal (got `{raw_sni}`)"
        ))),
    }
}

fn validate_target_ca_cert_file(ca_path: &Path) -> Result<(), ConfigError> {
    if ca_path.as_os_str().is_empty() {
        return Err(ConfigError::Validation(
            "`server.target_ca_cert_file` must not be empty".to_owned(),
        ));
    }
    let iter = CertificateDer::pem_file_iter(ca_path).map_err(|err| {
        ConfigError::Validation(format!(
            "failed to read `server.target_ca_cert_file` `{}`: {err}",
            ca_path.display()
        ))
    })?;
    let mut cert_count = 0_usize;
    for item in iter {
        item.map_err(|err| {
            ConfigError::Validation(format!(
                "invalid PEM certificate in `server.target_ca_cert_file` `{}`: {err}",
                ca_path.display()
            ))
        })?;
        cert_count += 1;
    }
    if cert_count == 0 {
        return Err(ConfigError::Validation(format!(
            "`server.target_ca_cert_file` `{}` contains zero PEM certificates",
            ca_path.display()
        )));
    }
    Ok(())
}

fn validate_asn_list(asns: &[u32], field_name: &str) -> Result<(), ConfigError> {
    if asns.len() > 1_024 {
        return Err(ConfigError::Validation(format!(
            "`{field_name}` must not exceed 1024 entries"
        )));
    }
    for &asn in asns {
        if is_private_or_reserved_asn(asn) {
            return Err(ConfigError::Validation(format!(
                "`{field_name}` contains reserved or private-use ASN `{asn}` (RFC 6996)"
            )));
        }
    }
    Ok(())
}

fn validate_geoip_countries(geoip: &super::GeoIpConfig) -> Result<(), ConfigError> {
    use crate::core::country::NonTargetCountryAction;

    for (list, field_name) in [
        (&geoip.target_countries, "geoip.target_countries"),
        (&geoip.escalate_countries, "geoip.escalate_countries"),
        (&geoip.deny_countries, "geoip.deny_countries"),
    ] {
        if list.len() > 256 {
            return Err(ConfigError::Validation(format!(
                "`{field_name}` must not exceed 256 country codes"
            )));
        }
    }

    if geoip.non_target_action != NonTargetCountryAction::None && geoip.target_countries.is_empty()
    {
        return Err(ConfigError::Validation(format!(
            "`geoip.target_countries` must contain at least one ISO country code when `geoip.non_target_action` is `{}`",
            geoip.non_target_action.as_str()
        )));
    }

    for &code in &geoip.deny_countries {
        if geoip.escalate_countries.contains(&code) {
            return Err(ConfigError::Validation(format!(
                "country `{code}` cannot appear in both `geoip.escalate_countries` and `geoip.deny_countries`"
            )));
        }
        if geoip.target_countries.contains(&code) {
            return Err(ConfigError::Validation(format!(
                "country `{code}` cannot appear in both `geoip.target_countries` and `geoip.deny_countries`"
            )));
        }
    }
    for &code in &geoip.escalate_countries {
        if geoip.target_countries.contains(&code) {
            return Err(ConfigError::Validation(format!(
                "country `{code}` cannot appear in both `geoip.target_countries` and `geoip.escalate_countries`"
            )));
        }
    }
    Ok(())
}

fn validate_tls_acme_config(
    tls: &super::server::TlsConfig,
    server: &ServerConfig,
) -> Result<(), ConfigError> {
    if let Some(email) = tls.acme_email.as_deref().map(str::trim)
        && !email.is_empty()
    {
        let valid_email = email.len() <= 254
            && !email.chars().any(char::is_whitespace)
            && !email.chars().any(char::is_control)
            && email
                .split_once('@')
                .is_some_and(|(local, domain)| !local.is_empty() && domain.contains('.'));
        if !valid_email {
            return Err(ConfigError::Validation(format!(
                "`tls.acme_email` `{email}` must be a valid email address (or omitted)"
            )));
        }
    }
    if tls.acme_domains.len() > 128 {
        return Err(ConfigError::Validation(
            "`tls.acme_domains` must not exceed 128 domains".to_owned(),
        ));
    }
    for domain in &tls.acme_domains {
        crate::core::acme_domain::canonicalize_acme_domain(domain).map_err(|reason| {
            ConfigError::Validation(format!(
                "`tls.acme_domains` entry `{domain}` is invalid: {reason}"
            ))
        })?;
    }
    if let Some(dir_url) = tls.acme_directory_url.as_deref().map(str::trim)
        && !dir_url.is_empty()
    {
        let parsed = Uri::from_str(dir_url).map_err(|err| {
            ConfigError::Validation(format!(
                "`tls.acme_directory_url` `{dir_url}` is malformed: {err}"
            ))
        })?;
        if !is_allowed_remote_feed_uri(&parsed) {
            return Err(ConfigError::Validation(format!(
                "`tls.acme_directory_url` `{dir_url}` must use `https://` on a public ACME CA host (or local loopback test CA)"
            )));
        }
    }
    if let Some(raw_redirect_bind) = tls.http_redirect_bind.as_deref().map(str::trim)
        && !raw_redirect_bind.is_empty()
        && !raw_redirect_bind.eq_ignore_ascii_case("off")
        && !raw_redirect_bind.eq_ignore_ascii_case("none")
    {
        let redirect_addr = raw_redirect_bind.parse::<SocketAddr>().map_err(|_| {
            ConfigError::Validation(format!(
                "`tls.http_redirect_bind` must be a valid `IP:port` socket address or `\"off\"` (got `{raw_redirect_bind}`)"
            ))
        })?;
        if let Ok(main_addr) = server.bind.trim().parse::<SocketAddr>()
            && redirect_addr == main_addr
        {
            return Err(ConfigError::Validation(format!(
                "`tls.http_redirect_bind` (`{redirect_addr}`) must not collide with `server.bind` (`{main_addr}`)"
            )));
        }
    }
    Ok(())
}

fn validate_ip_access_lists(allow_ips: &[IpNet], deny_ips: &[IpNet]) -> Result<(), ConfigError> {
    if allow_ips.len() > 4_096 {
        return Err(ConfigError::Validation(
            "`security.allow_ips` must not exceed 4096 entries".to_owned(),
        ));
    }
    if deny_ips.len() > 4_096 {
        return Err(ConfigError::Validation(
            "`security.deny_ips` must not exceed 4096 entries".to_owned(),
        ));
    }
    for &net in deny_ips {
        let too_broad = match net {
            IpNet::V4(v4) => v4.prefix_len() < 8,
            IpNet::V6(v6) => v6.prefix_len() < 16,
        };
        if too_broad {
            return Err(ConfigError::Validation(format!(
                "`security.deny_ips` entry `{net}` is overly broad (minimum prefix `/8` IPv4 or `/16` IPv6 to prevent full lockout)"
            )));
        }
        let blocks_loopback = net.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST))
            || net.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST));
        if blocks_loopback {
            return Err(ConfigError::Validation(format!(
                "`security.deny_ips` entry `{net}` must not block loopback (`127.0.0.1` / `::1`)"
            )));
        }
    }
    Ok(())
}

/// Validates custom remote CIDR feed definitions against MITM (`http://`) and SSRF (`169.254/16`, RFC 1918).
pub(crate) fn is_allowed_remote_feed_uri(uri: &Uri) -> bool {
    is_allowed_remote_feed_uri_with_loopback(uri, true)
}

/// Validates a download or redirect URI, optionally prohibiting the local-mirror loopback exception
/// (so a download initiated against a public `https://` origin can never redirect to `localhost` / loopback).
pub(crate) fn is_allowed_remote_feed_uri_with_loopback(uri: &Uri, allow_loopback: bool) -> bool {
    let Some(scheme) = uri.scheme_str() else {
        return false;
    };
    let Some(host_raw) = uri.host() else {
        return false;
    };
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host.eq_ignore_ascii_case("metadata.google.internal") {
        return false;
    }

    if let Ok(ip) = IpAddr::from_str(host) {
        let canonical_ip = match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        };
        if canonical_ip.is_loopback() {
            return allow_loopback && (scheme == "http" || scheme == "https");
        }
        return crate::core::bot_feeds::is_safe_remote_public_ip(canonical_ip) && scheme == "https";
    }

    if host.eq_ignore_ascii_case("localhost") {
        return allow_loopback && (scheme == "http" || scheme == "https");
    }
    scheme == "https"
}

/// Returns `true` when `uri` targets an explicit loopback IP (`127.0.0.0/8`, `::1`, `::ffff:127.x.x.x`) or `localhost`.
pub(crate) fn is_loopback_feed_uri(uri: &Uri) -> bool {
    let Some(host_raw) = uri.host() else {
        return false;
    };
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    IpAddr::from_str(host).is_ok_and(|ip| match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    })
}

fn validate_remote_feeds(feeds: &[RemoteBotFeedConfig]) -> Result<(), ConfigError> {
    if feeds.len() > 32 {
        return Err(ConfigError::Validation(
            "`bots.remote_feeds` must not exceed 32 entries".to_owned(),
        ));
    }
    for feed in feeds {
        let name = feed.name.trim();
        if name.is_empty() || name.len() > 64 {
            return Err(ConfigError::Validation(
                "`bots.remote_feeds[].name` must be 1..=64 characters".to_owned(),
            ));
        }
        let uri = Uri::from_str(feed.url.trim()).map_err(|err| {
            ConfigError::Validation(format!(
                "remote feed `{name}` has malformed URL `{}`: {err}",
                feed.url
            ))
        })?;
        if !is_allowed_remote_feed_uri(&uri) {
            return Err(ConfigError::Validation(format!(
                "remote feed `{name}` URL `{}` must use `https://` on a public host (or loopback mirror)",
                feed.url
            )));
        }
    }
    Ok(())
}

fn validate_sites(sites: &[SiteConfig]) -> Result<(), ConfigError> {
    if sites.len() > 1_024 {
        return Err(ConfigError::Validation(
            "`sites` must not exceed 1024 entries".to_owned(),
        ));
    }
    let mut seen_hosts = HashSet::with_capacity(sites.len());
    for site in sites {
        let canonical_host = canonicalize_host_pattern(&site.host).map_err(|reason| {
            ConfigError::Validation(format!(
                "`sites[].host` `{}` is invalid: {reason}",
                site.host
            ))
        })?;
        if !seen_hosts.insert(canonical_host.clone()) {
            return Err(ConfigError::Validation(format!(
                "duplicate `[[sites]]` entry for host `{canonical_host}`"
            )));
        }
        UpstreamTarget::parse(&site.target).map_err(|err| {
            ConfigError::Validation(format!(
                "`sites` entry `{canonical_host}` has invalid `target`: {err}"
            ))
        })?;
        if let Some(target_host) = &site.target_host {
            validate_target_host(target_host, "sites[].target_host")?;
        }
        if let Some(target_sni) = &site.target_sni {
            validate_target_sni(target_sni, "sites[].target_sni")?;
        }
        match (&site.cert_file, &site.key_file) {
            (Some(cert), Some(key)) => {
                if cert.as_os_str().is_empty() || key.as_os_str().is_empty() {
                    return Err(ConfigError::Validation(format!(
                        "`sites` entry `{canonical_host}` `cert_file` and `key_file` must not be empty"
                    )));
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(ConfigError::Validation(format!(
                    "`sites` entry `{canonical_host}` must set both `cert_file` and `key_file` or omit both"
                )));
            }
            (None, None) => {}
        }
    }
    Ok(())
}

fn validate_route_rules(routes: &[RouteRule]) -> Result<(), ConfigError> {
    for rule in routes {
        if let Some(raw_host) = &rule.host {
            canonicalize_host_pattern(raw_host).map_err(|reason| {
                ConfigError::Validation(format!(
                    "route pattern `{}` has invalid `host` `{raw_host}`: {reason}",
                    rule.pattern
                ))
            })?;
        }
        if !rule.pattern.starts_with('/') {
            return Err(ConfigError::Validation(format!(
                "route pattern `{}` must start with `/`",
                rule.pattern
            )));
        }
        if let Some(rpm) = rule.session_rpm {
            if rule.level == RouteGateLevel::Exempt {
                return Err(ConfigError::Validation(format!(
                    "route pattern `{}` cannot set `session_rpm` when `level = \"exempt\"`",
                    rule.pattern
                )));
            }
            if !(1..=100_000).contains(&rpm) {
                return Err(ConfigError::Validation(format!(
                    "route pattern `{}` `session_rpm` must be between 1 and 100000 (got {rpm})",
                    rule.pattern
                )));
            }
        }
        if rule.require_dynamic_sig && rule.level == RouteGateLevel::Exempt {
            return Err(ConfigError::Validation(format!(
                "route pattern `{}` cannot set `require_dynamic_sig = true` when `level = \"exempt\"`",
                rule.pattern
            )));
        }
    }
    Ok(())
}

fn validate_cookie_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.len() > 64 {
        return Err(ConfigError::Validation(
            "`security.cookie_name` must be 1..=64 ASCII token characters".to_owned(),
        ));
    }
    let valid = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    if !valid {
        return Err(ConfigError::Validation(format!(
            "`security.cookie_name` contains invalid HTTP token characters: `{name}`"
        )));
    }
    Ok(())
}

fn validate_secret_api_token(raw_token: &str, field_name: &str) -> Result<(), ConfigError> {
    let trimmed = raw_token.trim();
    if !(MIN_BYPASS_TOKEN_LEN..=MAX_BYPASS_TOKEN_LEN).contains(&trimmed.len()) {
        return Err(ConfigError::Validation(format!(
            "`{field_name}` must be {MIN_BYPASS_TOKEN_LEN}..={MAX_BYPASS_TOKEN_LEN} high-entropy ASCII characters"
        )));
    }
    if !trimmed.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(ConfigError::Validation(format!(
            "`{field_name}` must contain printable non-whitespace ASCII characters (`!`..=`~`)"
        )));
    }
    Ok(())
}
