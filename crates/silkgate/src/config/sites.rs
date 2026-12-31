//! Virtual-host site origin routing and per-domain SNI TLS certificate configuration (`[[sites]]`).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::schema::SilkGateConfig;
use super::server::ServerConfig;
use crate::core::acme_domain::{LETS_ENCRYPT_PRODUCTION_DIRECTORY, canonicalize_acme_domain};
use crate::core::route_policy::{
    host_pattern_matches, host_pattern_matches_rfc6125_single_label, normalize_request_host,
};

/// Virtual-host origin routing and optional SNI TLS certificate entry (`[[sites]]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteConfig {
    /// Domain pattern (`"blog.example.com"` or wildcard `"*.example.com"`, without scheme or `:port`).
    pub host: String,
    /// Upstream origin target (`http://...`, `https://...`, or `unix:///path/to/origin.sock`).
    pub target: String,
    /// Optional per-site `preserve_host` override (inherits `server.preserve_host` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserve_host: Option<bool>,
    /// Optional explicit outbound `Host` header override sent to this site's upstream origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    /// Optional custom TLS SNI server name used when shaking hands with an `https://` upstream origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sni: Option<String>,
    /// Optional PEM-encoded leaf/chain certificate file for standalone HTTPS SNI termination on this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    /// Optional PEM-encoded private key file paired with `cert_file`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
}

impl SiteConfig {
    /// Creates a minimal virtual-host mapping from `host` to `target`.
    #[must_use]
    pub fn new(host: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            target: target.into(),
            preserve_host: None,
            target_host: None,
            target_sni: None,
            cert_file: None,
            key_file: None,
        }
    }

    /// Returns `Some((cert, key))` when per-site standalone TLS certificates are configured.
    #[must_use]
    pub fn tls_files(&self) -> Option<(&Path, &Path)> {
        match (&self.cert_file, &self.key_file) {
            (Some(cert), Some(key)) => Some((cert.as_path(), key.as_path())),
            (Some(_) | None, None) | (None, Some(_)) => None,
        }
    }
}

/// Effective upstream origin parameters resolved for an incoming request `Host`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedUpstreamOrigin<'a> {
    /// Target URI or `unix://` path (`site.target` or fallback `server.target`).
    pub target: &'a str,
    /// Whether to forward the client `Host` header (`site.preserve_host` or `server.preserve_host`).
    pub preserve_host: bool,
    /// Explicit outbound `Host` header override, if configured on the active origin.
    pub target_host: Option<&'a str>,
    /// Custom TLS SNI server name for `https://` origins, if configured on the active origin.
    pub target_sni: Option<&'a str>,
    /// Optional custom CA certificate bundle path (`server.target_ca_cert_file`).
    pub target_ca_cert_file: Option<&'a Path>,
    /// Whether X.509 verification is skipped for internal self-signed `https://` origins.
    pub target_insecure_skip_verify: bool,
}

impl<'a> From<&'a ServerConfig> for ResolvedUpstreamOrigin<'a> {
    fn from(server: &'a ServerConfig) -> Self {
        Self {
            target: &server.target,
            preserve_host: server.preserve_host,
            target_host: server.target_host.as_deref(),
            target_sni: server.target_sni.as_deref(),
            target_ca_cert_file: server.target_ca_cert_file.as_deref(),
            target_insecure_skip_verify: server.target_insecure_skip_verify,
        }
    }
}

impl SilkGateConfig {
    /// Returns `true` when standalone HTTPS termination is configured via manual PEM files or built-in ACME.
    #[must_use]
    pub fn has_tls_configured(&self) -> bool {
        self.tls.acme_enabled
            || self.tls.files().is_some()
            || self.sites.iter().any(|site| site.tls_files().is_some())
    }

    /// Resolves the `0700` directory storing `0600` ACME account key and issued PEM certificates.
    #[must_use]
    pub fn acme_storage_dir(&self) -> PathBuf {
        if let Some(explicit) = &self.tls.acme_storage_dir {
            return explicit.clone();
        }
        match self.security.master_secret_file.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("acme"),
            _ => PathBuf::from("./data/acme"),
        }
    }

    /// Resolves the effective RFC 8555 ACME v2 directory URL.
    #[must_use]
    pub fn effective_acme_directory_url(&self) -> &str {
        self.tls
            .acme_directory_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .unwrap_or(LETS_ENCRYPT_PRODUCTION_DIRECTORY)
    }

    /// Collects all unique canonical public DNS domains managed automatically by ACME when `tls.acme_enabled` is `true`.
    #[must_use]
    pub fn collect_managed_acme_domains(&self) -> Vec<String> {
        if !self.tls.acme_enabled {
            return Vec::new();
        }
        let mut domains = Vec::new();
        for raw in &self.tls.acme_domains {
            if let Ok(domain) = canonicalize_acme_domain(raw)
                && !domains.contains(&domain)
            {
                domains.push(domain);
            }
        }
        for site in &self.sites {
            if site.tls_files().is_some() {
                continue;
            }
            if let Ok(domain) = canonicalize_acme_domain(&site.host)
                && !domains.contains(&domain)
            {
                domains.push(domain);
            }
        }
        domains
    }

    /// Lists wildcard `[[sites]]` hosts (`*.example.com`) lacking manual `cert_file`/`key_file` when `tls.acme_enabled` is `true`.
    #[must_use]
    pub fn skipped_wildcard_acme_hosts(&self) -> Vec<String> {
        if !self.tls.acme_enabled {
            return Vec::new();
        }
        let mut wildcards = Vec::new();
        for site in &self.sites {
            let trimmed = site.host.trim();
            if trimmed.starts_with("*.") && site.tls_files().is_none() {
                let lowered = trimmed.to_ascii_lowercase();
                if !wildcards.contains(&lowered) {
                    wildcards.push(lowered);
                }
            }
        }
        wildcards
    }

    /// Resolves the optional HTTP `:80` `HTTP-01` challenge and `http:// -> https://` `308` redirect socket address,
    /// returning `(socket_addr, is_explicit)` when active.
    #[must_use]
    pub fn resolve_http_redirect_bind(&self) -> Option<(SocketAddr, bool)> {
        if !self.has_tls_configured() {
            return None;
        }
        if let Some(raw_bind) = self.tls.http_redirect_bind.as_deref() {
            let trimmed = raw_bind.trim();
            if trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("off")
                || trimmed.eq_ignore_ascii_case("none")
            {
                return None;
            }
            return trimmed.parse::<SocketAddr>().ok().map(|addr| (addr, true));
        }
        if self.tls.acme_enabled
            && let Ok(main_addr) = self.server.bind.trim().parse::<SocketAddr>()
            && main_addr.port() == 443
        {
            return Some((SocketAddr::new(main_addr.ip(), 80), false));
        }
        None
    }

    /// Returns `true` when any `[[routes]]` rule specifies an explicit `host` domain filter.
    #[must_use]
    pub fn has_host_scoped_routes(&self) -> bool {
        self.routes.iter().any(|rule| {
            rule.host
                .as_deref()
                .is_some_and(|host| !host.trim().is_empty())
        })
    }

    /// Returns `true` when multi-domain virtual hosting (`[[sites]]` or `[[routes]].host`) is active.
    #[must_use]
    pub fn has_multi_domain_policy(&self) -> bool {
        !self.sites.is_empty() || self.has_host_scoped_routes()
    }

    /// Resolves the canonical trend key for `normalized_request_host` across configured `[[sites]]`
    /// or `[[routes]].host` rules (exact match beats longest wildcard), returning `None` for
    /// single-site gateways or unmatched `Host` headers.
    #[must_use]
    pub fn resolve_site_trend_key<'a>(
        &'a self,
        normalized_request_host: Option<&str>,
    ) -> Option<&'a str> {
        if !self.has_multi_domain_policy() {
            return None;
        }
        let host = normalized_request_host?;
        if let Some(site) = self.find_site_for_host(Some(host)) {
            return Some(site.host.as_str());
        }
        for rule in &self.routes {
            if let Some(pattern) = rule.host.as_deref() {
                let trimmed = pattern.trim();
                if !trimmed.is_empty()
                    && !trimmed.starts_with("*.")
                    && host_pattern_matches(trimmed, host)
                {
                    return Some(trimmed);
                }
            }
        }
        let mut best_wildcard: Option<&'a str> = None;
        let mut best_len = 0_usize;
        for rule in &self.routes {
            if let Some(pattern) = rule.host.as_deref() {
                let trimmed = pattern.trim();
                if trimmed.starts_with("*.")
                    && host_pattern_matches(trimmed, host)
                    && trimmed.len() > best_len
                {
                    best_len = trimmed.len();
                    best_wildcard = Some(trimmed);
                }
            }
        }
        best_wildcard
    }

    /// Collects all unique lowercase domain trend keys configured across `[[sites]]` and `[[routes]].host`.
    #[must_use]
    pub fn configured_site_trend_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        for site in &self.sites {
            let clean = site.host.trim().to_ascii_lowercase();
            if !clean.is_empty() && !keys.contains(&clean) {
                keys.push(clean);
            }
        }
        for rule in &self.routes {
            if let Some(host) = rule.host.as_deref() {
                let clean = host.trim().to_ascii_lowercase();
                if !clean.is_empty() && !keys.contains(&clean) {
                    keys.push(clean);
                }
            }
        }
        keys
    }

    /// Finds the best-matching [`SiteConfig`] for `raw_request_host` (exact match beats longest wildcard).
    #[must_use]
    pub fn find_site_for_host(&self, raw_request_host: Option<&str>) -> Option<&SiteConfig> {
        if self.sites.is_empty() {
            return None;
        }
        let normalized_host = normalize_request_host(raw_request_host?)?;

        for site in &self.sites {
            let pattern = site.host.trim();
            if !pattern.starts_with("*.") && host_pattern_matches(pattern, &normalized_host) {
                return Some(site);
            }
        }

        let mut best_wildcard: Option<&SiteConfig> = None;
        let mut best_len = 0_usize;
        for site in &self.sites {
            let pattern = site.host.trim();
            if pattern.starts_with("*.")
                && host_pattern_matches(pattern, &normalized_host)
                && pattern.len() > best_len
            {
                best_len = pattern.len();
                best_wildcard = Some(site);
            }
        }
        best_wildcard
    }

    /// Resolves the effective upstream origin for `raw_request_host`, falling back to `[server]` defaults.
    #[must_use]
    pub fn resolve_upstream_for_host(
        &self,
        raw_request_host: Option<&str>,
    ) -> ResolvedUpstreamOrigin<'_> {
        let Some(site) = self.find_site_for_host(raw_request_host) else {
            return ResolvedUpstreamOrigin::from(&self.server);
        };
        ResolvedUpstreamOrigin {
            target: &site.target,
            preserve_host: site.preserve_host.unwrap_or(self.server.preserve_host),
            target_host: site.target_host.as_deref(),
            target_sni: site.target_sni.as_deref(),
            target_ca_cert_file: self.server.target_ca_cert_file.as_deref(),
            target_insecure_skip_verify: self.server.target_insecure_skip_verify,
        }
    }

    /// Resolves the `(cert_file, key_file)` pair covering `raw_sni_or_host` under RFC 6125 SNI rules,
    /// used both for certificate selection and HTTP/2 `421 Misdirected Request` coalescing checks.
    #[must_use]
    pub fn resolve_tls_files_for_sni(
        &self,
        raw_sni_or_host: Option<&str>,
    ) -> Option<(&Path, &Path)> {
        if let Some(normalized_host) = raw_sni_or_host.and_then(normalize_request_host) {
            for site in &self.sites {
                let Some(files) = site.tls_files() else {
                    continue;
                };
                let pattern = site.host.trim();
                if !pattern.starts_with("*.") && host_pattern_matches(pattern, &normalized_host) {
                    return Some(files);
                }
            }

            let mut best_files: Option<(&Path, &Path)> = None;
            let mut best_len = 0_usize;
            for site in &self.sites {
                let Some(files) = site.tls_files() else {
                    continue;
                };
                let pattern = site.host.trim();
                if pattern.starts_with("*.")
                    && host_pattern_matches_rfc6125_single_label(pattern, &normalized_host)
                    && pattern.len() > best_len
                {
                    best_len = pattern.len();
                    best_files = Some(files);
                }
            }
            if best_files.is_some() {
                return best_files;
            }
        }

        self.tls
            .files()
            .or_else(|| self.sites.iter().find_map(SiteConfig::tls_files))
    }
}
