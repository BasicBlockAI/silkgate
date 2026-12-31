//! Cryptographic pass-cookie, IP/CIDR access-list, and constant-time `X-Silkgate-Bypass` settings (`[security]`).

use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::routes::RouteGateLevel;
use super::schema::{ConfigError, SilkGateConfig};
use crate::core::api_ticket::domain_scope_matches_host;
use crate::core::bot_feeds::SortedIpSet;
use crate::core::cookie::canonicalize_cookie_domain;

/// HTTP request header carrying an optional high-entropy monitoring/webhook bypass token.
///
/// Stripped unconditionally from every outbound upstream request in `rfc9110.rs` so the token
/// can never leak into origin server access logs.
pub const BYPASS_TOKEN_HEADER: &str = "x-silkgate-bypass";

/// Minimum required character length for `security.bypass_token` (`24` printable ASCII characters).
pub const MIN_BYPASS_TOKEN_LEN: usize = 24;

/// Maximum accepted character length for `security.bypass_token` (`256` printable ASCII characters).
pub const MAX_BYPASS_TOKEN_LEN: usize = 256;

/// Global gateway protection mode (`"enforce" | "observe"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProtectionMode {
    /// Enforce challenges and `403` blocks normally (default).
    #[default]
    Enforce,
    /// Dry-run observation mode: execute the full detection pipeline and record all would-be
    /// challenges/denials in `Live Intercepts` & metrics while forwarding traffic without blocking.
    Observe,
}

impl ProtectionMode {
    /// Canonical TOML/JSON string identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Observe => "observe",
        }
    }
}

/// Control-plane mutation mode for 1-click IP / CIDR access rules (`"clear" | "allow" | "deny"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpRuleMode {
    /// Remove the prefix from both `allow_ips` and `deny_ips`.
    Clear,
    /// Add the prefix to `allow_ips` (and remove from `deny_ips`).
    Allow,
    /// Add the prefix to `deny_ips` (and remove from `allow_ips`).
    Deny,
}

#[derive(Clone, PartialEq, Eq)]
struct BypassTokenDigest([u8; 48]);

impl Drop for BypassTokenDigest {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Cryptographic session cookie, IP access control, bypass token, and challenge verifier parameters (`[security]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// Global enforcement disposition (`"enforce"` by default; `"observe"` logs would-be intercepts without blocking).
    #[serde(default)]
    pub protection_mode: ProtectionMode,
    /// Filesystem path to the `0600`-persisted 32-byte `MASTER_SECRET`.
    #[serde(default = "default_master_secret_file")]
    pub master_secret_file: PathBuf,
    /// HTTP cookie name storing the 60-character Base64url pass token.
    #[serde(default = "default_cookie_name")]
    pub cookie_name: String,
    /// Optional parent DNS domain for cross-subdomain pass cookie sharing (e.g. `"example.com"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_domain: Option<String>,
    /// Automatically inject `<script src="/__silkgate/sdk.js"></script>` into `200 OK` `text/html`
    /// `<head>` responses on sites with `require_dynamic_sig = true` routes (`false` by default).
    #[serde(default)]
    pub auto_inject_sdk: bool,
    /// Optional additional DNS domains sharing cross-origin `X-Silkgate-Sig` dynamic API signing trust.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_sig_domains: Vec<String>,
    /// Pass cookie lifetime in seconds (`60..=604_800`, default `14_400` = 4 hours).
    #[serde(default = "default_cookie_ttl_secs")]
    pub cookie_ttl_secs: u32,
    /// Post-expiry SPA grace window in seconds (`0..=3_600`, default `300` = 5 minutes).
    #[serde(default = "default_spa_grace_secs")]
    pub spa_grace_secs: u32,
    /// Bind pass cookies to exact `/24` (IPv4) / `/48` (IPv6) client subnet (`false` by default).
    #[serde(default)]
    pub strict_ip_binding: bool,
    /// Exempt standard non-navigation static subresource media extensions under the catch-all `/*` route (`true` by default).
    #[serde(default = "default_exempt_static_assets")]
    pub exempt_static_assets: bool,
    /// Optional `/__silkgate/verify` mint cap per client subnet per minute (`0` = disabled / NAT-safe stateless admission by default).
    #[serde(default = "default_verify_rate_limit")]
    pub verify_rate_limit_per_min: u32,
    /// Optional high-entropy `X-Silkgate-Bypass` secret token for dynamic-IP uptime monitors and internal SSR/CI callers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_token: Option<String>,
    /// Opt-in allowlisted client IPs or CIDRs bypassing gate checks in `~15 ns`.
    #[serde(default, deserialize_with = "deserialize_flexible_ip_nets")]
    pub allow_ips: Vec<IpNet>,
    /// Opt-in blocklisted client IPs or CIDRs rejected immediately with `HTTP 403` in `~15 ns`.
    #[serde(default, deserialize_with = "deserialize_flexible_ip_nets")]
    pub deny_ips: Vec<IpNet>,
    #[serde(skip)]
    compiled_allow_ips: SortedIpSet,
    #[serde(skip)]
    compiled_deny_ips: SortedIpSet,
    #[serde(skip)]
    compiled_bypass_digest: Option<BypassTokenDigest>,
}

impl Drop for SecurityConfig {
    fn drop(&mut self) {
        if let Some(secret) = &mut self.bypass_token {
            secret.zeroize();
        }
    }
}

impl fmt::Debug for SecurityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityConfig")
            .field("protection_mode", &self.protection_mode)
            .field("master_secret_file", &self.master_secret_file)
            .field("cookie_name", &self.cookie_name)
            .field("cookie_domain", &self.cookie_domain)
            .field("auto_inject_sdk", &self.auto_inject_sdk)
            .field("api_sig_domains", &self.api_sig_domains)
            .field("cookie_ttl_secs", &self.cookie_ttl_secs)
            .field("spa_grace_secs", &self.spa_grace_secs)
            .field("strict_ip_binding", &self.strict_ip_binding)
            .field("exempt_static_assets", &self.exempt_static_assets)
            .field("verify_rate_limit_per_min", &self.verify_rate_limit_per_min)
            .field(
                "bypass_token",
                &self.bypass_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("allow_ips", &self.allow_ips)
            .field("deny_ips", &self.deny_ips)
            .finish_non_exhaustive()
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            protection_mode: ProtectionMode::Enforce,
            master_secret_file: default_master_secret_file(),
            cookie_name: default_cookie_name(),
            cookie_domain: None,
            auto_inject_sdk: false,
            api_sig_domains: Vec::new(),
            cookie_ttl_secs: default_cookie_ttl_secs(),
            spa_grace_secs: default_spa_grace_secs(),
            strict_ip_binding: false,
            exempt_static_assets: default_exempt_static_assets(),
            verify_rate_limit_per_min: default_verify_rate_limit(),
            bypass_token: None,
            allow_ips: Vec::new(),
            deny_ips: Vec::new(),
            compiled_allow_ips: SortedIpSet::default(),
            compiled_deny_ips: SortedIpSet::default(),
            compiled_bypass_digest: None,
        }
    }
}

impl SecurityConfig {
    /// Recompiles `O(log N)` IP interval indexes and pre-hashes any configured `bypass_token`
    /// into a fixed `48-byte` `SHA-384` digest for length-hiding constant-time comparison.
    pub fn rebuild_ip_sets(&mut self) {
        if let Some(raw_dom) = &self.cookie_domain
            && let Ok(canon) = canonicalize_cookie_domain(raw_dom)
        {
            self.cookie_domain = Some(canon);
        }
        let mut canon_sig_domains = Vec::with_capacity(self.api_sig_domains.len());
        for raw in &self.api_sig_domains {
            if let Ok(canon) = canonicalize_cookie_domain(raw) {
                canon_sig_domains.push(canon);
            } else {
                canon_sig_domains.push(raw.trim().to_ascii_lowercase());
            }
        }
        canon_sig_domains.sort();
        canon_sig_domains.dedup();
        self.api_sig_domains = canon_sig_domains;
        self.compiled_allow_ips = SortedIpSet::from_nets(self.allow_ips.iter().copied());
        self.compiled_deny_ips = SortedIpSet::from_nets(self.deny_ips.iter().copied());
        self.compiled_bypass_digest = self
            .bypass_token
            .as_deref()
            .map(str::trim)
            .filter(|tok| !tok.is_empty())
            .map(|tok| {
                let mut raw = Sha384::digest(tok.as_bytes());
                let mut fixed = [0_u8; 48];
                fixed.copy_from_slice(&raw);
                raw.zeroize();
                BypassTokenDigest(fixed)
            });
    }

    /// Returns `true` in `0.5 ns` when an active `X-Silkgate-Bypass` token is configured.
    #[inline]
    #[must_use]
    pub const fn has_bypass_token(&self) -> bool {
        self.compiled_bypass_digest.is_some()
    }

    /// Verifies a candidate `X-Silkgate-Bypass` header value in constant time (`SHA-384` + `ConstantTimeEq`),
    /// leaking neither token bytes nor token length.
    #[must_use]
    pub fn verify_bypass_token(&self, provided_header: Option<&str>) -> bool {
        let Some(expected) = &self.compiled_bypass_digest else {
            return false;
        };
        let Some(raw) = provided_header else {
            return false;
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_BYPASS_TOKEN_LEN {
            return false;
        }
        let provided_digest = Sha384::digest(trimmed.as_bytes());
        provided_digest.as_slice().ct_eq(&expected.0).unwrap_u8() == 1
    }

    /// Checks `allow_ips` in `1 ns` when empty, or `~15 ns` `O(log N)` binary search when populated.
    #[inline]
    #[must_use]
    pub fn is_allowed_ip(&self, client_ip: IpAddr) -> bool {
        !self.allow_ips.is_empty() && self.compiled_allow_ips.contains(client_ip)
    }

    /// Checks `deny_ips` in `1 ns` when empty, or `~15 ns` `O(log N)` binary search when populated.
    #[inline]
    #[must_use]
    pub fn is_denied_ip(&self, client_ip: IpAddr) -> bool {
        !self.deny_ips.is_empty() && self.compiled_deny_ips.contains(client_ip)
    }
}

/// Parses either a CIDR prefix (`"203.0.113.0/24"`) or a bare host IP (`"203.0.113.10"` -> `/32` or `/128`).
///
/// # Errors
///
/// Returns [`ConfigError::Validation`] if `raw` is neither a valid [`IpNet`] nor a valid [`IpAddr`].
pub fn parse_flexible_ip_net(raw: &str) -> Result<IpNet, ConfigError> {
    let trimmed = raw.trim();
    if let Ok(net) = IpNet::from_str(trimmed) {
        return Ok(net.trunc());
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Ok(IpNet::from(ip));
    }
    Err(ConfigError::Validation(format!(
        "invalid IP address or CIDR prefix `{raw}`"
    )))
}

fn deserialize_flexible_ip_nets<'de, D>(deserializer: D) -> Result<Vec<IpNet>, D::Error>
where
    D: Deserializer<'de>,
{
    let items = Vec::<String>::deserialize(deserializer)?;
    let mut nets = Vec::with_capacity(items.len());
    for raw in items {
        let parsed = parse_flexible_ip_net(&raw).map_err(serde::de::Error::custom)?;
        nets.push(parsed);
    }
    Ok(nets)
}

impl SilkGateConfig {
    /// Returns `true` when at least one non-exempt `[[routes]]` rule requires `X-Silkgate-Sig`.
    #[must_use]
    pub fn has_any_dynamic_sig_route(&self) -> bool {
        self.routes
            .iter()
            .any(|rule| rule.level != RouteGateLevel::Exempt && rule.require_dynamic_sig)
    }

    /// Resolves the canonical sorted cross-origin signing domain suffixes shared with `normalized_host`.
    ///
    /// Unrelated virtual hosts on the same gateway receive an empty list so hosted domains are
    /// never enumerated or permitted to exchange cross-tenant API tickets.
    #[must_use]
    pub fn signing_domains_for_host(&self, normalized_host: Option<&str>) -> Vec<String> {
        let Some(host) = normalized_host.map(str::trim).filter(|h| !h.is_empty()) else {
            return Vec::new();
        };
        let cookie_dom = self
            .security
            .cookie_domain
            .as_deref()
            .and_then(|raw| canonicalize_cookie_domain(raw).ok());
        let matches_cookie_dom = cookie_dom
            .as_deref()
            .is_some_and(|dom| domain_scope_matches_host(dom, host));
        let matches_sig_dom = self
            .security
            .api_sig_domains
            .iter()
            .any(|dom| domain_scope_matches_host(dom, host));

        if !matches_cookie_dom && !matches_sig_dom {
            return Vec::new();
        }

        let mut scope = Vec::with_capacity(self.security.api_sig_domains.len() + 1);
        if let Some(cd) = cookie_dom {
            scope.push(cd);
        }
        for dom in &self.security.api_sig_domains {
            if let Ok(canon) = canonicalize_cookie_domain(dom) {
                scope.push(canon);
            }
        }
        scope.sort();
        scope.dedup();
        scope
    }

    /// Returns `true` when `origin_host` and `target_host` belong to the same configured signing trust scope.
    #[must_use]
    pub fn are_hosts_in_same_signing_scope(&self, origin_host: &str, target_host: &str) -> bool {
        let scope = self.signing_domains_for_host(Some(target_host));
        !scope.is_empty()
            && scope
                .iter()
                .any(|dom| domain_scope_matches_host(dom, origin_host))
    }

    /// Returns `true` when `security.auto_inject_sdk` is enabled and `normalized_host` serves or
    /// shares signing trust with at least one active `require_dynamic_sig = true` route.
    #[must_use]
    pub fn should_auto_inject_sdk_for_host(&self, normalized_host: Option<&str>) -> bool {
        if !self.security.auto_inject_sdk || !self.has_any_dynamic_sig_route() {
            return false;
        }
        if self.routes.iter().any(|rule| {
            rule.level != RouteGateLevel::Exempt
                && rule.require_dynamic_sig
                && rule.matches_normalized_host(normalized_host)
        }) {
            return true;
        }
        let scope = self.signing_domains_for_host(normalized_host);
        if scope.is_empty() {
            return false;
        }
        self.routes.iter().any(|rule| {
            if rule.level == RouteGateLevel::Exempt || !rule.require_dynamic_sig {
                return false;
            }
            let Some(raw_rule_host) = rule
                .host
                .as_deref()
                .map(str::trim)
                .filter(|h| !h.is_empty())
            else {
                return true;
            };
            let bare = raw_rule_host
                .strip_prefix("*.")
                .unwrap_or(raw_rule_host)
                .trim_end_matches('.');
            scope.iter().any(|dom| domain_scope_matches_host(dom, bare))
        })
    }
}

fn default_master_secret_file() -> PathBuf {
    PathBuf::from("./data/master.key")
}

fn default_cookie_name() -> String {
    String::from("__sg_pass")
}

const fn default_cookie_ttl_secs() -> u32 {
    14_400
}

const fn default_spa_grace_secs() -> u32 {
    300
}

const fn default_verify_rate_limit() -> u32 {
    0
}

const fn default_exempt_static_assets() -> bool {
    true
}
