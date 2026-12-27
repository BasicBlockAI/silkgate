//! Data-plane listener (`[server]`), standalone TLS (`[tls]`), and validated upstream origin target types.

use std::path::{Path, PathBuf};
use std::str::FromStr;

use http::Uri;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use super::schema::ConfigError;

/// Validated upstream origin transport parsed from `server.target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamTarget {
    /// Plaintext HTTP/1.1 TCP origin (`http://host:port[/base]`).
    Http(Uri),
    /// TLS-encrypted HTTPS origin (`https://host:port[/base]`).
    Https(Uri),
    /// Local Unix domain socket origin (`unix:///path/to/origin.sock`).
    Unix(PathBuf),
}

impl UpstreamTarget {
    /// Parses and validates `server.target` (`http://`, `https://`, or `unix://`).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if the scheme, authority, or Unix socket path is malformed
    /// or unsupported on the current target OS.
    pub fn parse(raw_target: &str) -> Result<Self, ConfigError> {
        let trimmed = raw_target.trim();
        if let Some(raw_unix_path) = trimmed.strip_prefix("unix://") {
            return parse_unix_upstream_target(raw_unix_path, raw_target);
        }

        let uri = Uri::from_str(trimmed).map_err(|err| {
            ConfigError::Validation(format!("`server.target` is not a valid URI: {err}"))
        })?;
        let Some(authority) = uri.authority() else {
            return Err(ConfigError::Validation(format!(
                "`server.target` must include an `http://`, `https://`, or `unix://` target (got `{raw_target}`)"
            )));
        };
        if authority.host().is_empty() {
            return Err(ConfigError::Validation(format!(
                "`server.target` has an empty authority host (got `{raw_target}`)"
            )));
        }
        match uri.scheme_str() {
            Some("http") => Ok(Self::Http(uri)),
            Some("https") => Ok(Self::Https(uri)),
            _ => Err(ConfigError::Validation(format!(
                "`server.target` scheme must be `http://`, `https://`, or `unix://` (got `{raw_target}`)"
            ))),
        }
    }

    /// Returns the authority string (`host[:port]`) for `http://` and `https://` targets, or `None` for `unix://`.
    #[must_use]
    pub fn authority_str(&self) -> Option<&str> {
        match self {
            Self::Http(uri) | Self::Https(uri) => uri.authority().map(http::uri::Authority::as_str),
            Self::Unix(_) => None,
        }
    }

    /// Returns the base path prefix configured on `http://` / `https://` targets (`""` for `unix://`).
    #[must_use]
    pub fn base_path(&self) -> &str {
        match self {
            Self::Http(uri) | Self::Https(uri) => uri.path(),
            Self::Unix(_) => "",
        }
    }
}

fn parse_unix_upstream_target(
    raw_unix_path: &str,
    full_target: &str,
) -> Result<UpstreamTarget, ConfigError> {
    if !cfg!(unix) {
        return Err(ConfigError::Validation(
            "`server.target` with `unix://` scheme is only supported on Unix platforms".to_owned(),
        ));
    }
    if raw_unix_path.is_empty()
        || raw_unix_path.bytes().any(|b| b.is_ascii_control())
        || raw_unix_path.contains('?')
        || raw_unix_path.contains('#')
    {
        return Err(ConfigError::Validation(format!(
            "`server.target` has a malformed `unix://` socket path (got `{full_target}`)"
        )));
    }
    let is_explicit_path = raw_unix_path.starts_with('/')
        || raw_unix_path.starts_with("./")
        || raw_unix_path.starts_with("../");
    if !is_explicit_path {
        return Err(ConfigError::Validation(format!(
            "`server.target` Unix socket path must start with `/`, `./`, or `../` (e.g. `unix:///run/app.sock`, got `{full_target}`)"
        )));
    }
    Ok(UpstreamTarget::Unix(PathBuf::from(raw_unix_path)))
}

/// Data-plane listener and upstream origin configuration (`[server]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Public TCP bind address (`host:port`).
    #[serde(default = "default_server_bind")]
    pub bind: String,
    /// Optional Unix domain socket path for zero-port local Nginx/Caddy listener chaining.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<PathBuf>,
    /// Upstream origin target (`http://...`, `https://...`, or `unix:///path/to/origin.sock`).
    #[serde(default = "default_upstream_target")]
    pub target: String,
    /// Preserves the incoming client `Host` / `:authority` header when forwarding upstream (`true` by default).
    #[serde(default = "default_true")]
    pub preserve_host: bool,
    /// Explicit outbound `Host` header override sent to the upstream origin (takes precedence over `preserve_host`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_host: Option<String>,
    /// Custom TLS SNI server name used when shaking hands with an `https://` upstream origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sni: Option<String>,
    /// Optional PEM file containing custom Root / Intermediate CA certificate(s) trusted for `https://` origins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ca_cert_file: Option<PathBuf>,
    /// Skips X.509 certificate chain and hostname verification for self-signed internal `https://` origins (`false` by default).
    #[serde(default)]
    pub target_insecure_skip_verify: bool,
    /// Opt-in forwarding of unspoofable `X-Silkgate-*` visitor class, session, and `GeoIP`/ASN headers to origin (`false` by default).
    #[serde(default)]
    pub expose_identity_headers: bool,
    /// Trusted reverse-proxy CIDRs permitted to supply `X-Forwarded-For` and `X-Silkgate-TLS-*`.
    #[serde(default = "default_trusted_proxies")]
    pub trusted_proxies: Vec<IpNet>,
    /// Optional authoritative outer-edge client-IP header (`"Ali-CDN-Real-IP"`, `"CF-Connecting-IP"`,
    /// `"EO-Connecting-IP"`, `"True-Client-IP"`) honored exclusively across external
    /// `server.trusted_proxies` CDN/LB boundaries (`None` by default, using right-to-left `X-Forwarded-For`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub real_ip_header: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_server_bind(),
            unix_socket: None,
            target: default_upstream_target(),
            preserve_host: true,
            target_host: None,
            target_sni: None,
            target_ca_cert_file: None,
            target_insecure_skip_verify: false,
            expose_identity_headers: false,
            trusted_proxies: default_trusted_proxies(),
            real_ip_header: None,
        }
    }
}

/// Standalone `Rustls` HTTPS termination configuration (`[tls]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// Path to PEM-encoded leaf/chain certificate file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    /// Path to PEM-encoded private key file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
}

impl TlsConfig {
    /// Returns `Some((cert, key))` when standalone TLS termination is configured.
    #[must_use]
    pub fn files(&self) -> Option<(&Path, &Path)> {
        match (&self.cert_file, &self.key_file) {
            (Some(cert), Some(key)) => Some((cert.as_path(), key.as_path())),
            (Some(_) | None, None) | (None, Some(_)) => None,
        }
    }
}

const fn default_true() -> bool {
    true
}

fn default_server_bind() -> String {
    String::from("127.0.0.1:8080")
}

fn default_upstream_target() -> String {
    String::from("http://127.0.0.1:3000")
}

fn default_trusted_proxies() -> Vec<IpNet> {
    [IpNet::from_str("127.0.0.1/32"), IpNet::from_str("::1/128")]
        .into_iter()
        .flatten()
        .collect()
}
