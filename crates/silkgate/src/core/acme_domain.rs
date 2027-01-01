//! Pure ACME (`RFC 8555`) domain eligibility, renewal window math, backoff schedule, and
//! RFC 5280 X.509 leaf-certificate validity / `subjectAltName` extraction via [`x509_parser`] (`0` OS/net imports).

use std::net::IpAddr;

/// Default Let's Encrypt ACME v2 production directory URL.
pub const LETS_ENCRYPT_PRODUCTION_DIRECTORY: &str =
    "https://acme-v02.api.letsencrypt.org/directory";

/// Let's Encrypt ACME v2 staging directory URL (for testing without production rate limits).
pub const LETS_ENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Standard 30-day renewal lead window for 90-day ACME certificates (`2,592,000` seconds).
pub const DEFAULT_RENEWAL_LEAD_SECS: u64 = 30 * 86_400;

/// Reserved non-public DNS suffixes that public ACME CAs never issue certificates for.
const RESERVED_NON_PUBLIC_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
    ".corp",
    ".invalid",
];

/// Extracted validity timestamps and DNS `subjectAltName` entries from a DER-encoded leaf X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLeafCertMeta {
    /// Certificate `notBefore` Unix timestamp (UTC seconds).
    pub not_before_unix: u64,
    /// Certificate `notAfter` Unix timestamp (UTC seconds).
    pub not_after_unix: u64,
    /// Canonical lowercase DNS names extracted from the `subjectAltName` extension (`OID 2.5.29.17`).
    pub dns_sans: Vec<String>,
}

impl ParsedLeafCertMeta {
    /// Checks whether this certificate covers `canonical_domain` (exact or RFC 6125 single-label wildcard)
    /// and is not yet due for renewal at `now_unix`.
    #[must_use]
    pub fn is_fresh_for_domain(&self, canonical_domain: &str, now_unix: u64) -> bool {
        self.covers_domain(canonical_domain)
            && !should_renew_acme_cert(self.not_before_unix, self.not_after_unix, now_unix)
    }

    /// Checks whether `dns_sans` covers `canonical_domain` by exact match or single-label `*.` wildcard.
    #[must_use]
    pub fn covers_domain(&self, canonical_domain: &str) -> bool {
        let needle = canonical_domain.trim().trim_end_matches('.');
        for san in &self.dns_sans {
            if san.eq_ignore_ascii_case(needle) {
                return true;
            }
            if let Some(suffix) = san.strip_prefix("*.")
                && let Some((first_label, rest)) = needle.split_once('.')
                && !first_label.is_empty()
                && rest.eq_ignore_ascii_case(suffix)
            {
                return true;
            }
        }
        false
    }
}

/// Validates and canonicalizes a single exact public DNS hostname eligible for `HTTP-01` / `TLS-ALPN-01` ACME issuance.
///
/// # Errors
///
/// Returns a concise static reason when `raw_host` is empty, a wildcard (`*.`), an IP literal,
/// single-label (`localhost`), or ends with a reserved local-only suffix.
pub fn canonicalize_acme_domain(raw_host: &str) -> Result<String, &'static str> {
    let trimmed = raw_host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("domain must not be empty");
    }
    if trimmed.starts_with("*.") || trimmed.contains('*') {
        return Err(
            "wildcard domains (`*.example.com`) require DNS-01; configure exact subdomains or custom `cert_file`",
        );
    }
    if trimmed.len() > 253 {
        return Err("domain exceeds 253 characters");
    }
    if trimmed.starts_with('[') || trimmed.contains(':') || trimmed.parse::<IpAddr>().is_ok() {
        return Err("IP address literals are not supported for automatic ACME certificates");
    }
    let lowered = trimmed.to_ascii_lowercase();
    if !lowered.contains('.') {
        return Err("domain must be a fully qualified multi-label DNS name (not `localhost`)");
    }
    for suffix in RESERVED_NON_PUBLIC_SUFFIXES {
        if lowered.ends_with(suffix) {
            return Err("reserved local/internal DNS suffixes cannot use public ACME issuance");
        }
    }
    for label in lowered.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("DNS label must be 1..=63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS label cannot start or end with `-`");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("domain must contain only ASCII letters, digits, hyphens, and dots");
        }
    }
    let tld = lowered.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || tld.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("top-level domain label is not a valid DNS TLD");
    }
    Ok(lowered)
}

/// Validates an RFC 8555 `HTTP-01` challenge token (`16..=128` Base64url characters).
#[must_use]
pub fn is_valid_acme_challenge_token(token: &str) -> bool {
    (16..=128).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Returns `true` when a certificate with `[not_before_unix, not_after_unix]` is due for renewal at `now_unix`.
///
/// Renews 30 days before expiry for standard 90-day certificates, or at `1/3` remaining lifetime for
/// shorter-lived certificates (`<= 90` days).
#[must_use]
pub const fn should_renew_acme_cert(
    not_before_unix: u64,
    not_after_unix: u64,
    now_unix: u64,
) -> bool {
    if now_unix >= not_after_unix {
        return true;
    }
    let remaining = not_after_unix.saturating_sub(now_unix);
    let total_lifetime = not_after_unix.saturating_sub(not_before_unix);
    let third_lifetime = total_lifetime / 3;
    let lead_window = if third_lifetime > 0 && third_lifetime < DEFAULT_RENEWAL_LEAD_SECS {
        third_lifetime
    } else {
        DEFAULT_RENEWAL_LEAD_SECS
    };
    remaining <= lead_window
}

/// Computes exponential retry backoff (`60s -> 120s -> 300s -> 900s -> 3600s` max) so misconfigured
/// DNS records never exhaust Let's Encrypt's 5-failures-per-hour per-hostname limit.
#[must_use]
pub const fn compute_acme_backoff_secs(consecutive_failures: u32) -> u64 {
    match consecutive_failures {
        0 | 1 => 60,
        2 => 120,
        3 => 300,
        4 => 900,
        _ => 3_600,
    }
}

/// Parses `Validity` (`notBefore` / `notAfter`) and `subjectAltName` DNS entries from an X.509 v3 DER certificate.
#[must_use]
pub fn parse_x509_validity_and_dns_sans(cert_der: &[u8]) -> Option<ParsedLeafCertMeta> {
    use x509_parser::certificate::X509Certificate;
    use x509_parser::extensions::GeneralName;
    use x509_parser::prelude::FromDer as _;

    let (_, cert) = X509Certificate::from_der(cert_der).ok()?;
    let validity = cert.validity();
    let not_before_unix = u64::try_from(validity.not_before.timestamp()).ok()?;
    let not_after_unix = u64::try_from(validity.not_after.timestamp()).ok()?;

    let mut dns_sans = Vec::new();
    if let Some(san_ext) = cert.subject_alternative_name().ok()? {
        for general_name in &san_ext.value.general_names {
            if let GeneralName::DNSName(dns) = general_name {
                let clean = dns.trim().trim_end_matches('.').to_ascii_lowercase();
                if !clean.is_empty() && !dns_sans.contains(&clean) {
                    dns_sans.push(clean);
                }
            }
        }
    }

    Some(ParsedLeafCertMeta {
        not_before_unix,
        not_after_unix,
        dns_sans,
    })
}
