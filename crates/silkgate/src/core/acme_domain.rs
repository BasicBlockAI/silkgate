//! Pure ACME (`RFC 8555`) domain eligibility, renewal window math, backoff schedule, and
//! bounds-checked ASN.1 DER X.509 leaf-certificate validity / `subjectAltName` parser (`0` OS/net imports).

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
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }

    // Optional `[0] EXPLICIT Version` (`0xA0`):
    let (first_tag, _, after_first) = read_der_tlv(tbs)?;
    if first_tag == 0xA0 {
        tbs = after_first;
    }
    // `serialNumber` (`INTEGER` `0x02`), `signature` (`SEQUENCE` `0x30`), `issuer` (`SEQUENCE` `0x30`):
    for _ in 0..3 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // `validity` (`SEQUENCE` `0x30` containing two `Time` elements):
    let (val_tag, val_body, after_val) = read_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (start_tag, start_bytes, val_rest) = read_der_tlv(val_body)?;
    let (expiry_tag, expiry_bytes, _) = read_der_tlv(val_rest)?;
    let not_before_unix = parse_asn1_time_unix(start_tag, start_bytes)?;
    let not_after_unix = parse_asn1_time_unix(expiry_tag, expiry_bytes)?;
    tbs = after_val;

    // `subject` (`SEQUENCE`) + `subjectPublicKeyInfo` (`SEQUENCE`):
    for _ in 0..2 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }

    // Scan remaining optional TBSCertificate fields for `[3] EXPLICIT Extensions` (`0xA3`):
    let mut dns_sans = Vec::new();
    while !tbs.is_empty() {
        let (field_tag, field_body, rest) = read_der_tlv(tbs)?;
        if field_tag == 0xA3 {
            extract_dns_sans_from_extensions(field_body, &mut dns_sans);
            break;
        }
        tbs = rest;
    }

    Some(ParsedLeafCertMeta {
        not_before_unix,
        not_after_unix,
        dns_sans,
    })
}

/// OID `2.5.29.17` (`id-ce-subjectAltName`): `06 03 55 1D 11` value bytes `55 1D 11`.
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];

fn extract_dns_sans_from_extensions(ext_explicit: &[u8], out: &mut Vec<String>) {
    let Some((seq_tag, mut exts, _)) = read_der_tlv(ext_explicit) else {
        return;
    };
    if seq_tag != 0x30 {
        return;
    }
    while !exts.is_empty() {
        let Some((ext_tag, ext_body, next_exts)) = read_der_tlv(exts) else {
            break;
        };
        exts = next_exts;
        if ext_tag != 0x30 {
            continue;
        }
        let Some((oid_tag, oid_bytes, mut ext_rest)) = read_der_tlv(ext_body) else {
            continue;
        };
        if oid_tag != 0x06 || oid_bytes != OID_SUBJECT_ALT_NAME {
            continue;
        }
        // Optional `critical BOOLEAN` (`0x01`) followed by `extnValue OCTET STRING` (`0x04`):
        let Some((next_tag, next_val, after_bool)) = read_der_tlv(ext_rest) else {
            continue;
        };
        let octet_bytes = if next_tag == 0x01 {
            ext_rest = after_bool;
            let Some((oct_tag, oct_val, _)) = read_der_tlv(ext_rest) else {
                continue;
            };
            if oct_tag != 0x04 {
                continue;
            }
            oct_val
        } else if next_tag == 0x04 {
            next_val
        } else {
            continue;
        };
        parse_general_names_dns(octet_bytes, out);
    }
}

fn parse_general_names_dns(octet_bytes: &[u8], out: &mut Vec<String>) {
    let Some((gn_tag, mut names, _)) = read_der_tlv(octet_bytes) else {
        return;
    };
    if gn_tag != 0x30 {
        return;
    }
    while !names.is_empty() {
        let Some((tag, val, rest)) = read_der_tlv(names) else {
            break;
        };
        names = rest;
        // `dNSName [2] IMPLICIT IA5String` (`0x82`):
        if tag == 0x82
            && let Ok(text) = std::str::from_utf8(val)
        {
            let clean = text.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after_tag) = input.split_first()?;
    let (&len_head, after_len_head) = after_tag.split_first()?;
    let (content_len, content_and_rest) = if (len_head & 0x80) == 0 {
        (usize::from(len_head), after_len_head)
    } else {
        let num_bytes = usize::from(len_head & 0x7F);
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let (len_bytes, rest) = after_len_head.split_at_checked(num_bytes)?;
        let mut acc = 0_usize;
        for &b in len_bytes {
            acc = (acc << 8) | usize::from(b);
        }
        (acc, rest)
    };
    let (value, remaining) = content_and_rest.split_at_checked(content_len)?;
    Some((tag, value, remaining))
}

fn parse_asn1_time_unix(tag: u8, raw: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(raw).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1: 00..=49 -> 2000..=2049, 50..=99 -> 1950..=1999)
        0x17 if text.len() == 12 => {
            let yy: u64 = text.get(0..2)?.parse().ok()?;
            let full_year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (full_year, text.get(2..)?)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 if text.len() == 14 => {
            let yyyy: u64 = text.get(0..4)?.parse().ok()?;
            (yyyy, text.get(4..)?)
        }
        _ => return None,
    };
    let month: u64 = rest.get(0..2)?.parse().ok()?;
    let day: u64 = rest.get(2..4)?.parse().ok()?;
    let hour: u64 = rest.get(4..6)?.parse().ok()?;
    let minute: u64 = rest.get(6..8)?.parse().ok()?;
    let second: u64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
        || year < 1970
    {
        return None;
    }
    let days = days_from_civil_1970(year, month, day)?;
    Some(
        days.saturating_mul(86_400)
            .saturating_add(hour * 3_600)
            .saturating_add(minute * 60)
            .saturating_add(second.min(59)),
    )
}

/// Howard Hinnant's proleptic Gregorian civil-date to Unix epoch-day conversion (`1970-01-01 -> 0`).
const fn days_from_civil_1970(year: u64, month: u64, day: u64) -> Option<u64> {
    if year < 1970 {
        return None;
    }
    let adj_year = if month <= 2 { year - 1 } else { year };
    let era = adj_year / 400;
    let yoe = adj_year - era * 400;
    let adj_month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * adj_month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let total_days = era * 146_097 + doe;
    total_days.checked_sub(719_468)
}
