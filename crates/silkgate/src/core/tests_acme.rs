//! Unit tests for pure ACME domain validation, renewal windows, backoff math, and ASN.1 DER X.509 parsing.

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};

use super::acme_domain::{
    DEFAULT_RENEWAL_LEAD_SECS, canonicalize_acme_domain, compute_acme_backoff_secs,
    is_valid_acme_challenge_token, parse_x509_validity_and_dns_sans, should_renew_acme_cert,
};

#[test]
fn canonicalize_acme_domain_accepts_public_fqdns_and_rejects_wildcards_ips_and_reserved() {
    assert_eq!(
        canonicalize_acme_domain("  App.Example.COM. "),
        Ok(String::from("app.example.com"))
    );
    assert_eq!(
        canonicalize_acme_domain("v2.api-prod.silkgate.io"),
        Ok(String::from("v2.api-prod.silkgate.io"))
    );

    for invalid in [
        "",
        "   ",
        "localhost",
        "intranet",
        "*.example.com",
        "sub.*.example.com",
        "127.0.0.1",
        "198.51.100.10",
        "[::1]",
        "2001:db8::1",
        "example.com:443",
        "my-box.local",
        "db.internal",
        "router.home.arpa",
        "printer.lan",
        "bad_underscore.example.com",
        "-leading.example.com",
        "trailing-.example.com",
        "numeric-tld.123",
    ] {
        assert!(
            canonicalize_acme_domain(invalid).is_err(),
            "expected `{invalid}` to be rejected for ACME"
        );
    }

    assert!(is_valid_acme_challenge_token("AbCdEf0123456789-_xyzXYZ"));
    assert!(!is_valid_acme_challenge_token("short"));
    assert!(!is_valid_acme_challenge_token("bad/slash/token123456"));
}

#[test]
fn renewal_window_and_backoff_handle_90_day_and_short_lived_certificates() {
    let issued = 1_766_000_000_u64;
    let ninety_days = issued + 90 * 86_400;
    assert!(!should_renew_acme_cert(
        issued,
        ninety_days,
        issued + 10 * 86_400
    ));
    assert!(!should_renew_acme_cert(
        issued,
        ninety_days,
        ninety_days - DEFAULT_RENEWAL_LEAD_SECS - 1
    ));
    assert!(should_renew_acme_cert(
        issued,
        ninety_days,
        ninety_days - DEFAULT_RENEWAL_LEAD_SECS
    ));
    assert!(should_renew_acme_cert(
        issued,
        ninety_days,
        ninety_days + 100
    ));

    // Short-lived 6-day certificate renews at 1/3 remaining (`2 days`), NOT immediately at issuance:
    let six_days = issued + 6 * 86_400;
    assert!(!should_renew_acme_cert(issued, six_days, issued + 86_400));
    assert!(!should_renew_acme_cert(
        issued,
        six_days,
        issued + 3 * 86_400
    ));
    assert!(should_renew_acme_cert(
        issued,
        six_days,
        issued + 4 * 86_400
    ));

    assert_eq!(compute_acme_backoff_secs(1), 60);
    assert_eq!(compute_acme_backoff_secs(2), 120);
    assert_eq!(compute_acme_backoff_secs(3), 300);
    assert_eq!(compute_acme_backoff_secs(4), 900);
    assert_eq!(compute_acme_backoff_secs(5), 3_600);
    assert_eq!(compute_acme_backoff_secs(99), 3_600);
}

#[test]
fn x509_der_parser_extracts_validity_and_dns_sans_and_survives_malformed_bytes() {
    let Ok(key_pair) = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256) else {
        return;
    };
    let Ok(params) = CertificateParams::new(vec![
        String::from("example.com"),
        String::from("*.api.example.com"),
    ]) else {
        return;
    };
    let Ok(cert) = params.self_signed(&key_pair) else {
        return;
    };
    let parsed = parse_x509_validity_and_dns_sans(cert.der().as_ref());
    assert!(parsed.is_some());
    if let Some(meta) = parsed {
        assert!(meta.not_after_unix > meta.not_before_unix);
        assert!(meta.covers_domain("example.com"));
        assert!(meta.covers_domain("EXAMPLE.COM."));
        assert!(meta.covers_domain("v1.api.example.com"));
        assert!(!meta.covers_domain("deep.v1.api.example.com"));
        assert!(!meta.covers_domain("other.org"));
    }

    // Truncated or garbage DER slices must never panic:
    for prefix_len in 0..cert.der().len().min(96) {
        if let Some(truncated) = cert.der().get(..prefix_len) {
            let _ = parse_x509_validity_and_dns_sans(truncated);
        }
    }
    assert!(parse_x509_validity_and_dns_sans(&[]).is_none());
    assert!(parse_x509_validity_and_dns_sans(&[0x30, 0x82, 0xFF, 0xFF]).is_none());
}
