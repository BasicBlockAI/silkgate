//! Cryptographic bit-flip tamper resistance, corrupt `.mmdb` resilience, and `TOML`/`CIDR` boundary suite.
//!
//! Verifies `NIST SP 800-38D` `AES-256-GCM` and `RFC 5869` `HKDF-SHA384` boundary invariants, exhaustive
//! single-bit tamper rejection across every bit of `SilkGate` pass cookies, admin session tokens, and
//! `X-Silkgate-Sig` headers, plus panic-free fail-closed handling of malformed `.mmdb`, `TOML`, and `CIDR` inputs.

mod common;

use std::error::Error;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::Sha384;
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{ConfigStore, GeoIpConfig, MasterSecret, SilkGateConfig};
use silkgate::core::bot_feeds::parse_and_validate_cidr_feed;
use silkgate::core::cookie::{
    CookieVerdict, CookieVerifyParams, ProtocolProfileHash, mint_tiered_pass_cookie,
    verify_pass_cookie,
};
use silkgate::proxy::geoip::GeoIpResolver;
use silkgate_proto::GateLevel;
use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, compute_api_sig_tag_128, compute_request_target_hash,
    seal_api_request_sig,
};

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn decode_hex(hex_str: &str) -> TestResult<Vec<u8>> {
    if !hex_str.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {}", hex_str.len()).into());
    }
    let mut out = Vec::with_capacity(hex_str.len() / 2);
    for pair in hex_str.as_bytes().as_chunks::<2>().0 {
        let text = std::str::from_utf8(pair)?;
        out.push(u8::from_str_radix(text, 16)?);
    }
    Ok(out)
}

#[test]
fn aes256_gcm_kat_and_rfc5869_hkdf_sha384_boundary_checks() -> TestResult {
    // 1. AES-256-GCM empty-message known-answer vector (McGrew & Viega GCM specification
    //    Appendix B Test Case 13: 256-bit zero key, 96-bit zero IV, empty plaintext/AAD):
    let zero_key = [0_u8; 32];
    let zero_nonce_bytes = [0_u8; 12];
    let expected_empty_tag = decode_hex("530f8afbc74536b9a963b4f1c4cb738b")?;

    let cipher = Aes256Gcm::new_from_slice(&zero_key).map_err(|err| format!("key error: {err}"))?;
    let nonce = Nonce::from_slice(&zero_nonce_bytes);
    let decrypted = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &expected_empty_tag,
                aad: b"",
            },
        )
        .map_err(|_| "AES-256-GCM empty-message known-answer tag was rejected")?;
    assert_eq!(decrypted, b"");

    // Flipping the least-significant tag bit or adding 1 byte of AAD MUST fail authentication:
    let mut forged_tag = expected_empty_tag.clone();
    if let Some(last_byte) = forged_tag.last_mut() {
        *last_byte ^= 0x01;
    }
    assert!(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &forged_tag,
                    aad: b""
                }
            )
            .is_err(),
        "forged AES-256-GCM tag bit flip must be rejected"
    );
    assert!(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &expected_empty_tag,
                    aad: b"aad"
                }
            )
            .is_err(),
        "mismatched AES-256-GCM AAD must be rejected"
    );

    // 2. RFC 5869 §2.3 maximum output length boundary for HKDF-SHA384 (`255 * 48 = 12,240` bytes):
    let hkdf = Hkdf::<Sha384>::new(Some(b"silkgate-hkdf-salt"), &[0x5A_u8; 32]);
    let mut max_okm = vec![0_u8; 255 * 48];
    assert!(hkdf.expand(b"silkgate-max-okm", &mut max_okm).is_ok());
    let mut oversized_okm = vec![0_u8; 255 * 48 + 1];
    assert!(
        hkdf.expand(b"silkgate-oversized-okm", &mut oversized_okm)
            .is_err(),
        "HKDF-SHA384 expansion beyond 255 * HashLen must fail"
    );
    Ok(())
}

#[tokio::test]
async fn exhaustive_single_bit_flip_sweep_across_pass_cookie_admin_cookie_and_api_sig() -> TestResult
{
    let secret = MasterSecret::from_bytes([0x93; 32]);
    let proto_hash = ProtocolProfileHash::from_bytes([0x42; 16]);
    let now_unix = 1_765_500_000_u64;

    // 1. Exhaustive 360-bit (`45 bytes * 8 bits`) single-bit flip sweep on 60-char Pass Cookie:
    let valid_cookie = mint_tiered_pass_cookie(
        &secret,
        now_unix,
        14_400,
        0xCAFE_BABE_1234_5678,
        proto_hash,
        GateLevel::Checkbox,
    );
    let raw_cookie_bytes = URL_SAFE_NO_PAD.decode(&valid_cookie)?;
    assert_eq!(raw_cookie_bytes.len(), 45);
    for byte_idx in 0..raw_cookie_bytes.len() {
        for bit_idx in 0..8_u8 {
            let mut mutated = raw_cookie_bytes.clone();
            if let Some(slot) = mutated.get_mut(byte_idx) {
                *slot ^= 1_u8 << bit_idx;
            }
            let encoded = URL_SAFE_NO_PAD.encode(&mutated);
            let verdict = verify_pass_cookie(
                &secret,
                &encoded,
                CookieVerifyParams {
                    now_unix,
                    ttl_secs: 14_400,
                    spa_grace_secs: 300,
                    proto_hash,
                },
                None,
            );
            assert!(
                matches!(verdict, CookieVerdict::Invalid(_)),
                "Pass Cookie bit flip at byte={byte_idx} bit={bit_idx} WAS NOT REJECTED"
            );
        }
    }

    // 2. Exhaustive 384-bit (`48 bytes * 8 bits`) single-bit flip sweep on Admin Session Cookie:
    let tmp_dir = common::TempTestDir::new("bitflip-cred")?;
    let tmp_cred = tmp_dir.join("admin.cred");
    let (manager, report) = AdminCredentialManager::load_or_create(&tmp_cred)?;
    let password = report
        .one_time_password
        .ok_or("missing bootstrap password")?;
    let admin_token = match manager
        .verify_login(
            &secret,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "sgadmin",
            password,
        )
        .await
    {
        silkgate::admin::credentials::AdminLoginOutcome::Authenticated { session_token } => {
            session_token
        }
        other => return Err(format!("unexpected login outcome: {other:?}").into()),
    };
    let raw_admin_bytes = URL_SAFE_NO_PAD.decode(&admin_token)?;
    for byte_idx in 0..raw_admin_bytes.len() {
        for bit_idx in 0..8_u8 {
            let mut mutated = raw_admin_bytes.clone();
            if let Some(slot) = mutated.get_mut(byte_idx) {
                *slot ^= 1_u8 << bit_idx;
            }
            let encoded = URL_SAFE_NO_PAD.encode(&mutated);
            assert!(
                !manager.verify_session_token(&secret, &encoded),
                "Admin session bit flip at byte={byte_idx} bit={bit_idx} WAS NOT REJECTED"
            );
        }
    }
    let _ = fs::remove_file(&tmp_cred);

    // 3. Exhaustive 256-bit (`32 bytes * 8 bits`) single-bit flip sweep on `X-Silkgate-Sig` Encrypt-then-MAC:
    let schedule = ApiSigKeySchedule {
        key_k0: 0x9E37_79B9_7F4A_7C15,
        key_k1: 0xBF58_476D_1CE4_E5B9,
        opcode_map_le: 0x0706_0504_0302_0100,
        program_lo_le: 0x94D0_49BB_1331_11EB,
        program_hi_le: 0x2545_F491_4F6C_DD1D,
    };
    let target_hash = compute_request_target_hash("POST", "/api/v1/transfer", Some("amount=100"));
    let sealed_sig = seal_api_request_sig(
        schedule,
        ApiSigClaims {
            epoch_lsb: 7,
            webdriver_flagged: false,
            human_idle_secs: 3,
            timestamp_unix: 1_765_500_000,
            tab_id: 0x1234_5678,
            seq: 42,
        },
        target_hash,
    );
    for byte_idx in 0..sealed_sig.len() {
        for bit_idx in 0..8_u8 {
            let mut mutated = sealed_sig;
            if let Some(slot) = mutated.get_mut(byte_idx) {
                *slot ^= 1_u8 << bit_idx;
            }
            let ct_header = mutated.first_chunk::<16>().ok_or("missing 16B header")?;
            let wire_tag = mutated.last_chunk::<16>().ok_or("missing 16B tag")?;
            let expected_tag = compute_api_sig_tag_128(schedule, ct_header, target_hash);
            assert_ne!(
                wire_tag, &expected_tag,
                "X-Silkgate-Sig bit flip at byte={byte_idx} bit={bit_idx} COLLIDED WITH MAC TAG"
            );
        }
    }
    Ok(())
}

#[test]
fn corrupt_mmdb_invalid_toml_and_poisoned_cidr_feeds_fail_closed_without_panicking() -> TestResult {
    let work_dir = common::TempTestDir::new("bounds-check")?;

    // 1. Corrupt `.mmdb` binaries (empty file, truncated metadata marker, cyclic pointer, invalid map header, all-0xFF):
    for (idx, payload) in [
        &b""[..],
        &b"\xab\xcd\xefMaxMind.com"[..],
        &b"\x00\x00\x00\x00\xab\xcd\xefMaxMind.com\xe0\xff\xff\xff"[..],
        &b"\x20\x00\xab\xcd\xefMaxMind.com\x20\x00"[..],
        &[0xFF_u8; 256][..],
    ]
    .into_iter()
    .enumerate()
    {
        let mmdb_path = work_dir.join(format!("corrupt-{idx}.mmdb"));
        fs::write(&mmdb_path, payload)?;
        let config = GeoIpConfig {
            asn_db_file: mmdb_path.clone(),
            country_db_file: mmdb_path,
            ..GeoIpConfig::default()
        };
        let resolver = GeoIpResolver::from_config(&config);
        // Querying arbitrary IPv4 and IPv6 addresses against corrupt `.mmdb` files MUST NEVER panic:
        let _ = resolver.lookup(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            &config,
            1_765_500_000 + u64::try_from(idx).unwrap_or(0) * 20,
        );
        let _ = resolver.lookup(
            "2606:4700:4700::1111".parse()?,
            &config,
            1_765_500_010 + u64::try_from(idx).unwrap_or(0) * 20,
        );
    }

    // 2. Malformed TOML syntax, duplicate keys, unknown sections, and out-of-range semantic values:
    let invalid_toml_inputs = [
        "invalid = [1, 2",
        "dup = 1\ndup = 2\n",
        "[server]\nbind = \"not-an-addr\"\n",
        "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"ftp://unsupported\"\n",
        "[security]\ncookie_ttl_secs = 0\n",
        "[security]\nverify_rate_limit_per_min = 99999999999999999999999\n",
        "[[routes]]\npattern = \"missing-leading-slash\"\nlevel = \"silent\"\n",
        "[unknown_section]\nfoo = \"bar\"\n",
        "bare_null = \0",
    ];

    let valid_toml_path = work_dir.join("live-silkgate.toml");
    let baseline = SilkGateConfig::default_local();
    fs::write(&valid_toml_path, toml::to_string(&baseline)?)?;
    let store = ConfigStore::from_file(valid_toml_path.clone())?;

    for bad_toml in invalid_toml_inputs {
        let parsed = SilkGateConfig::from_toml_str(bad_toml);
        assert!(
            parsed.is_err(),
            "expected invalid or out-of-bounds TOML to be rejected, but succeeded: `{bad_toml}`"
        );
    }

    // Verify `ConfigStore::reload_from_disk` keeps previous valid snapshot when disk file is corrupted:
    fs::write(&valid_toml_path, "corrupted = [unclosed\n")?;
    assert!(store.reload_from_disk().is_err());
    assert_eq!(store.load().server.bind, baseline.server.bind);

    // 3. Poisoned remote crawler CIDR feed JSON payloads (including `/12` supernets wrapping RFC 1918 / link-local):
    for poisoned_feed in [
        r#"{"prefixes":[{"ipv4Prefix":"0.0.0.0/0"}]}"#,
        r#"{"prefixes":[{"ipv6Prefix":"::/0"}]}"#,
        r#"{"prefixes":[{"ipv4Prefix":"192.160.0.0/12"}]}"#,
        r#"{"prefixes":[{"ipv4Prefix":"169.240.0.0/12"}]}"#,
        r#"{"prefixes":[{"ipv4Prefix":"100.64.0.0/12"}]}"#,
        r#"{"prefixes":[{"ipv6Prefix":"::ffff:192.168.1.0/120"}]}"#,
        r#"{"prefixes":[{"ipv6Prefix":"fe80::/64"}]}"#,
        r#"{"prefixes":[]}"#,
        "not-json-or-cidr",
    ] {
        assert!(
            parse_and_validate_cidr_feed(poisoned_feed.as_bytes()).is_err(),
            "poisoned remote bot feed `{poisoned_feed}` MUST be rejected"
        );
    }

    let _ = fs::remove_dir_all(&work_dir);
    Ok(())
}
