//! Unit tests (positive and negative) for stateless 60-char AEAD pass cookies, protocol binding, and multi-subnet roaming.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use silkgate_proto::GateLevel;
use silkgate_proto::wire::PASS_COOKIE_B64_LEN;

use super::cookie::{
    CanonicalSubnet, CookieRejectReason, CookieVerdict, CookieVerifyParams, ProtocolProfileHash,
    VerifiedCookieCache, mint_pass_cookie, mint_pass_cookie_with_salt, mint_tiered_pass_cookie,
    mint_tiered_pass_cookie_with_salt, verify_pass_cookie,
};
use super::secret::MasterSecret;

fn sample_master() -> MasterSecret {
    MasterSecret::from_bytes([0x42_u8; 32])
}

#[test]
fn pass_cookie_is_60_chars_survives_multi_hour_ttl_and_blocks_tls_export() {
    let master = sample_master();
    let chrome_proto =
        ProtocolProfileHash::compute(&[b"h2", b"X25519MLKEM768", b"Chrome/135"], None);
    let python_proto =
        ProtocolProfileHash::compute(&[b"http/1.1", b"secp256r1", b"Chrome/135"], None);

    let issued_unix = 1_760_000_000_u64;
    let cookie = mint_pass_cookie(&master, issued_unix, 14_400, 0xCAFE_F00D_1234, chrome_proto);
    assert_eq!(cookie.len(), PASS_COOKIE_B64_LEN);

    let verdict_3h = verify_pass_cookie(
        &master,
        &cookie,
        CookieVerifyParams {
            now_unix: issued_unix + 10_800,
            ttl_secs: 14_400,
            spa_grace_secs: 300,
            proto_hash: chrome_proto,
        },
        None,
    );
    assert_eq!(
        verdict_3h,
        CookieVerdict::Valid {
            session_id: 0xCAFE_F00D_1234,
            assurance: GateLevel::Silent,
            expires_at_unix: u32::try_from(issued_unix + 14_400).unwrap_or(0),
            should_renew: true,
        }
    );

    let verdict_grace = verify_pass_cookie(
        &master,
        &cookie,
        CookieVerifyParams {
            now_unix: issued_unix + 14_550,
            ttl_secs: 14_400,
            spa_grace_secs: 300,
            proto_hash: chrome_proto,
        },
        None,
    );
    assert_eq!(
        verdict_grace,
        CookieVerdict::SpaExpiredGrace {
            session_id: 0xCAFE_F00D_1234,
            assurance: GateLevel::Silent,
            hard_expires_at_unix: issued_unix + 14_400 + 300,
        }
    );

    let exported = verify_pass_cookie(
        &master,
        &cookie,
        CookieVerifyParams {
            now_unix: issued_unix + 10,
            ttl_secs: 14_400,
            spa_grace_secs: 300,
            proto_hash: python_proto,
        },
        None,
    );
    assert_eq!(
        exported,
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    );
}

#[test]
fn ip_agnostic_default_cookie_survives_high_speed_rail_and_multi_wan_roaming_without_magic_caps() {
    let master = sample_master();
    let cache = VerifiedCookieCache::new();
    let sid = 0x9988_7766_5544_3322_u64;
    let now = 1_760_000_100_u64;

    // Default `strict_ip_binding = false` (`strict_subnet = None`): protocol hash stays identical
    // across arbitrary IPv4 `/24` and IPv6 `/48` handovers (high-speed rail CGNAT, campus Multi-WAN ECMP, iCloud Private Relay).
    let mobile_safari_traits: [&[u8]; 3] = [b"h2", b"X25519", b"MobileSafari/18.2"];
    let default_proto = ProtocolProfileHash::compute(&mobile_safari_traits, None);
    let cookie = mint_pass_cookie(&master, now, 14_400, sid, default_proto);

    let roaming_ips: [IpAddr; 12] = [
        IpAddr::V6(Ipv6Addr::new(0x2409, 0x8a00, 0x1001, 1, 0, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(117, 136, 10, 12)),
        IpAddr::V6(Ipv6Addr::new(0x2409, 0x8a00, 0x2002, 2, 0, 0, 0, 9)),
        IpAddr::V4(Ipv4Addr::new(117, 136, 20, 44)),
        IpAddr::V4(Ipv4Addr::new(117, 136, 30, 88)),
        IpAddr::V4(Ipv4Addr::new(117, 136, 40, 19)),
        IpAddr::V6(Ipv6Addr::new(0x2409, 0x8a00, 0x3003, 3, 0, 0, 0, 7)),
        IpAddr::V4(Ipv4Addr::new(223, 104, 50, 3)),
        IpAddr::V4(Ipv4Addr::new(223, 104, 60, 77)),
        IpAddr::V6(Ipv6Addr::new(0x2408, 0x8400, 0x4004, 4, 0, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(104, 28, 70, 15)),
        IpAddr::V4(Ipv4Addr::new(104, 28, 80, 91)),
    ];

    for (step, _client_ip) in roaming_ips.into_iter().enumerate() {
        let step_u64 = u64::try_from(step).unwrap_or(0);
        let hop_proto = ProtocolProfileHash::compute(&mobile_safari_traits, None);
        let verdict = verify_pass_cookie(
            &master,
            &cookie,
            CookieVerifyParams {
                now_unix: now + step_u64,
                ttl_secs: 14_400,
                spa_grace_secs: 300,
                proto_hash: hop_proto,
            },
            Some(&cache),
        );
        assert_eq!(
            verdict,
            CookieVerdict::Valid {
                session_id: sid,
                assurance: GateLevel::Silent,
                expires_at_unix: u32::try_from(now + 14_400).unwrap_or(0),
                should_renew: false,
            }
        );
    }
    assert_eq!(cache.len(), 1);
}

#[test]
fn cookie_verifier_rejects_malformed_skewed_expired_and_subnet_mismatched_tokens() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Chrome/135"], None);
    let subnet_a = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)));
    let subnet_b = CanonicalSubnet::from_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20)));
    let now_unix = 1_760_000_000_u64;

    let base_params = CookieVerifyParams {
        now_unix,
        ttl_secs: 3_600,
        spa_grace_secs: 120,
        proto_hash: proto,
    };

    assert_eq!(
        verify_pass_cookie(&master, "short", base_params, None),
        CookieVerdict::Invalid(CookieRejectReason::MalformedLength)
    );
    let non_b64_60 = "!".repeat(PASS_COOKIE_B64_LEN);
    assert_eq!(
        verify_pass_cookie(&master, &non_b64_60, base_params, None),
        CookieVerdict::Invalid(CookieRejectReason::MalformedBase64)
    );

    let valid_cookie = mint_pass_cookie(&master, now_unix, 3_600, 0x1122_3344, proto);
    assert_eq!(
        verify_pass_cookie(
            &master,
            &valid_cookie,
            CookieVerifyParams {
                now_unix: now_unix + 18 * 3_600,
                ..base_params
            },
            None
        ),
        CookieVerdict::Invalid(CookieRejectReason::EpochOutOfRange)
    );
    assert_eq!(
        verify_pass_cookie(
            &master,
            &valid_cookie,
            CookieVerifyParams {
                now_unix: now_unix + 3_800,
                ..base_params
            },
            None
        ),
        CookieVerdict::Invalid(CookieRejectReason::Expired)
    );

    let strict_proto_a = ProtocolProfileHash::compute(&[b"h2"], Some(subnet_a));
    let strict_proto_b = ProtocolProfileHash::compute(&[b"h2"], Some(subnet_b));
    let strict_cookie = mint_pass_cookie(&master, now_unix, 3_600, 0x55, strict_proto_a);
    assert_eq!(
        verify_pass_cookie(
            &master,
            &strict_cookie,
            CookieVerifyParams {
                proto_hash: strict_proto_b,
                ..base_params
            },
            None
        ),
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    );
}

#[test]
fn expired_and_invalid_cookies_never_pollute_verified_cookie_cache() {
    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"Safari"], None);
    let wrong_proto = ProtocolProfileHash::compute(&[b"http/1.1", b"curl"], None);
    let cache = VerifiedCookieCache::new();
    assert!(cache.is_empty());

    let issued = 1_760_000_000_u64;
    let session_id = 0x7777_8888_9999_AAAA_u64;

    let expired_cookie = mint_pass_cookie(&master, issued, 3_600, session_id, proto);
    assert_eq!(
        verify_pass_cookie(
            &master,
            &expired_cookie,
            CookieVerifyParams {
                now_unix: issued + 3_800,
                ttl_secs: 3_600,
                spa_grace_secs: 120,
                proto_hash: proto,
            },
            Some(&cache),
        ),
        CookieVerdict::Invalid(CookieRejectReason::Expired)
    );
    assert!(cache.is_empty());

    let active_cookie = mint_pass_cookie(&master, issued + 3_500, 3_600, session_id, proto);
    assert_eq!(
        verify_pass_cookie(
            &master,
            &active_cookie,
            CookieVerifyParams {
                now_unix: issued + 3_800,
                ttl_secs: 3_600,
                spa_grace_secs: 120,
                proto_hash: wrong_proto,
            },
            Some(&cache),
        ),
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    );
    assert!(cache.is_empty());

    assert!(matches!(
        verify_pass_cookie(
            &master,
            &active_cookie,
            CookieVerifyParams {
                now_unix: issued + 3_800,
                ttl_secs: 3_600,
                spa_grace_secs: 120,
                proto_hash: proto,
            },
            Some(&cache),
        ),
        CookieVerdict::Valid { .. }
    ));
    assert_eq!(cache.len(), 1);

    // Once time advances past `expires_at + spa_grace_secs`, even a cached ticket is rejected as `Expired`:
    assert_eq!(
        verify_pass_cookie(
            &master,
            &active_cookie,
            CookieVerifyParams {
                now_unix: issued + 3_500 + 3_600 + 121,
                ttl_secs: 3_600,
                spa_grace_secs: 120,
                proto_hash: proto,
            },
            Some(&cache),
        ),
        CookieVerdict::Invalid(CookieRejectReason::Expired)
    );
}

#[test]
fn aws_lc_epoch_cache_matches_reference_rfc5869_hkdf_and_aes256gcm_across_ring_wraparound() {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hkdf::Hkdf;
    use sha2::Sha384;

    let raw_master = [0x42_u8; 32];
    let master = MasterSecret::from_bytes(raw_master);
    let proto = ProtocolProfileHash::compute(&[b"h2", b"X25519MLKEM768", b"Chrome/135"], None);
    let salt = [0xA4_u8; 16];
    let now_unix = 1_760_000_000_u64;
    let ttl_secs = 14_400_u32;
    let session_id = 0x1122_3344_5566_7788_u64;

    // Independent RustCrypto reference computation:
    let epoch_hour = now_unix / 3_600;
    let epoch_lsb = u8::try_from(epoch_hour & 0xFF).unwrap_or(0);
    let hk_epoch = Hkdf::<Sha384>::new(Some(b"silkgate-v1-epoch"), &raw_master);
    let mut epoch_info = [0_u8; 16];
    let (ep_prefix, ep_hour) = epoch_info.split_at_mut(8);
    ep_prefix.copy_from_slice(b"sg-epoch");
    ep_hour.copy_from_slice(&epoch_hour.to_be_bytes());
    let mut ref_epoch_key = [0_u8; 32];
    assert!(hk_epoch.expand(&epoch_info, &mut ref_epoch_key).is_ok());

    let hk_cookie = Hkdf::<Sha384>::new(Some(&salt), &ref_epoch_key);
    let mut cookie_info = [0_u8; 28];
    let (ck_prefix, ck_proto) = cookie_info.split_at_mut(12);
    ck_prefix.copy_from_slice(b"sg-cookie-v1");
    ck_proto.copy_from_slice(proto.as_bytes());
    let mut ref_cookie_key = [0_u8; 32];
    assert!(hk_cookie.expand(&cookie_info, &mut ref_cookie_key).is_ok());

    let expires_u32 = u32::try_from(now_unix + u64::from(ttl_secs)).unwrap_or(0);
    let mut payload = [0_u8; 12];
    let (exp_slot, sid_slot) = payload.split_at_mut(4);
    exp_slot.copy_from_slice(&expires_u32.to_be_bytes());
    sid_slot.copy_from_slice(&session_id.to_be_bytes());
    let ref_cipher = Aes256Gcm::new((&ref_cookie_key).into());
    let ref_tag = ref_cipher
        .encrypt_in_place_detached(&Nonce::from([0_u8; 12]), &[epoch_lsb], &mut payload)
        .unwrap_or_default();
    let mut ref_wire = [0_u8; 45];
    let (w_head, rest) = ref_wire.split_at_mut(1);
    w_head.copy_from_slice(&[epoch_lsb]);
    let (w_salt, rest) = rest.split_at_mut(16);
    w_salt.copy_from_slice(&salt);
    let (w_body, w_tag) = rest.split_at_mut(12);
    w_body.copy_from_slice(&payload);
    w_tag.copy_from_slice(&ref_tag);
    let expected_cookie = URL_SAFE_NO_PAD.encode(ref_wire);

    let minted_cold =
        mint_pass_cookie_with_salt(&master, now_unix, ttl_secs, session_id, proto, salt);
    let minted_warm =
        mint_pass_cookie_with_salt(&master, now_unix, ttl_secs, session_id, proto, salt);
    assert_eq!(minted_cold, expected_cookie);
    assert_eq!(minted_warm, expected_cookie);

    // Advance +16 hours (colliding on the same `epoch_hour & 15` cache slot) and return:
    let _ = mint_pass_cookie_with_salt(
        &master,
        now_unix + 16 * 3_600,
        ttl_secs,
        session_id,
        proto,
        salt,
    );
    let minted_after_wrap =
        mint_pass_cookie_with_salt(&master, now_unix, ttl_secs, session_id, proto, salt);
    assert_eq!(minted_after_wrap, expected_cookie);
}

#[test]
fn tiered_checkbox_cookie_authenticates_assurance_bit_and_blocks_bit_flipping() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let master = sample_master();
    let proto = ProtocolProfileHash::compute(&[b"h2", b"X25519MLKEM768", b"Chrome/135"], None);
    let salt = [0xA4_u8; 16];
    let now_unix = 1_760_000_000_u64;
    let ttl_secs = 14_400_u32;
    let session_id = 0x1122_3344_5566_7788_u64;
    let expires_u32 = u32::try_from(now_unix + u64::from(ttl_secs)).unwrap_or(0);

    let silent_cookie =
        mint_pass_cookie_with_salt(&master, now_unix, ttl_secs, session_id, proto, salt);
    let checkbox_cookie = mint_tiered_pass_cookie_with_salt(
        &master,
        now_unix,
        ttl_secs,
        session_id,
        proto,
        GateLevel::Checkbox,
        salt,
    );
    assert_ne!(checkbox_cookie, silent_cookie);
    assert_eq!(
        verify_pass_cookie(
            &master,
            &checkbox_cookie,
            CookieVerifyParams {
                now_unix: now_unix + 10,
                ttl_secs,
                spa_grace_secs: 300,
                proto_hash: proto,
            },
            None,
        ),
        CookieVerdict::Valid {
            session_id,
            assurance: GateLevel::Checkbox,
            expires_at_unix: expires_u32,
            should_renew: false,
        }
    );

    let random_cb = mint_tiered_pass_cookie(
        &master,
        now_unix,
        ttl_secs,
        session_id,
        proto,
        GateLevel::Checkbox,
    );
    let mut forged_wire = [0_u8; 45];
    assert_eq!(
        URL_SAFE_NO_PAD.decode_slice(silent_cookie.as_bytes(), &mut forged_wire),
        Ok(45)
    );
    if let Some(salt_head) = forged_wire.get_mut(1) {
        *salt_head |= 0x01;
    }
    let forged_b64 = URL_SAFE_NO_PAD.encode(forged_wire);
    assert_eq!(
        verify_pass_cookie(
            &master,
            &forged_b64,
            CookieVerifyParams {
                now_unix: now_unix + 10,
                ttl_secs,
                spa_grace_secs: 300,
                proto_hash: proto,
            },
            None,
        ),
        CookieVerdict::Invalid(CookieRejectReason::ProtocolOrCryptoMismatch)
    );
    assert!(matches!(
        verify_pass_cookie(
            &master,
            &random_cb,
            CookieVerifyParams {
                now_unix: now_unix + 10,
                ttl_secs,
                spa_grace_secs: 300,
                proto_hash: proto,
            },
            None,
        ),
        CookieVerdict::Valid {
            assurance: GateLevel::Checkbox,
            ..
        }
    ));
}
