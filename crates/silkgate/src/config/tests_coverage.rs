//! Comprehensive unit tests for `[logging]`, `[security]` bypass tokens, `MasterSecret`,
//! `UpstreamTarget`, `TlsConfig`, `ConfigStore` patches, and raw TOML redaction guards.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use silkgate_proto::GateLevel;
use zeroize::Zeroize;

use super::gearbox::GearboxConfig;
use super::{
    AdminConfigPatch, AsnRuleMode, ConfigStore, EventLogMode, IpRuleMode, LoggingConfig,
    LoggingPolicyPatch, MasterSecret, ProtectionMode, REDACTED_TOML_SECRET, RemoteBotFeedConfig,
    RouteGateLevel, RouteRule, SecurityConfig, SilkGateConfig, TlsConfig, UiLocale, UpstreamTarget,
    parse_flexible_ip_net,
};
use crate::core::bot_feeds::RemoteFeedTarget;
use crate::core::gearbox::GearboxSensitivity;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-cfg-cov-{label}-{}-{nanos}", std::process::id()))
}

#[test]
fn logging_config_modes_flexible_parsing_and_bounds_validation() {
    assert_eq!(EventLogMode::Off.as_str(), "off");
    assert_eq!(EventLogMode::File.as_str(), "file");
    assert_eq!(EventLogMode::Stdout.as_str(), "stdout");

    for off_alias in ["off", "OFF", " none ", "false", "0"] {
        assert_eq!(
            EventLogMode::parse_flexible(off_alias),
            Some(EventLogMode::Off)
        );
    }
    assert_eq!(
        EventLogMode::parse_flexible(" FILE "),
        Some(EventLogMode::File)
    );
    assert_eq!(
        EventLogMode::parse_flexible("Stdout"),
        Some(EventLogMode::Stdout)
    );
    assert_eq!(EventLogMode::parse_flexible("syslog"), None);

    let default_logging = LoggingConfig::default();
    assert!(default_logging.validate().is_ok());

    let empty_file = LoggingConfig {
        file: PathBuf::new(),
        ..LoggingConfig::default()
    };
    assert!(empty_file.validate().is_err());

    let zero_mb_external_rotate = LoggingConfig {
        max_file_size_mb: 0,
        ..LoggingConfig::default()
    };
    assert!(zero_mb_external_rotate.validate().is_ok());

    let over_max_mb = LoggingConfig {
        max_file_size_mb: 1025,
        ..LoggingConfig::default()
    };
    assert!(over_max_mb.validate().is_err());

    let zero_files = LoggingConfig {
        max_files: 0,
        ..LoggingConfig::default()
    };
    assert!(zero_files.validate().is_err());

    let bad_exclude_path = LoggingConfig {
        exclude_paths: vec![String::from("relative/path")],
        ..LoggingConfig::default()
    };
    assert!(bad_exclude_path.validate().is_err());

    let valid_exclude_path = LoggingConfig {
        exclude_paths: vec![String::from("/internal/ping/*")],
        ..LoggingConfig::default()
    };
    assert!(valid_exclude_path.validate().is_ok());
    assert!(valid_exclude_path.is_path_excluded("/internal/ping/check"));
    assert!(!valid_exclude_path.is_path_excluded("/api/v1/chat"));
}

#[test]
fn security_bypass_token_constant_time_verification_debug_redaction_and_bounds() {
    let mut security = SecurityConfig::default();
    assert!(!security.has_bypass_token());
    assert!(!security.verify_bypass_token(Some("sg_byp_123456789012345678901234")));

    let secret_token = "sg_byp_9K4mP2vX8qL5nR7tW3yZ6cF1hJ0bN4mQ";
    security.bypass_token = Some(secret_token.to_owned());
    security.rebuild_ip_sets();

    assert!(security.has_bypass_token());
    assert!(security.verify_bypass_token(Some(secret_token)));
    assert!(security.verify_bypass_token(Some(&format!("  {secret_token}  "))));
    assert!(!security.verify_bypass_token(None));
    assert!(!security.verify_bypass_token(Some("   ")));
    assert!(!security.verify_bypass_token(Some("sg_byp_wrong_token_same_prefix_0000")));
    let oversized_header = "a".repeat(300);
    assert!(!security.verify_bypass_token(Some(&oversized_header)));

    let debug_text = format!("{security:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains(secret_token));

    // Validation bounds on `security.bypass_token`:
    assert!(
        SilkGateConfig::from_toml_str(
            r#"[security]
               bypass_token = "too_short_token""#
        )
        .is_err()
    );
    assert!(
        SilkGateConfig::from_toml_str(
            r#"[security]
               bypass_token = "sg_byp_has whitespace inside token 12345""#
        )
        .is_err()
    );
    let over_256 = "x".repeat(257);
    assert!(
        SilkGateConfig::from_toml_str(&format!("[security]\nbypass_token = \"{over_256}\""))
            .is_err()
    );
}

#[test]
fn master_secret_zeroization_equality_padded_base64_and_utf8_file_loading() {
    let bytes = [0x42_u8; 32];
    let mut first = MasterSecret::from_bytes(bytes);
    let second = MasterSecret::from_bytes(bytes);
    assert_eq!(first, second);

    // Populate hourly epoch cache then verify `zeroize()` clears both bytes and cached state:
    let _ = first.with_hourly_epoch(100, |hourly| hourly.vm_seed);
    first.zeroize();
    assert_eq!(first.as_bytes(), &[0_u8; 32]);
    assert_ne!(first, second);

    // Standard URL_SAFE Base64 with `=` padding (44 chars) decodes cleanly:
    let padded_b64 = URL_SAFE.encode([0x7E_u8; 32]);
    assert_eq!(padded_b64.len(), 44);
    let decoded_padded = MasterSecret::decode_text(&padded_b64);
    assert!(decoded_padded.is_ok());

    // Wrong-length Base64url (decodes to 16 bytes instead of 32):
    let short_b64 = URL_SAFE.encode([0x11_u8; 16]);
    assert!(MasterSecret::decode_text(&short_b64).is_err());

    // Non-UTF8 wrong-length binary file on disk returns clear `SecretEncoding` error:
    let dir = unique_temp_dir("secret-bin");
    let _ = fs::create_dir_all(&dir);
    let non_utf8_path = dir.join("bad.key");
    assert!(fs::write(&non_utf8_path, [0xFF_u8, 0xFE, 0xFD, 0x80, 0x81]).is_ok());
    assert!(MasterSecret::load_or_create(&non_utf8_path).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn upstream_target_parses_http_https_unix_and_rejects_invalid_uris() {
    let http_target = UpstreamTarget::parse("http://127.0.0.1:3000/api");
    assert!(http_target.is_ok());
    if let Ok(target) = http_target {
        assert_eq!(target.authority_str(), Some("127.0.0.1:3000"));
        assert_eq!(target.base_path(), "/api");
    }

    let https_target = UpstreamTarget::parse("https://origin.example.com:8443");
    assert!(https_target.is_ok());
    if let Ok(target) = https_target {
        assert_eq!(target.authority_str(), Some("origin.example.com:8443"));
        assert_eq!(target.base_path(), "/");
    }

    #[cfg(unix)]
    {
        for valid_uds in [
            "unix:///run/silkgate/app.sock",
            "unix://./local.sock",
            "unix://../parent.sock",
        ] {
            let parsed = UpstreamTarget::parse(valid_uds);
            assert!(parsed.is_ok());
            if let Ok(uds) = parsed {
                assert_eq!(uds.authority_str(), None);
                assert_eq!(uds.base_path(), "");
            }
        }
        for invalid_uds in ["unix://", "unix:///run/app.sock?query=1", "unix:///run/a#b"] {
            assert!(UpstreamTarget::parse(invalid_uds).is_err());
        }
    }

    assert!(UpstreamTarget::parse("not a valid uri :::").is_err());
    assert!(UpstreamTarget::parse("/relative-only").is_err());
}

#[test]
fn tls_config_locale_and_route_conversions_cover_all_variants() {
    let mut tls = TlsConfig::default();
    assert_eq!(tls.files(), None);
    tls.cert_file = Some(PathBuf::from("/tmp/cert.pem"));
    assert_eq!(tls.files(), None);
    tls.key_file = Some(PathBuf::from("/tmp/key.pem"));
    assert!(tls.files().is_some());

    assert_eq!(UiLocale::Auto.as_str(), "auto");
    assert_eq!(UiLocale::En.as_str(), "en");
    assert_eq!(UiLocale::ZhCn.as_str(), "zh-CN");

    for level in [
        RouteGateLevel::Exempt,
        RouteGateLevel::Silent,
        RouteGateLevel::Checkbox,
    ] {
        let proto = GateLevel::from(level);
        assert_eq!(RouteGateLevel::from(proto), level);
    }

    let prefix_rule = RouteRule::new("/login*", RouteGateLevel::Checkbox);
    assert!(prefix_rule.matches_path("/login"));
    assert!(prefix_rule.matches_path("/login-sso"));
    assert!(!prefix_rule.matches_path("/logout"));

    let mut empty_routes_cfg = SilkGateConfig::default_local();
    empty_routes_cfg.routes.clear();
    let fallback = empty_routes_cfg.match_route("/anything");
    assert_eq!(fallback.route_index, u16::MAX);
    assert_eq!(fallback.level, GateLevel::Silent);

    assert!(empty_routes_cfg.is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(empty_routes_cfg.is_trusted_proxy_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!empty_routes_cfg.is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

    assert!(parse_flexible_ip_net("2001:db8::/32").is_ok());
    assert!(parse_flexible_ip_net("2001:db8::1").is_ok());
}

#[test]
fn config_store_patches_gearbox_logging_bypass_remote_feeds_and_redacts_raw_toml() {
    let dir = unique_temp_dir("full-patch");
    let _ = fs::create_dir_all(&dir);
    let toml_path = dir.join("silkgate.toml");
    let initial = "\
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[admin]
auth_token = \"sg_admin_initial_secret_token\"
";
    assert!(fs::write(&toml_path, initial).is_ok());

    let Ok(store) = ConfigStore::from_file_with_env(toml_path.clone()) else {
        return;
    };
    assert_eq!(store.backing_path(), Some(toml_path.as_path()));

    let mut bots_with_feed = store.load().bots.clone();
    bots_with_feed.remote_feeds = vec![RemoteBotFeedConfig {
        name: String::from("partner"),
        url: String::from("https://openai.com/searchbot.json"),
        target: RemoteFeedTarget::VerifiedBots,
    }];

    let patched = store.apply_admin_patch(&AdminConfigPatch {
        strict_ip_binding: Some(true),
        verify_rate_limit_per_min: Some(120),
        bypass_token: Some(String::from("sg_byp_1234567890123456789012345678")),
        deny_ips: Some(vec![String::from("198.51.100.0/24")]),
        gearbox: Some(GearboxConfig {
            enabled: true,
            sensitivity: GearboxSensitivity::Strict,
        }),
        logging: Some(LoggingPolicyPatch {
            event_log: EventLogMode::Stdout,
            max_file_size_mb: 25,
            ..LoggingPolicyPatch::default()
        }),
        bots: Some(bots_with_feed),
        routes: Some(vec![RouteRule {
            host: None,
            pattern: String::from("/api/*"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(300),
            require_dynamic_sig: true,
        }]),
        ..AdminConfigPatch::default()
    });
    assert!(patched.is_ok());
    assert!(store.load().security.has_bypass_token());
    assert_eq!(store.load().logging.event_log, EventLogMode::Stdout);
    assert_eq!(store.load().logging.max_file_size_mb, 25);
    assert!(store.load().gearbox.enabled);

    // Exported raw TOML redacts both `admin.auth_token` and `security.bypass_token`, and round-trips them:
    let exported = store.export_redacted_toml().unwrap_or_default();
    assert!(exported.contains(REDACTED_TOML_SECRET));
    assert!(!exported.contains("sg_admin_initial_secret_token"));
    assert!(!exported.contains("sg_byp_1234567890123456789012345678"));
    assert!(store.validate_raw_toml(&exported).is_ok());
    assert!(store.apply_raw_toml(&exported).is_ok());
    assert!(store.load().security.has_bypass_token());

    // Clear ASN and IP rules and clear bypass token:
    assert!(store.upsert_asn_rule(24_940, AsnRuleMode::Escalate).is_ok());
    assert!(store.upsert_asn_rule(24_940, AsnRuleMode::Clear).is_ok());
    assert_eq!(store.load().geoip.escalate_asns.len(), 0);

    assert!(
        store
            .upsert_ip_rule("198.51.100.0/24", IpRuleMode::Clear)
            .is_ok()
    );
    assert_eq!(store.load().security.deny_ips.len(), 0);

    assert!(
        store
            .apply_admin_patch(&AdminConfigPatch {
                bypass_token: Some(String::new()),
                ..AdminConfigPatch::default()
            })
            .is_ok()
    );
    assert!(!store.load().security.has_bypass_token());

    // Shadowed `exempt` rule placed below `/api/*` MUST be hoisted to index 0 and deduplicated:
    assert!(
        store
            .apply_admin_patch(&AdminConfigPatch {
                routes: Some(vec![
                    RouteRule::new("/api/*", RouteGateLevel::Silent),
                    RouteRule::new("/api/webhook/stripe", RouteGateLevel::Exempt),
                    RouteRule::new("/*", RouteGateLevel::Silent),
                ]),
                ..AdminConfigPatch::default()
            })
            .is_ok()
    );
    assert_eq!(
        store.load().match_route("/api/webhook/stripe").level,
        GateLevel::Silent
    );
    assert!(store.prepend_exempt_route("/api/webhook/stripe").is_ok());
    let hoisted = store.load();
    assert_eq!(
        hoisted.match_route("/api/webhook/stripe").level,
        GateLevel::Exempt
    );
    assert_eq!(
        hoisted
            .routes
            .iter()
            .filter(|rule| rule.pattern == "/api/webhook/stripe")
            .count(),
        1
    );

    // Concurrent quick-rule mutations across multiple threads MUST serialize without lost updates:
    let shared_store = std::sync::Arc::new(store);
    std::thread::scope(|scope| {
        for idx in 1..=8_u8 {
            let store_ref = std::sync::Arc::clone(&shared_store);
            scope.spawn(move || {
                let _ = store_ref.prepend_exempt_route(&format!("/api/hook-{idx}"));
                let _ = store_ref.upsert_asn_rule(64_000 - u32::from(idx), AsnRuleMode::Escalate);
                let _ = store_ref.upsert_ip_rule(&format!("203.0.113.{idx}"), IpRuleMode::Allow);
            });
        }
    });
    let final_snap = shared_store.load();
    for idx in 1..=8_u8 {
        assert_eq!(
            final_snap.match_route(&format!("/api/hook-{idx}")).level,
            GateLevel::Exempt
        );
        assert!(
            final_snap
                .geoip
                .escalate_asns
                .contains(&(64_000 - u32::from(idx)))
        );
    }
    assert_eq!(final_snap.security.allow_ips.len(), 8);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schema_and_in_memory_store_helpers_cover_remaining_branches() {
    let mut default_cfg = SilkGateConfig::default();
    default_cfg.admin.auth_token = Some(String::from("top_secret_admin_token"));
    let debug_admin = format!("{:?}", default_cfg.admin);
    assert!(debug_admin.contains("[REDACTED]"));
    assert!(!debug_admin.contains("top_secret_admin_token"));
    assert_eq!(
        default_cfg.resolve_route_level("/anything"),
        GateLevel::Silent
    );

    default_cfg.security.master_secret_file = PathBuf::from("bare_secret.key");
    assert_eq!(
        default_cfg.admin_credentials_file(),
        PathBuf::from("./data/admin.cred")
    );
    assert_eq!(
        default_cfg.admin_telemetry_file(),
        PathBuf::from("./data/telemetry.json")
    );
    default_cfg.admin.telemetry_file = Some(PathBuf::from("/tmp/custom_tel.json"));
    assert_eq!(
        default_cfg.admin_telemetry_file(),
        PathBuf::from("/tmp/custom_tel.json")
    );

    if let Ok(mem_store) = ConfigStore::in_memory(SilkGateConfig::default_local()) {
        assert!(mem_store.reload_from_disk().is_ok());
        assert_eq!(
            mem_store.load().security.protection_mode,
            ProtectionMode::Enforce
        );
        assert!(mem_store.prepend_exempt_route("no-slash").is_err());
        assert!(mem_store.prepend_exempt_route("/healthz-custom").is_ok());
        assert!(mem_store.prepend_exempt_route("/healthz-custom").is_ok());
        assert!(mem_store.upsert_asn_rule(13_335, AsnRuleMode::Deny).is_ok());
        assert!(
            mem_store
                .upsert_ip_rule("198.51.100.77", IpRuleMode::Allow)
                .is_ok()
        );
    }
}

const TEST_LOCALHOST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBnDCCAUGgAwIBAgIUbNY1RPvrnajsLykPcc9qCyQNLScwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIxNTE2NTM0MloYDzIwNTYxMjA3
MTY1MzQyWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAASbvaG23YL2iVY+IALRb+3/oe46gtpxlJ0I/AWjOrPskfOsoPJybZxE
yupAytxQvUNgGVLIEL7p/sQi/2a1ZIjLo28wbTAdBgNVHQ4EFgQU2p8pYXtTNNVu
LDlWFZN0Az/G15AwHwYDVR0jBBgwFoAU2p8pYXtTNNVuLDlWFZN0Az/G15AwDwYD
VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
zj0EAwIDSQAwRgIhAIZd+XUrLbirVCRGn7SVEvZ+dYH5iy9vs+Evg+8VG9XfAiEA
sRx3VYOLXfAI93snHwj1XhzlvVAS8nJ0BhH/6jU0YBU=
-----END CERTIFICATE-----
";

#[test]
fn master_secret_file_formats_and_validation_bounds_cover_remaining_branches() {
    let dir = unique_temp_dir("sec-val-edges");
    let _ = fs::create_dir_all(&dir);

    // 1. `MasterSecret` raw 32-byte file, non-UTF-8 non-32B file, wrong-length Base64url, and invalid 64-char hex:
    let raw32_path = dir.join("raw32.key");
    assert!(fs::write(&raw32_path, [0xAB_u8; 32]).is_ok());
    let loaded_raw = MasterSecret::load_or_create(&raw32_path);
    assert!(loaded_raw.is_ok_and(|sec| sec.as_bytes() == &[0xAB_u8; 32]));

    let bad_utf8_path = dir.join("bad_utf8.key");
    assert!(fs::write(&bad_utf8_path, [0xFF_u8; 17]).is_ok());
    assert!(MasterSecret::load_or_create(&bad_utf8_path).is_err());

    let short_b64 = URL_SAFE.encode([0x11_u8; 16]);
    assert!(MasterSecret::decode_text(&short_b64).is_err());
    assert!(MasterSecret::decode_text(&"z".repeat(64)).is_err());

    // 2. `validate_server_config`, `validate_target_ca_cert_file`, `validate_asn_list`, `validate_ip_access_lists`,
    // `validate_remote_feeds`, and `validate_route_rules` edge cases:
    let valid_ca_path = dir.join("ca.pem");
    assert!(fs::write(&valid_ca_path, TEST_LOCALHOST_CERT_PEM).is_ok());

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target_host = Some(String::from("origin.internal:8080"));
    cfg.server.target_sni = Some(String::from("localhost"));
    cfg.server.target_ca_cert_file = Some(valid_ca_path);
    assert!(cfg.validate().is_ok());

    let mut bad_ca = SilkGateConfig::default_local();
    bad_ca.server.target_ca_cert_file = Some(PathBuf::new());
    assert!(bad_ca.validate().is_err());

    let mut bad_asn_cap = SilkGateConfig::default_local();
    bad_asn_cap.geoip.escalate_asns = vec![13_335; 1_025];
    assert!(bad_asn_cap.validate().is_err());

    let sample_net: ipnet::IpNet = "198.51.100.1/32".parse().unwrap_or_else(|_| {
        ipnet::IpNet::V4(
            ipnet::Ipv4Net::new(Ipv4Addr::new(198, 51, 100, 1), 32).unwrap_or_default(),
        )
    });
    let mut bad_allow_cap = SilkGateConfig::default_local();
    bad_allow_cap.security.allow_ips = vec![sample_net; 4_097];
    assert!(bad_allow_cap.validate().is_err());

    let mut bad_deny_cap = SilkGateConfig::default_local();
    bad_deny_cap.security.deny_ips = vec![sample_net; 4_097];
    assert!(bad_deny_cap.validate().is_err());

    let mut bad_feeds_cap = SilkGateConfig::default_local();
    bad_feeds_cap.bots.remote_feeds = vec![
        RemoteBotFeedConfig {
            name: String::from("f"),
            url: String::from("https://openai.com/searchbot.json"),
            target: RemoteFeedTarget::VerifiedBots,
        };
        33
    ];
    assert!(bad_feeds_cap.validate().is_err());

    for bad_feed in [
        RemoteBotFeedConfig {
            name: String::new(),
            url: String::from("https://openai.com/a.json"),
            target: RemoteFeedTarget::VerifiedBots,
        },
        RemoteBotFeedConfig {
            name: String::from("bad_uri"),
            url: String::from(":::invalid"),
            target: RemoteFeedTarget::VerifiedBots,
        },
        RemoteBotFeedConfig {
            name: String::from("gce_meta"),
            url: String::from("https://metadata.google.internal/computeMetadata/v1/"),
            target: RemoteFeedTarget::VerifiedBots,
        },
        RemoteBotFeedConfig {
            name: String::from("priv_v6"),
            url: String::from("https://[fe80::1]/feed.json"),
            target: RemoteFeedTarget::VerifiedBots,
        },
    ] {
        let mut feed_cfg = SilkGateConfig::default_local();
        feed_cfg.bots.remote_feeds = vec![bad_feed];
        assert!(feed_cfg.validate().is_err());
    }

    let mut localhost_feed = SilkGateConfig::default_local();
    localhost_feed.bots.remote_feeds = vec![RemoteBotFeedConfig {
        name: String::from("local_mirror"),
        url: String::from("http://localhost:8080/feed.json"),
        target: RemoteFeedTarget::VerifiedBots,
    }];
    assert!(localhost_feed.validate().is_ok());

    for bad_route in [
        RouteRule {
            host: None,
            pattern: String::from("/exempt-rpm"),
            level: RouteGateLevel::Exempt,
            session_rpm: Some(60),
            require_dynamic_sig: false,
        },
        RouteRule {
            host: None,
            pattern: String::from("/exempt-sig"),
            level: RouteGateLevel::Exempt,
            session_rpm: None,
            require_dynamic_sig: true,
        },
        RouteRule {
            host: None,
            pattern: String::from("/zero-rpm"),
            level: RouteGateLevel::Silent,
            session_rpm: Some(0),
            require_dynamic_sig: false,
        },
    ] {
        let mut route_cfg = SilkGateConfig::default_local();
        route_cfg.routes = vec![bad_route];
        assert!(route_cfg.validate().is_err());
    }

    // 3. `MasterSecret` I/O failure paths (directory instead of file, file instead of parent dir, uppercase hex, bad low nibble)
    // and `BotPolicyAction` conversions:
    let existing_subdir = dir.join("as_dir");
    assert!(fs::create_dir_all(&existing_subdir).is_ok());
    assert!(MasterSecret::load_or_create(&existing_subdir).is_err());

    let blocker_file = dir.join("file_not_dir");
    assert!(fs::write(&blocker_file, b"x").is_ok());
    assert!(MasterSecret::load_or_create(&blocker_file.join("master.key")).is_err());

    assert!(MasterSecret::decode_text(&"A5".repeat(32)).is_ok());
    assert!(MasterSecret::decode_text(&format!("0z{}", "00".repeat(31))).is_err());
    assert!(MasterSecret::decode_text("%%%invalid_base64%%%").is_err());

    for (policy, expected_str) in [
        (super::BotPolicyAction::Allow, "allow"),
        (super::BotPolicyAction::Challenge, "challenge"),
        (super::BotPolicyAction::Deny, "deny"),
    ] {
        assert_eq!(policy.as_str(), expected_str);
        let proto_act = silkgate_proto::BotAction::from(policy);
        assert_eq!(super::BotPolicyAction::from(proto_act), policy);
    }

    let _ = fs::remove_dir_all(&dir);
}
