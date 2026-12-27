//! Unit tests for `silkgate.toml` parsing, validation, `MASTER_SECRET` persistence, and `toml_edit` hot reload.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use silkgate_proto::GateLevel;

use super::{
    AdminConfigPatch, AsnRuleMode, BotPolicyAction, BotsConfig, ChallengePageConfig, ConfigStore,
    IpRuleMode, MasterSecret, ProtectionMode, RouteGateLevel, RouteRule, SilkGateConfig,
};

fn unique_temp_dir(label: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("silkgate-{label}-{}-{nanos}", std::process::id()))
}

#[test]
fn parses_deploy_example_toml_cleanly() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(|root| root.join("deploy/silkgate.example.toml"));
    assert!(example_path.is_some());
    if let Some(path) = example_path {
        let parsed = SilkGateConfig::from_file(&path);
        assert!(
            parsed.is_ok(),
            "deploy/silkgate.example.toml failed validation: {parsed:?}"
        );
        if let Ok(cfg) = parsed {
            assert_eq!(cfg.security.protection_mode, ProtectionMode::Observe);
        }
    }
}

#[test]
fn route_matching_avoids_prefix_collision_and_orders_first_match() {
    let config = SilkGateConfig {
        routes: vec![
            RouteRule::new("/api/webhook/*", RouteGateLevel::Exempt),
            RouteRule::new("/admin/*", RouteGateLevel::Checkbox),
            RouteRule::new("/*", RouteGateLevel::Silent),
        ],
        ..SilkGateConfig::default_local()
    };

    assert_eq!(
        config.resolve_route_level("/api/webhook"),
        GateLevel::Exempt
    );
    assert_eq!(
        config.resolve_route_level("/api/webhook/github"),
        GateLevel::Exempt
    );
    assert_eq!(config.resolve_route_level("/admin"), GateLevel::Checkbox);
    assert_eq!(
        config.resolve_route_level("/admin/settings"),
        GateLevel::Checkbox
    );
    // Must NOT falsely match `/administrator` under `/admin/*`!
    assert_eq!(
        config.resolve_route_level("/administrator"),
        GateLevel::Silent
    );
}

#[test]
fn rejects_weak_admin_auth_token_and_redacts_valid_token_in_debug() {
    let weak_raw = r#"
        [admin]
        enabled = true
        auth_token = "too_short_token"
    "#;
    assert!(SilkGateConfig::from_toml_str(weak_raw).is_err());

    let with_token = r#"
        [admin]
        enabled = true
        auth_token = "sg_admin_super_secret_token"
    "#;
    let parsed = SilkGateConfig::from_toml_str(with_token);
    assert!(parsed.is_ok());
    if let Ok(config) = parsed {
        let debug_repr = format!("{:?}", config.admin);
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(!debug_repr.contains("sg_admin_super_secret_token"));
    }
}

#[test]
fn persists_master_secret_with_0600_permissions_and_reloads_identically() {
    let dir = unique_temp_dir("secret");
    let secret_path = dir.join("nested/master.key");

    let first = MasterSecret::load_or_create(&secret_path);
    assert!(first.is_ok());
    let second = MasterSecret::load_or_create(&secret_path);
    assert!(second.is_ok());
    assert_eq!(first.ok(), second.ok());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(&secret_path);
        assert!(metadata.is_ok());
        if let Ok(meta) = metadata {
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn toml_edit_hot_reload_preserves_operator_comments_and_prepends_allowlist() {
    let dir = unique_temp_dir("store");
    let _ = fs::create_dir_all(&dir);
    let config_path = dir.join("silkgate.toml");

    let initial_toml = "\
# Operator header comment that MUST survive Admin UI saves
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[bots]
# Custom AI crawler note
ai_training = \"deny\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
";
    assert!(fs::write(&config_path, initial_toml).is_ok());

    let store = ConfigStore::from_file(config_path.clone());
    assert!(store.is_ok());
    let Ok(store) = store else {
        return;
    };

    let patched = store.apply_admin_patch(&AdminConfigPatch {
        cookie_ttl_secs: Some(7_200),
        cookie_domain: Some(String::from(".Example.COM")),
        bots: Some(BotsConfig {
            ai_search: BotPolicyAction::Challenge,
            ..BotsConfig::default()
        }),
        ..AdminConfigPatch::default()
    });
    assert!(patched.is_ok());
    assert_eq!(store.load().security.cookie_ttl_secs, 7_200);
    assert_eq!(
        store.load().security.cookie_domain.as_deref(),
        Some("example.com")
    );
    assert_eq!(store.load().bots.ai_search, BotPolicyAction::Challenge);

    let cleared_domain = store.apply_admin_patch(&AdminConfigPatch {
        cookie_domain: Some(String::from("   ")),
        challenge: Some(ChallengePageConfig {
            contact_email: Some(String::from("security@example.com")),
            legal_url: Some(String::from("/impressum")),
            legal_label: Some(String::from("Impressum")),
        }),
        ..AdminConfigPatch::default()
    });
    assert!(cleared_domain.is_ok());
    assert_eq!(store.load().security.cookie_domain, None);
    assert_eq!(
        store.load().challenge.normalized_contact_email(),
        Some("security@example.com")
    );
    assert_eq!(
        store.load().challenge.normalized_legal_url(),
        Some("/impressum")
    );

    let cleared_footer = store.apply_admin_patch(&AdminConfigPatch {
        challenge: Some(ChallengePageConfig {
            contact_email: Some(String::from(" ")),
            legal_url: None,
            legal_label: Some(String::new()),
        }),
        ..AdminConfigPatch::default()
    });
    assert!(cleared_footer.is_ok());
    assert_eq!(store.load().challenge, ChallengePageConfig::default());

    let allowlisted = store.prepend_exempt_route("/webhooks/stripe");
    assert!(allowlisted.is_ok());
    assert_eq!(
        store.load().resolve_route_level("/webhooks/stripe"),
        GateLevel::Exempt
    );

    let disk_text = fs::read_to_string(&config_path).unwrap_or_default();
    assert!(disk_text.contains("# Operator header comment that MUST survive Admin UI saves"));

    // Idempotent duplicate allowlisting returns existing snapshot without duplicating rule:
    let duplicate_allow = store.prepend_exempt_route("/webhooks/stripe");
    assert!(duplicate_allow.is_ok());
    assert_eq!(
        store
            .load()
            .routes
            .iter()
            .filter(|rule| rule.pattern == "/webhooks/stripe")
            .count(),
        1
    );

    // Negative allowlist: pattern missing leading `/` MUST be rejected!
    assert!(store.prepend_exempt_route("webhooks/no-slash").is_err());

    // Positive `reload_from_disk` swaps `ArcSwap` atomically when disk TOML is validly edited:
    let valid_reload =
        initial_toml.replace("ai_training = \"deny\"", "ai_training = \"challenge\"");
    assert!(fs::write(&config_path, valid_reload).is_ok());
    assert!(store.reload_from_disk().is_ok());
    assert_eq!(store.load().bots.ai_training, BotPolicyAction::Challenge);

    // Negative `reload_from_disk`: corrupted disk TOML MUST return Err and preserve active config intact!
    assert!(fs::write(&config_path, "this is = [broken toml").is_ok());
    assert!(store.reload_from_disk().is_err());
    assert_eq!(store.load().bots.ai_training, BotPolicyAction::Challenge);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn master_secret_decodes_valid_formats_redacts_debug_and_rejects_malformed_inputs() {
    let hex_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let from_hex = MasterSecret::decode_text(hex_64);
    assert!(from_hex.is_ok());
    if let Ok(secret) = from_hex {
        assert_eq!(format!("{secret:?}"), "MasterSecret([REDACTED; 32])");
        assert_eq!(secret.as_bytes().first(), Some(&0x01));
    }

    let b64_43 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(MasterSecret::decode_text(b64_43).is_ok());

    let dir = unique_temp_dir("secret-neg");
    let _ = fs::create_dir_all(&dir);
    let raw_32_path = dir.join("raw32.key");
    assert!(fs::write(&raw_32_path, [0xAB_u8; 32]).is_ok());
    assert_eq!(
        MasterSecret::load_or_create(&raw_32_path)
            .ok()
            .map(|secret| *secret.as_bytes()),
        Some([0xAB_u8; 32])
    );

    let bad_hex_64 = "zzzz456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(MasterSecret::decode_text(bad_hex_64).is_err());
    assert!(MasterSecret::decode_text("dG9vLXNob3J0").is_err());
    assert!(MasterSecret::decode_text("%%%not_valid_base64%%%").is_err());

    let corrupt_file = dir.join("corrupt17.key");
    assert!(fs::write(&corrupt_file, [0xFF_u8; 17]).is_ok());
    assert!(MasterSecret::load_or_create(&corrupt_file).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_validation_rejects_every_out_of_bounds_or_malformed_setting() {
    let negative_toml_cases = [
        r#"[server]
           bind = "not-an-ip:8080""#,
        r#"[server]
           target = "ftp://127.0.0.1:21""#,
        r#"[tls]
           cert_file = "/tmp/cert.pem""#,
        r#"[admin]
           auth_token = "short""#,
        r#"[security]
           cookie_name = "bad;cookie""#,
        r#"[security]
           cookie_name = """#,
        r"[security]
           cookie_ttl_secs = 15",
        r"[security]
           spa_grace_secs = 7200",
        r"[security]
           verify_rate_limit_per_min = 10001",
        r"[bots]
           social_preview_rpm = 0",
        r"[bots]
           ai_coding_rpm = 0",
        r#"[[routes]]
           pattern = "api/v1/*"
           level = "silent""#,
        r"[security]
           unknown_typo_field = true",
        r"[geoip]
           escalate_asns = [64512]",
        r"[geoip]
           deny_asns = [0]",
        r#"[[bots.remote_feeds]]
           name = "mitm-feed"
           url = "http://openai.com/searchbot.json""#,
        r#"[[bots.remote_feeds]]
           name = "ssrf-imds"
           url = "https://169.254.169.254/latest/meta-data""#,
        r"[bots]
           feed_refresh_secs = 30",
        r#"[security]
           cookie_domain = "com""#,
        r#"[security]
           cookie_domain = "localhost""#,
        r#"[security]
           cookie_domain = "127.0.0.1""#,
        r#"[security]
           cookie_domain = "..example.com""#,
        r#"[security]
           cookie_domain = """#,
        r#"[server]
           target = "unix://localhost:3000""#,
        r#"[server]
           target_host = "admin@internal.example.com""#,
        r#"[server]
           target_host = "internal.example.com/v1""#,
        r#"[server]
           target_sni = "127.0.0.1""#,
        r#"[server]
           target_sni = "internal.example.com:443""#,
        r#"[server]
           target_ca_cert_file = "/nonexistent/silkgate-missing-ca.pem""#,
        r#"[challenge]
           contact_email = "security-at-example.com""#,
        r#"[challenge]
           contact_email = "sec<script>@example.com""#,
        r#"[challenge]
           legal_url = "javascript:alert(1)""#,
        r#"[challenge]
           legal_url = "//evil.example.com/impressum""#,
        r#"[challenge]
           legal_label = """#,
        r#"[security]
           deny_ips = ["0.0.0.0/0"]"#,
        r#"[security]
           deny_ips = ["127.0.0.1"]"#,
        r#"[security]
           deny_ips = ["::1/128"]"#,
        r#"[security]
           allow_ips = ["not-an-ip"]"#,
        r#"[security]
           protection_mode = "unknown""#,
        r#"[server]
           target_sni = "   ""#,
        r#"[server]
           target_sni = "10.0.0.12""#,
        r#"[server]
           target_ca_cert_file = """#,
        r#"[security]
           deny_ips = ["2000::/3"]"#,
        r#"[[bots.remote_feeds]]
           name = ""
           url = "https://openai.com/searchbot.json"
           identity = "oai_searchbot""#,
        r#"[[routes]]
           pattern = "/api/*"
           level = "silent"
           session_rpm = 0"#,
        r#"[[routes]]
           pattern = "/api/webhook/*"
           level = "exempt"
           session_rpm = 60"#,
        r#"[[routes]]
           pattern = "/api/webhook/*"
           level = "exempt"
           require_dynamic_sig = true"#,
    ];

    for (index, bad_toml) in negative_toml_cases.iter().enumerate() {
        let result = SilkGateConfig::from_toml_str(bad_toml);
        assert!(
            result.is_err(),
            "negative config case #{index} unexpectedly succeeded: {bad_toml}"
        );
    }

    let temp_dir = unique_temp_dir("ca-pem-neg");
    assert!(fs::create_dir_all(&temp_dir).is_ok());
    let empty_pem = temp_dir.join("empty.pem");
    let corrupt_pem = temp_dir.join("corrupt.pem");
    assert!(fs::write(&empty_pem, b"# comment only, zero certs\n").is_ok());
    assert!(
        fs::write(
            &corrupt_pem,
            b"-----BEGIN CERTIFICATE-----\n%%%NOT_BASE64%%%\n-----END CERTIFICATE-----\n"
        )
        .is_ok()
    );

    let mut empty_ca_config = SilkGateConfig::default_local();
    empty_ca_config.server.target_ca_cert_file = Some(empty_pem);
    assert!(empty_ca_config.validate().is_err());

    let mut corrupt_ca_config = SilkGateConfig::default_local();
    corrupt_ca_config.server.target_ca_cert_file = Some(corrupt_pem);
    assert!(corrupt_ca_config.validate().is_err());

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn toml_edit_asn_rule_upsert_preserves_comments_and_rejects_private_asn() {
    let dir = unique_temp_dir("geoip-toml");
    assert!(fs::create_dir_all(&dir).is_ok());
    let path = dir.join("silkgate.toml");
    let commented = "\
# Operator header comment must survive
[geoip]
escalate_datacenter_asn = true
";
    assert!(fs::write(&path, commented).is_ok());

    let Ok(store) = ConfigStore::from_file(path.clone()) else {
        return;
    };
    assert!(store.upsert_asn_rule(64_512, AsnRuleMode::Deny).is_err());

    let updated = store.upsert_asn_rule(24_940, AsnRuleMode::Deny);
    assert!(updated.is_ok());
    assert_eq!(store.load().geoip.deny_asns, vec![24_940]);

    let switched = store.upsert_asn_rule(24_940, AsnRuleMode::Escalate);
    assert!(switched.is_ok());
    assert_eq!(store.load().geoip.deny_asns, Vec::<u32>::new());
    assert_eq!(store.load().geoip.escalate_asns, vec![24_940]);

    let disk_text = fs::read_to_string(&path).unwrap_or_default();
    assert!(disk_text.contains("# Operator header comment must survive"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn toml_edit_ip_rules_observe_mode_and_identity_headers_hot_reload_cleanly() {
    let Ok(store) = ConfigStore::in_memory(SilkGateConfig::default_local()) else {
        return;
    };
    let patched = store.apply_admin_patch(&AdminConfigPatch {
        protection_mode: Some(ProtectionMode::Observe),
        expose_identity_headers: Some(true),
        allow_ips: Some(vec![String::from("203.0.113.10")]),
        ..AdminConfigPatch::default()
    });
    assert!(patched.is_ok());
    assert_eq!(
        store.load().security.protection_mode,
        ProtectionMode::Observe
    );
    assert!(store.load().server.expose_identity_headers);
    assert!(
        store.load().security.is_allowed_ip(
            "203.0.113.10"
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        )
    );
    assert!(store.upsert_ip_rule("127.0.0.1", IpRuleMode::Deny).is_err());
    assert!(
        store
            .upsert_ip_rule("198.51.100.42", IpRuleMode::Deny)
            .is_ok()
    );
    assert!(
        store.load().security.is_denied_ip(
            "198.51.100.42"
                .parse()
                .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        )
    );
}
