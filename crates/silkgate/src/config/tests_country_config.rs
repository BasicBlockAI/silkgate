//! Unit tests for `[geoip]` ISO country configuration validation, comment-preserving TOML patching,
//! and 1-click [`ConfigStore::upsert_country_rule`] mutations.

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use super::{AdminConfigPatch, ConfigStore, CountryRuleMode, GeoIpPolicyPatch, SilkGateConfig};
use crate::core::country::{CountryCode, NonTargetCountryAction};

type TestResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;

fn cc(raw: &str) -> CountryCode {
    CountryCode::parse(raw).unwrap_or_else(|err| unreachable!("valid test ISO code `{raw}`: {err}"))
}

#[test]
fn toml_parses_normalizes_and_validates_geoip_country_lists() -> TestResult {
    let valid_toml = r#"
[server]
bind = "127.0.0.1:8080"
target = "http://127.0.0.1:3000"

[geoip]
target_countries = [" hk ", "cn", "CN", "tw"]
non_target_action = "escalate"
escalate_countries = ["sg"]
deny_countries = ["de", "ru"]
"#;
    let parsed = SilkGateConfig::from_toml_str(valid_toml)?;
    assert_eq!(
        parsed.geoip.target_countries,
        vec![cc("CN"), cc("HK"), cc("TW")]
    );
    assert_eq!(
        parsed.geoip.non_target_action,
        NonTargetCountryAction::Escalate
    );
    assert_eq!(parsed.geoip.escalate_countries, vec![cc("SG")]);
    assert_eq!(parsed.geoip.deny_countries, vec![cc("DE"), cc("RU")]);
    assert!(parsed.geoip.has_country_deny_policy());

    // Empty `target_countries` with active `non_target_action` MUST fail validation:
    for action in ["escalate", "deny"] {
        let missing_targets = format!(
            "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\n[geoip]\nnon_target_action = \"{action}\"\n"
        );
        let err = SilkGateConfig::from_toml_str(&missing_targets)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.contains("geoip.target_countries"),
            "expected empty target_countries error for action={action}, got: {err}"
        );
    }

    // Overlapping country lists MUST fail validation across all 3 pairs:
    for overlap_snippet in [
        "target_countries = [\"CN\"]\nnon_target_action = \"escalate\"\nescalate_countries = [\"CN\"]",
        "target_countries = [\"CN\"]\nnon_target_action = \"escalate\"\ndeny_countries = [\"CN\"]",
        "escalate_countries = [\"US\"]\ndeny_countries = [\"US\"]",
    ] {
        let bad_toml = format!(
            "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\n[geoip]\n{overlap_snippet}\n"
        );
        let err = SilkGateConfig::from_toml_str(&bad_toml)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.contains("cannot appear in both"),
            "expected overlap error for `{overlap_snippet}`, got: {err}"
        );
    }

    // Invalid `"UK"` and `"ZZ"` codes fail cleanly at TOML deserialization:
    for bad_code in ["UK", "ZZ"] {
        let bad_toml = format!(
            "[server]\nbind = \"127.0.0.1:8080\"\ntarget = \"http://127.0.0.1:3000\"\n[geoip]\ndeny_countries = [\"{bad_code}\"]\n"
        );
        assert!(SilkGateConfig::from_toml_str(&bad_toml).is_err());
    }

    Ok(())
}

#[test]
fn config_store_upsert_country_rule_preserves_comments_and_prevents_sole_target_lockout()
-> TestResult {
    let dir = std::env::temp_dir().join(format!(
        "sg-country-store-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        "\
# Keep operator header comment intact
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[geoip]
# Keep geoip section comment intact
escalate_datacenter_asn = true
escalate_asns = [14061]
",
    )?;

    let store = ConfigStore::from_file(cfg_path.clone())?;

    // 1. Apply regional step-up via `AdminConfigPatch`:
    store.apply_admin_patch(&AdminConfigPatch {
        geoip: Some(GeoIpPolicyPatch {
            escalate_datacenter_asn: true,
            escalate_asns: vec![14_061],
            deny_asns: Vec::new(),
            target_countries: Some(vec![cc("CN"), cc("HK")]),
            non_target_action: Some(NonTargetCountryAction::Escalate),
            escalate_countries: Some(Vec::new()),
            deny_countries: Some(vec![cc("DE")]),
        }),
        ..AdminConfigPatch::default()
    })?;

    // 2. 1-click `Target` on `DE` moves `DE` out of `deny_countries` into `target_countries`:
    let after_target_de = store.upsert_country_rule("de", CountryRuleMode::Target)?;
    assert_eq!(
        after_target_de.geoip.target_countries,
        vec![cc("CN"), cc("DE"), cc("HK")]
    );
    assert_eq!(after_target_de.geoip.deny_countries, Vec::new());

    // 3. 1-click `Escalate` on `DE` and `Clear` on `HK` leaves `CN` as the sole target country:
    store.upsert_country_rule("DE", CountryRuleMode::Escalate)?;
    let after_clear_hk = store.upsert_country_rule("HK", CountryRuleMode::Clear)?;
    assert_eq!(after_clear_hk.geoip.target_countries, vec![cc("CN")]);
    assert_eq!(after_clear_hk.geoip.escalate_countries, vec![cc("DE")]);

    // 4. Attempting to remove or move the SOLE target country (`CN`) while `non_target_action = Escalate`
    //    MUST fail cleanly and leave the store untouched:
    for forbidden_mode in [
        CountryRuleMode::Clear,
        CountryRuleMode::Escalate,
        CountryRuleMode::Deny,
    ] {
        let err = store
            .upsert_country_rule("CN", forbidden_mode)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.contains("only country in `geoip.target_countries`"),
            "expected sole-target protection for mode={forbidden_mode:?}, got: {err}"
        );
    }
    assert_eq!(store.load().geoip.target_countries, vec![cc("CN")]);

    // 5. Invalid country code (`UK`) fails with helpful message:
    assert!(
        store
            .upsert_country_rule("UK", CountryRuleMode::Deny)
            .is_err()
    );

    // 6. Manual comments and unrelated ASN fields remain preserved on disk:
    let disk_toml = fs::read_to_string(&cfg_path)?;
    assert!(disk_toml.contains("# Keep operator header comment intact"));
    assert!(disk_toml.contains("# Keep geoip section comment intact"));
    assert!(disk_toml.contains("14061"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
