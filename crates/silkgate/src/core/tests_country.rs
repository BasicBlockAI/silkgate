//! Unit tests for ISO 3166-1 alpha-2 `CountryCode` validation, 3-tier `evaluate_geoip_policy`
//! precedence, fail-open unknown/pseudo-country handling, and per-country telemetry persistence.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use silkgate_proto::GateLevel;

use super::asn::{AsnTrafficOutcome, IpNetworkIdentity};
use super::country::{
    CountryCode, GeoIpDisposition, GeoIpPolicyInput, ISO_3166_ALPHA2, NonTargetCountryAction,
    evaluate_geoip_policy, is_private_or_local_ip,
};
use super::metrics::GatewayMetrics;
use super::metrics_persist::PersistedTelemetry;

fn cc(raw: &str) -> CountryCode {
    CountryCode::parse(raw).unwrap_or_else(|err| unreachable!("valid test ISO code `{raw}`: {err}"))
}

#[test]
fn iso_3166_alpha2_table_round_trips_all_250_codes_and_rejects_invalid_or_pseudo_codes() {
    assert_eq!(ISO_3166_ALPHA2.len(), 250);
    for pair in ISO_3166_ALPHA2 {
        let upper = std::str::from_utf8(pair).unwrap_or("");
        let lower = upper.to_ascii_lowercase();
        let padded = format!("  {lower} \t");
        let parsed_upper = CountryCode::parse(upper);
        let parsed_padded = CountryCode::parse(&padded);
        assert_eq!(
            parsed_upper.as_ref().map(ToString::to_string),
            Ok(upper.to_owned())
        );
        assert_eq!(parsed_upper, parsed_padded);
        assert_eq!(CountryCode::from_normalized_ascii(upper), parsed_upper.ok());
    }

    let uk_err = CountryCode::parse("uk").err().unwrap_or_default();
    assert!(
        uk_err.contains("use `GB` for United Kingdom"),
        "expected helpful GB hint for UK, got: {uk_err}"
    );

    for bad in [
        "", "C", "CHN", "USA", "12", "C$", "ZZ", "zz", "XX", "xx", "AA", "QZ",
    ] {
        assert!(
            CountryCode::parse(bad).is_err(),
            "expected `{bad}` to be rejected as an invalid or pseudo ISO code"
        );
        assert_eq!(CountryCode::from_normalized_ascii(bad), None);
    }
}

#[test]
fn ip_network_identity_normalizes_valid_iso_codes_and_filters_pseudo_codes_to_unknown() {
    let valid_cn = IpNetworkIdentity::from_raw(Some(4_134), Some("Chinanet"), Some(" cn "));
    assert_eq!(valid_cn.country_code, "CN");
    assert!(!valid_cn.is_datacenter);

    let valid_xk = IpNetworkIdentity::from_raw(None, None, Some("xk"));
    assert_eq!(valid_xk.country_code, "XK");

    let valid_uk_alias = IpNetworkIdentity::from_raw(None, None, Some(" uk "));
    assert_eq!(valid_uk_alias.country_code, "GB");

    for pseudo in ["ZZ", "XX", "EU", "AP", "A1", "O1", "UNKNOWN", "---", ""] {
        let filtered = IpNetworkIdentity::from_raw(Some(24_940), Some("Hetzner"), Some(pseudo));
        assert_eq!(
            filtered.country_code, "",
            "expected `{pseudo}` from custom .mmdb to normalize to empty unknown country"
        );
        assert!(filtered.is_datacenter);
    }
}

#[test]
fn evaluate_geoip_policy_enforces_three_tier_precedence_and_fails_open_on_unknown_country() {
    let target = [cc("CN"), cc("HK")];
    let escalate_countries = [cc("SG")];
    let deny_countries = [cc("DE")];
    let escalate_asns = [14_061_u32];
    let deny_asns = [24_940_u32];

    let cn_isp = IpNetworkIdentity::from_raw(Some(4_134), Some("Chinanet"), Some("CN"));
    let cn_cloud = IpNetworkIdentity::from_raw(Some(45_102), Some("Alibaba Cloud"), Some("CN"));
    let cn_denied_asn = IpNetworkIdentity::from_raw(Some(24_940), Some("Hetzner"), Some("CN"));
    let sg_isp = IpNetworkIdentity::from_raw(Some(3_758), Some("SingNet"), Some("SG"));
    let us_isp = IpNetworkIdentity::from_raw(Some(7_922), Some("Comcast"), Some("US"));
    let de_isp = IpNetworkIdentity::from_raw(Some(3_320), Some("Deutsche Telekom"), Some("DE"));
    let unknown_lan = IpNetworkIdentity::from_raw(None, None, None);
    let unknown_cloud = IpNetworkIdentity::from_raw(Some(14_061), Some("DigitalOcean"), Some("ZZ"));

    let eval_with_public_ctx = |route_level: GateLevel,
                                identity: &IpNetworkIdentity,
                                non_target_action: NonTargetCountryAction,
                                unattributed_public_client: bool| {
        evaluate_geoip_policy(GeoIpPolicyInput {
            route_level,
            identity,
            escalate_datacenter_asn: true,
            escalate_asns: &escalate_asns,
            deny_asns: &deny_asns,
            target_countries: &target,
            non_target_action,
            escalate_countries: &escalate_countries,
            deny_countries: &deny_countries,
            unattributed_public_client,
        })
    };
    let eval = |route_level: GateLevel,
                identity: &IpNetworkIdentity,
                non_target_action: NonTargetCountryAction| {
        eval_with_public_ctx(route_level, identity, non_target_action, false)
    };

    // 1. Exempt routes always PassThrough regardless of ASN/country blocks:
    assert_eq!(
        eval(
            GateLevel::Exempt,
            &cn_denied_asn,
            NonTargetCountryAction::Deny
        ),
        GeoIpDisposition::PassThrough
    );
    assert_eq!(
        eval(GateLevel::Exempt, &de_isp, NonTargetCountryAction::Deny),
        GeoIpDisposition::PassThrough
    );

    // 2. `deny_asns` outranks `target_countries`:
    assert_eq!(
        eval(
            GateLevel::Silent,
            &cn_denied_asn,
            NonTargetCountryAction::Escalate
        ),
        GeoIpDisposition::DenyByAsn
    );

    // 3. `deny_countries` blocks on both `Silent` and `Checkbox` routes:
    for level in [GateLevel::Silent, GateLevel::Checkbox] {
        let verdict = eval(level, &de_isp, NonTargetCountryAction::None);
        assert_eq!(
            verdict,
            GeoIpDisposition::DenyByCountry {
                is_non_target: false
            }
        );
        assert!(verdict.is_deny());
    }

    // 4. `escalate_countries` (`SG`) overrides `non_target_action = Deny` on BOTH `Silent` and `Checkbox` routes:
    let sg_silent = eval(GateLevel::Silent, &sg_isp, NonTargetCountryAction::Deny);
    assert_eq!(
        sg_silent,
        GeoIpDisposition::EscalateByCountry {
            is_non_target: false
        }
    );
    assert!(sg_silent.is_escalate());
    assert!(sg_silent.requires_country_checkbox());
    assert_eq!(
        eval(GateLevel::Checkbox, &sg_isp, NonTargetCountryAction::Deny),
        GeoIpDisposition::PassThrough
    );

    // 5. `target_countries` (`CN`) passes residential traffic and still respects datacenter ASN step-up:
    assert_eq!(
        eval(GateLevel::Silent, &cn_isp, NonTargetCountryAction::Deny),
        GeoIpDisposition::PassThrough
    );
    let cn_cloud_verdict = eval(
        GateLevel::Silent,
        &cn_cloud,
        NonTargetCountryAction::Escalate,
    );
    assert_eq!(
        cn_cloud_verdict,
        GeoIpDisposition::EscalateByAsnOrDatacenter
    );
    assert!(cn_cloud_verdict.is_escalate());
    assert!(!cn_cloud_verdict.requires_country_checkbox());

    // 6. Non-target country (`US`) follows `non_target_action` (`Escalate` vs `Deny` vs `None`):
    assert_eq!(
        eval(GateLevel::Silent, &us_isp, NonTargetCountryAction::None),
        GeoIpDisposition::PassThrough
    );
    assert_eq!(
        eval(GateLevel::Silent, &us_isp, NonTargetCountryAction::Escalate),
        GeoIpDisposition::EscalateByCountry {
            is_non_target: true
        }
    );
    assert_eq!(
        eval(
            GateLevel::Checkbox,
            &us_isp,
            NonTargetCountryAction::Escalate
        ),
        GeoIpDisposition::PassThrough
    );
    for level in [GateLevel::Silent, GateLevel::Checkbox] {
        assert_eq!(
            eval(level, &us_isp, NonTargetCountryAction::Deny),
            GeoIpDisposition::DenyByCountry {
                is_non_target: true
            }
        );
    }

    // 7. Unknown / private / `"ZZ"` countries fail open when DB is unloaded or client IP is private/LAN/CGNAT:
    assert_eq!(
        eval(
            GateLevel::Silent,
            &unknown_lan,
            NonTargetCountryAction::Deny
        ),
        GeoIpDisposition::PassThrough
    );
    assert_eq!(
        eval(
            GateLevel::Silent,
            &unknown_cloud,
            NonTargetCountryAction::Deny
        ),
        GeoIpDisposition::EscalateByAsnOrDatacenter
    );
}

#[test]
fn unattributed_public_ips_step_up_only_under_active_regional_whitelist() {
    let target = [cc("CN"), cc("HK")];
    let unknown = IpNetworkIdentity::from_raw(None, None, None);

    for action in [
        NonTargetCountryAction::Escalate,
        NonTargetCountryAction::Deny,
    ] {
        assert_eq!(
            evaluate_geoip_policy(GeoIpPolicyInput {
                route_level: GateLevel::Silent,
                identity: &unknown,
                escalate_datacenter_asn: true,
                escalate_asns: &[],
                deny_asns: &[],
                target_countries: &target,
                non_target_action: action,
                escalate_countries: &[],
                deny_countries: &[],
                unattributed_public_client: true,
            }),
            GeoIpDisposition::EscalateByCountry {
                is_non_target: true
            }
        );
        assert_eq!(
            evaluate_geoip_policy(GeoIpPolicyInput {
                route_level: GateLevel::Checkbox,
                identity: &unknown,
                escalate_datacenter_asn: true,
                escalate_asns: &[],
                deny_asns: &[],
                target_countries: &target,
                non_target_action: action,
                escalate_countries: &[],
                deny_countries: &[],
                unattributed_public_client: true,
            }),
            GeoIpDisposition::PassThrough
        );
    }

    // Blacklist-only mode (`non_target_action = None`) still fails open on unmapped public IPs:
    assert_eq!(
        evaluate_geoip_policy(GeoIpPolicyInput {
            route_level: GateLevel::Silent,
            identity: &unknown,
            escalate_datacenter_asn: true,
            escalate_asns: &[],
            deny_asns: &[],
            target_countries: &target,
            non_target_action: NonTargetCountryAction::None,
            escalate_countries: &[cc("SG")],
            deny_countries: &[cc("DE")],
            unattributed_public_client: true,
        }),
        GeoIpDisposition::PassThrough
    );

    for local_ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
        IpAddr::V4(Ipv4Addr::new(172, 17, 0, 3)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 12, 34)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv4Addr::new(192, 168, 0, 1).to_ipv6_mapped()),
    ] {
        assert!(
            is_private_or_local_ip(local_ip),
            "expected {local_ip} to be classified as private/local"
        );
    }
    for public_ip in [
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        IpAddr::V4(Ipv4Addr::new(100, 128, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(45, 1, 1, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2409, 0x8a00, 0x1001, 1, 0, 0, 0, 1)),
    ] {
        assert!(
            !is_private_or_local_ip(public_ip),
            "expected {public_ip} to be classified as public routable"
        );
    }
}

#[test]
fn gateway_metrics_tracks_persists_and_exports_per_country_telemetry() {
    let cn = IpNetworkIdentity::from_raw(Some(4_134), Some("Chinanet"), Some("CN"));
    let us = IpNetworkIdentity::from_raw(None, None, Some("US"));
    let de = IpNetworkIdentity::from_raw(Some(24_940), Some("Hetzner"), Some("DE"));
    let unknown = IpNetworkIdentity::from_raw(None, None, Some("ZZ"));

    let metrics = GatewayMetrics::new();
    metrics.record_asn_traffic(&cn, AsnTrafficOutcome::Allowed);
    metrics.record_asn_traffic(&cn, AsnTrafficOutcome::Allowed);
    metrics.record_asn_traffic(&us, AsnTrafficOutcome::Challenged);
    metrics.record_asn_traffic(&de, AsnTrafficOutcome::Denied);
    metrics.record_asn_traffic(&de, AsnTrafficOutcome::Denied);
    metrics.record_asn_traffic(&de, AsnTrafficOutcome::Challenged);
    // Invalid or empty country codes are ignored cleanly:
    metrics.record_asn_traffic(&unknown, AsnTrafficOutcome::Denied);
    metrics.inc_country_escalation();
    metrics.inc_country_escalation();

    let snap = metrics.snapshot();
    assert_eq!(snap.country_escalations_total, 2);
    assert_eq!(snap.top_countries.len(), 3);
    // `top_countries` orders threat-active countries (`challenged + denied`) ahead of pure-passed countries:
    assert_eq!(
        snap.top_countries.first().map(|item| (
            item.country.as_str(),
            item.allowed,
            item.challenged,
            item.denied
        )),
        Some(("DE", 0, 1, 2))
    );
    assert_eq!(
        snap.top_countries.get(1).map(|item| (
            item.country.as_str(),
            item.allowed,
            item.challenged,
            item.denied
        )),
        Some(("US", 0, 1, 0))
    );
    assert_eq!(
        snap.top_countries.get(2).map(|item| (
            item.country.as_str(),
            item.allowed,
            item.challenged,
            item.denied
        )),
        Some(("CN", 2, 0, 0))
    );

    let prom = metrics.render_prometheus();
    assert!(
        prom.contains("silkgate_country_escalations_total 2"),
        "expected Prometheus export to contain silkgate_country_escalations_total, got:\n{prom}"
    );

    // Pure serde round-trip persistence (`telemetry.json` wire schema):
    let exported = metrics.export_persisted();
    let json = serde_json::to_string(&exported).unwrap_or_default();
    let decoded: PersistedTelemetry = serde_json::from_str(&json)
        .unwrap_or_else(|err| unreachable!("valid PersistedTelemetry JSON: {err}"));
    let restored = GatewayMetrics::new();
    restored.restore_persisted(decoded);
    let restored_snap = restored.snapshot();
    assert_eq!(restored_snap.country_escalations_total, 2);
    assert_eq!(restored_snap.top_countries, snap.top_countries);

    // Reset clears both country counters and table:
    let reset_snap = restored.reset_cumulative();
    assert_eq!(reset_snap.country_escalations_total, 0);
    assert_eq!(reset_snap.top_countries, Vec::new());
}
