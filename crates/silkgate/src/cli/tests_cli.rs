//! Unit tests for CLI subcommands (`admin`, `check`, `init`, `top`, `bots`, `geoip`, `healthcheck`, `version`, `help`).

use std::fs;
use std::io::{Error as IoError, ErrorKind};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use zeroize::Zeroizing;

use super::admin::{admin_usage_text, print_first_boot_admin_banner, render_admin_report};
use super::init::render_init_snippet;
use super::top::{
    build_admin_get_request, build_top_http_client, format_top_frame, is_loopback_admin_url,
};
use super::{format_check_summary, format_socket_bind_error, run_cli};
use crate::admin::credentials::AdminBootstrapReport;
use crate::config::SilkGateConfig;
use crate::core::gearbox::GearboxGear;
use crate::core::metrics::{GatewayMetrics, InterceptRecord};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-cli-cov-{label}-{}-{nanos}", std::process::id()))
}

fn vec_strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}

#[test]
fn admin_banner_and_check_summary_and_bind_hints_format_every_topology_cleanly() {
    let mut config = SilkGateConfig::default_local();
    let report_with_pw = AdminBootstrapReport {
        entry_path: String::from("/k9m2p4x8q1w5n3r64t"),
        username: String::from("sgadmin"),
        credentials_file: PathBuf::from("./data/admin.cred"),
        one_time_password: Some(Zeroizing::new(String::from("OneTimeSecretPass123"))),
    };

    // 1. Default loopback HTTP with one-time password:
    let loopback_banner = render_admin_report(&config, "http", &report_with_pw, "Init");
    assert!(loopback_banner.contains("http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/"));
    assert!(loopback_banner.contains("OneTimeSecretPass123"));
    print_first_boot_admin_banner(&config, "http", &report_with_pw);

    // 2. Public wildcard `0.0.0.0:443` HTTPS & `0.0.0.0:80` HTTP & `[::]:8443` HTTPS without plaintext password:
    let report_hashed = AdminBootstrapReport {
        one_time_password: None,
        ..report_with_pw
    };
    config.server.bind = String::from("0.0.0.0:443");
    let tls_domain_banner = render_admin_report(&config, "https", &report_hashed, "Info");
    assert!(tls_domain_banner.contains("https://<your-domain>/k9m2p4x8q1w5n3r64t/"));
    assert!(tls_domain_banner.contains("Change password"));

    config.server.bind = String::from("0.0.0.0:80");
    let cleartext_domain_banner = render_admin_report(&config, "http", &report_hashed, "Info");
    assert!(cleartext_domain_banner.contains("http://<your-domain>/k9m2p4x8q1w5n3r64t/"));

    config.server.bind = String::from("[::]:8443");
    let custom_port_banner = render_admin_report(&config, "https", &report_hashed, "Info");
    assert!(custom_port_banner.contains("https://<your-server-ip>:8443/k9m2p4x8q1w5n3r64t/"));

    // 3. `[admin] enabled = false` banner branch:
    config.admin.enabled = false;
    let unexposed_banner = render_admin_report(&config, "http", &report_hashed, "Info");
    assert!(unexposed_banner.contains("enabled = false"));
    assert!(admin_usage_text().contains("reset-password"));

    // 4. `format_check_summary` & `format_socket_bind_error`:
    let check_line = format_check_summary(std::path::Path::new("silkgate.toml"), &config);
    assert!(check_line.contains("configuration OK"));
    assert!(check_line.contains("admin_subpath=disabled"));

    let in_use = format_socket_bind_error(
        "proxy",
        "0.0.0.0:8080",
        &IoError::new(ErrorKind::AddrInUse, "address in use"),
    );
    assert!(in_use.contains("already using this address/port"));

    let perm_denied = format_socket_bind_error(
        "proxy",
        "0.0.0.0:80",
        &IoError::new(ErrorKind::PermissionDenied, "permission denied"),
    );
    assert!(perm_denied.contains("CAP_NET_BIND_SERVICE"));

    let other_err = format_socket_bind_error(
        "proxy",
        "127.0.0.1:8080",
        &IoError::other("other socket failure"),
    );
    assert!(other_err.contains("failed to bind proxy listener"));
}

#[test]
fn top_frame_formatter_and_request_builder_cover_all_gearbox_and_asn_badges() {
    let req_with_token = build_admin_get_request(
        "http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t/api/metrics",
        Some("sg_secret_token_minimum_24_chars"),
    );
    assert!(req_with_token.is_ok());
    if let Ok(req) = req_with_token {
        assert!(req.headers().contains_key(http::header::AUTHORIZATION));
    }
    assert!(build_admin_get_request("http://[::bad-uri", None).is_err());

    let metrics = GatewayMetrics::new();
    let mut snapshot = metrics.snapshot();
    let sample_records = vec![
        InterceptRecord {
            id: 1,
            timestamp_unix: 100,
            client_ip: String::from("198.51.100.1"),
            asn: None,
            as_org: String::new(),
            country: String::new(),
            is_datacenter: false,
            host: String::new(),
            method: String::from("GET"),
            path: String::from("/a"),
            user_agent: String::new(),
            category: String::from("visitor"),
            reason: String::from("missing_cookie"),
            action: String::from("challenge_silent"),
            verify_detail: None,
            challenge_nonce: None,
        },
        InterceptRecord {
            id: 2,
            asn: Some(24940),
            country: String::new(),
            ..InterceptRecord {
                id: 2,
                timestamp_unix: 101,
                client_ip: String::from("198.51.100.2"),
                asn: Some(24940),
                as_org: String::new(),
                country: String::new(),
                is_datacenter: true,
                host: String::from("chat.example.com"),
                method: String::from("GET"),
                path: String::from("/b"),
                user_agent: String::new(),
                category: String::from("visitor"),
                reason: String::from("datacenter_asn_escalated"),
                action: String::from("challenge_checkbox"),
                verify_detail: None,
                challenge_nonce: None,
            }
        },
        InterceptRecord {
            id: 3,
            timestamp_unix: 102,
            client_ip: String::from("198.51.100.3"),
            asn: Some(13335),
            as_org: String::new(),
            country: String::from("US"),
            is_datacenter: false,
            host: String::new(),
            method: String::from("POST"),
            path: String::from("/c"),
            user_agent: String::new(),
            category: String::from("ai_training"),
            reason: String::from("bot_category_policy"),
            action: String::from("deny_403"),
            verify_detail: None,
            challenge_nonce: None,
        },
        InterceptRecord {
            id: 4,
            timestamp_unix: 103,
            client_ip: String::from("198.51.100.4"),
            asn: None,
            as_org: String::new(),
            country: String::from("DE"),
            is_datacenter: false,
            host: String::new(),
            method: String::from("GET"),
            path: String::from("/d"),
            user_agent: String::new(),
            category: String::from("visitor"),
            reason: String::from("missing_cookie"),
            action: String::from("api_403_json"),
            verify_detail: None,
            challenge_nonce: None,
        },
    ];

    let off_frame = format_top_frame(
        "http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t",
        &snapshot,
        &sample_records,
    );
    assert!(off_frame.contains("Gearbox: OFF"));
    assert!(off_frame.contains("US/AS13335"));
    assert!(off_frame.contains("AS24940"));

    snapshot.gearbox.enabled = true;
    snapshot.gearbox.active_gear = GearboxGear::Normal;
    let normal_frame = format_top_frame("http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t", &snapshot, &[]);
    assert!(normal_frame.contains("D1 Normal"));

    snapshot.gearbox.active_gear = GearboxGear::Escalated;
    snapshot.gearbox.origin_stress_pct = 145;
    let esc_frame = format_top_frame("http://127.0.0.1:8080/k9m2p4x8q1w5n3r64t", &snapshot, &[]);
    assert!(esc_frame.contains("D2 ESCALATED (145%)"));
}

#[tokio::test]
async fn run_cli_dispatches_version_help_init_check_bots_geoip_and_healthcheck() {
    let dir = unique_temp_dir("dispatch-general");
    let _ = fs::create_dir_all(&dir);
    let toml_path = dir.join("silkgate.toml");
    let cred_path = dir.join("admin.cred");
    let cache_path = dir.join("feeds.json");
    let toml_content = format!(
        "\
[server]
bind = \"127.0.0.1:49991\"
target = \"http://127.0.0.1:49992\"

[admin]
credentials_file = \"{}\"

[bots]
auto_sync_official_feeds = false
feeds_cache_file = \"{}\"
",
        cred_path.display(),
        cache_path.display()
    );
    assert!(fs::write(&toml_path, toml_content).is_ok());
    let cfg_str = toml_path.display().to_string();

    assert_eq!(run_cli(&vec_strings(&["version"])).await, ExitCode::SUCCESS);
    assert_eq!(
        run_cli(&vec_strings(&["--version"])).await,
        ExitCode::SUCCESS
    );
    assert_eq!(run_cli(&vec_strings(&["--help"])).await, ExitCode::SUCCESS);
    assert_eq!(
        run_cli(&vec_strings(&["no-such-cmd"])).await,
        ExitCode::FAILURE
    );
    // Unknown or misspelled flags MUST fail immediately via `clap` rather than silently falling back:
    assert_eq!(
        run_cli(&vec_strings(&["serve", "--confg", &cfg_str])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&["--confg", &cfg_str])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&["check", "--unknown-flag"])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&["nginx", "weave", "--confg", &cfg_str])).await,
        ExitCode::FAILURE
    );

    for flag in ["--nginx", "--caddy", "--traefik"] {
        assert_eq!(
            run_cli(&vec_strings(&["init", flag])).await,
            ExitCode::SUCCESS
        );
    }
    assert_eq!(
        run_cli(&vec_strings(&["init", "--apache"])).await,
        ExitCode::FAILURE
    );

    assert_eq!(
        run_cli(&vec_strings(&["check", "--config", &cfg_str])).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&vec_strings(&["check", "-c", "/nonexistent/sg.toml"])).await,
        ExitCode::FAILURE
    );

    assert_eq!(
        run_cli(&vec_strings(&["bots", "bad"])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&["bots", "sync", "--config", &cfg_str])).await,
        ExitCode::SUCCESS
    );

    assert_eq!(
        run_cli(&vec_strings(&["geoip", "bad"])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "geoip",
            "update",
            "--config",
            &cfg_str,
            "--base-url",
            "http://127.0.0.1:1"
        ]))
        .await,
        ExitCode::FAILURE
    );

    assert_eq!(
        run_cli(&vec_strings(&["healthcheck", "--config", &cfg_str])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "healthcheck",
            "--config",
            "/nonexistent/missing.toml"
        ]))
        .await,
        ExitCode::FAILURE
    );

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn run_cli_dispatches_admin_subcommands_and_corrupt_credential_errors() {
    let dir = unique_temp_dir("dispatch-admin");
    let _ = fs::create_dir_all(&dir);
    let toml_path = dir.join("silkgate.toml");
    let cred_path = dir.join("admin.cred");
    let toml_content = format!(
        "\
[server]
bind = \"127.0.0.1:49993\"
target = \"http://127.0.0.1:49994\"

[admin]
credentials_file = \"{}\"
",
        cred_path.display()
    );
    assert!(fs::write(&toml_path, toml_content).is_ok());
    let cfg_str = toml_path.display().to_string();

    assert_eq!(
        run_cli(&vec_strings(&["admin", "--help"])).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&vec_strings(&["admin", "info", "--config", &cfg_str])).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "admin",
            "reset-password",
            "--config",
            &cfg_str
        ]))
        .await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "admin",
            "reset-password",
            "--rotate-path",
            "--config",
            &cfg_str
        ]))
        .await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "admin",
            "rotate-path",
            "--config",
            &cfg_str
        ]))
        .await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_cli(&vec_strings(&["admin", "bogus", "--config", &cfg_str])).await,
        ExitCode::FAILURE
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "admin",
            "info",
            "--config",
            "/nonexistent/missing.toml"
        ]))
        .await,
        ExitCode::FAILURE
    );

    assert!(fs::write(&cred_path, b"{corrupt").is_ok());
    for failing_action in ["info", "reset-password", "rotate-path"] {
        assert_eq!(
            run_cli(&vec_strings(&[
                "admin",
                failing_action,
                "--config",
                &cfg_str
            ]))
            .await,
            ExitCode::FAILURE
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn run_cli_serve_reports_clean_failures_on_missing_config_bad_tls_and_occupied_ports() {
    assert_eq!(
        run_cli(&vec_strings(&[
            "serve",
            "--config",
            "/nonexistent/missing.toml"
        ]))
        .await,
        ExitCode::FAILURE
    );

    let dir = unique_temp_dir("serve-errors");
    let _ = fs::create_dir_all(&dir);

    // 1. Corrupt TLS cert/key fails `run_serve` startup cleanly:
    let bad_cert = dir.join("bad.crt");
    let bad_key = dir.join("bad.key");
    let _ = fs::write(&bad_cert, b"invalid-cert");
    let _ = fs::write(&bad_key, b"invalid-key");
    let bad_tls_cfg = dir.join("bad-tls.toml");
    let _ = fs::write(
        &bad_tls_cfg,
        format!(
            "[server]\nbind = \"127.0.0.1:0\"\ntarget = \"http://127.0.0.1:1\"\n[tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\n",
            bad_cert.display(),
            bad_key.display()
        ),
    );
    assert_eq!(
        run_cli(&vec_strings(&[
            "serve",
            "--config",
            &bad_tls_cfg.display().to_string()
        ]))
        .await,
        ExitCode::FAILURE
    );

    // 2. Occupied proxy bind address returns actionable `AddrInUse` failure:
    if let Ok(held_socket) = tokio::net::TcpListener::bind("127.0.0.1:0").await
        && let Ok(held_addr) = held_socket.local_addr()
    {
        let proxy_busy_cfg = dir.join("proxy-busy.toml");
        let _ = fs::write(
            &proxy_busy_cfg,
            format!("[server]\nbind = \"{held_addr}\"\ntarget = \"http://127.0.0.1:1\"\n"),
        );
        assert_eq!(
            run_cli(&vec_strings(&[
                "serve",
                "--config",
                &proxy_busy_cfg.display().to_string()
            ]))
            .await,
            ExitCode::FAILURE
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn top_enforces_strict_remote_tls_while_allowing_loopback_or_insecure_and_metrics_token()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::sync::Arc;
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    use crate::admin::credentials::AdminCredentialManager;
    use crate::config::{ConfigStore, MasterSecret};
    use crate::proxy::fcrdns::FcrDnsVerifier;
    use crate::proxy::handlers::ProxyRuntime;
    use crate::proxy::listener::{load_rustls_server_config, serve_tcp_listener};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    assert!(is_loopback_admin_url("https://127.0.0.1:8443/slug"));
    assert!(is_loopback_admin_url("https://[::1]:8443/slug"));
    assert!(is_loopback_admin_url("https://localhost:8443/slug"));
    assert!(!is_loopback_admin_url("https://example.com/slug"));
    assert!(!is_loopback_admin_url("https://198.51.100.10:8443/slug"));
    assert!(!is_loopback_admin_url("not a valid uri"));

    let certified = rcgen::generate_simple_self_signed(vec![
        String::from("localhost"),
        String::from("127.0.0.1"),
    ])?;
    let dir = unique_temp_dir("top-tls-verify");
    let _cleanup = TempDirGuard(dir.clone());
    fs::create_dir_all(&dir)?;
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    fs::write(&cert_path, certified.cert.pem())?;
    fs::write(&key_path, certified.signing_key.serialize_pem())?;

    let tls_server_cfg = load_rustls_server_config(&cert_path, &key_path)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let bound_addr = listener.local_addr()?;

    let cred_path = dir.join("admin.cred");
    let secret_path = dir.join("master.key");
    let cfg_path = dir.join("silkgate.toml");
    let metrics_tok = "sg_metrics_token_for_top_cli_2026";
    let toml_text = format!(
        "\
[server]
bind = \"{bound_addr}\"
target = \"http://127.0.0.1:1\"

[tls]
cert_file = \"{}\"
key_file = \"{}\"

[admin]
credentials_file = \"{}\"
metrics_token = \"{metrics_tok}\"

[security]
master_secret_file = \"{}\"
",
        cert_path.display(),
        key_path.display(),
        cred_path.display(),
        secret_path.display(),
    );
    fs::write(&cfg_path, toml_text)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let master = MasterSecret::load_or_create(&secret_path)?;
    let (creds, _rep) = AdminCredentialManager::load_or_create(&cred_path)?;
    let entry_path = creds.entry_path();
    let runtime = Arc::new(
        ProxyRuntime::new(
            store,
            master,
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(creds),
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, Some(tls_server_cfg), runtime, shutdown_rx).await;
    });

    // 1. Strict TLS client (`skip_tls_verify = false`, used for non-loopback `--admin https://...` without `--insecure`)
    //    MUST reject an untrusted self-signed certificate during TLS handshake:
    let metrics_url = format!("https://{bound_addr}{entry_path}/api/metrics");
    let strict_client = build_top_http_client(false)?;
    let req = build_admin_get_request(&metrics_url, Some(metrics_tok))?;
    assert!(
        strict_client.request(req).await.is_err(),
        "strict remote TLS verifier must reject untrusted self-signed cert"
    );

    // 2. Local `silkgate top --config ... --once` auto-uses `metrics_token` over local self-signed HTTPS:
    assert_eq!(
        run_cli(&vec_strings(&[
            "top",
            "--config",
            &cfg_path.display().to_string(),
            "--once",
        ]))
        .await,
        ExitCode::SUCCESS
    );

    // 3. Loopback `--admin https://127.0.0.1:<port>/<slug>` and `--insecure` succeed cleanly:
    let loopback_url = format!("https://{bound_addr}{entry_path}");
    assert_eq!(
        run_cli(&vec_strings(&[
            "top",
            "--admin",
            &loopback_url,
            "--token",
            metrics_tok,
            "--insecure",
            "--once",
        ]))
        .await,
        ExitCode::SUCCESS
    );

    let _ = shutdown_tx.send(true);
    Ok(())
}

#[test]
fn init_forward_auth_snippets_strip_bypass_and_sanitize_identity_headers() {
    let nginx = render_init_snippet("--nginx").unwrap_or_default();
    assert!(nginx.contains("proxy_set_header        X-Original-Host $host;"));
    assert!(nginx.contains("proxy_set_header Forwarded              \"\";"));
    assert!(nginx.contains("proxy_set_header X-Forwarded-Host       $host;"));
    assert!(nginx.contains("proxy_set_header Host                   $host;"));
    assert!(nginx.contains("proxy_set_header X-Silkgate-Bypass \"\";"));
    assert!(nginx.contains("proxy_set_header X-Silkgate-Sig \"\";"));
    for (var, header) in [
        ("$sg_traffic_class", "X-Silkgate-Traffic-Class"),
        ("$sg_session", "X-Silkgate-Session"),
        ("$sg_country", "X-Silkgate-Country"),
        ("$sg_asn", "X-Silkgate-ASN"),
        ("$sg_datacenter", "X-Silkgate-Datacenter"),
    ] {
        assert!(
            nginx.contains(&format!("proxy_set_header {header} {var};")),
            "Nginx ForwardAuth snippet missing `{header}` origin override"
        );
    }

    let caddy = render_init_snippet("--caddy").unwrap_or_default();
    assert!(caddy.contains("header_up -X-Original-Host"));
    assert!(caddy.contains("header_up -Forwarded"));
    assert!(caddy.contains("header_up -X-Silkgate-Bypass"));
    assert!(caddy.contains("header_up -X-Silkgate-Sig"));
    for header in [
        "X-Silkgate-Traffic-Class",
        "X-Silkgate-Session",
        "X-Silkgate-Country",
        "X-Silkgate-ASN",
        "X-Silkgate-Datacenter",
    ] {
        assert!(
            caddy.contains(&format!("request_header -{header}")),
            "Caddy snippet must pre-strip client `{header}` before forward_auth"
        );
    }

    let traefik = render_init_snippet("--traefik").unwrap_or_default();
    assert!(traefik.contains("silkgate-sanitize-client:"));
    assert!(traefik.contains("Forwarded: \"\""));
    assert!(traefik.contains("silkgate-strip-internal:"));
    assert!(traefik.contains("X-Silkgate-Bypass: \"\""));
    assert!(traefik.contains("X-Silkgate-Sig: \"\""));
    let sanitize_pos = traefik
        .find("- silkgate-sanitize-client")
        .unwrap_or(usize::MAX);
    let auth_pos = traefik.find("- silkgate-auth").unwrap_or(0);
    assert!(
        sanitize_pos < auth_pos,
        "Traefik snippet must strip client Forwarded before silkgate-auth:\n{traefik}"
    );
    assert!(traefik.contains("- silkgate-strip-internal"));
    assert!(render_init_snippet("--unknown").is_none());
}
