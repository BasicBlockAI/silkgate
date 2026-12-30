//! Comprehensive unit tests for `[[sites]]` virtual-host configuration validation, exact/wildcard
//! precedence, per-site upstream override isolation, SNI certificate resolution, HTTP hot-reload,
//! `SIGHUP` disk reload, and host-scoped 1-click allowlist TOML persistence.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use silkgate_proto::GateLevel;

use super::raw_toml::ensure_http_hot_reload_safe;
use super::schema::ConfigError;
use super::{AdminConfigPatch, ConfigStore, RouteGateLevel, RouteRule, SilkGateConfig, SiteConfig};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-cfg-sites-{label}-{}-{nanos}",
        std::process::id()
    ))
}

#[test]
fn validate_config_enforces_site_host_target_uniqueness_tls_pairs_and_route_hosts() {
    // 1. Valid multi-site config across HTTP, HTTPS (with custom target_host + target_sni), and Unix socket:
    let mut valid = SilkGateConfig::default_local();
    valid.sites = vec![
        SiteConfig::new("blog.example.com", "http://127.0.0.1:3001"),
        SiteConfig {
            host: String::from("*.api.example.com"),
            target: String::from("https://10.0.0.15:8443"),
            preserve_host: Some(false),
            target_host: Some(String::from("api.internal:8443")),
            target_sni: Some(String::from("api.internal")),
            cert_file: Some(PathBuf::from("/etc/silkgate/wild.crt")),
            key_file: Some(PathBuf::from("/etc/silkgate/wild.key")),
        },
        SiteConfig::new("sock.example.com", "unix:///run/app/backend.sock"),
    ];
    valid.routes = vec![
        RouteRule::new("/v1/*", RouteGateLevel::Checkbox).with_host("*.api.example.com"),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    assert!(valid.validate().is_ok());

    // 2. Duplicate site host after case & trailing-dot canonicalization is rejected:
    let mut dup_site = valid;
    dup_site.sites.push(SiteConfig::new(
        "BLOG.example.com.",
        "http://127.0.0.1:3002",
    ));
    assert!(
        dup_site
            .validate()
            .err()
            .is_some_and(|e| e.to_string().contains("duplicate `[[sites]]` entry"))
    );

    // 3. Invalid `[[sites]].host` (port, scheme, single-label wildcard):
    for bad_host in [
        "blog.example.com:8080",
        "https://blog.example.com",
        "*.com",
        "",
    ] {
        let mut cfg = SilkGateConfig::default_local();
        cfg.sites = vec![SiteConfig::new(bad_host, "http://127.0.0.1:3001")];
        assert!(
            cfg.validate().is_err(),
            "expected invalid site host {bad_host:?} to fail validation"
        );
    }

    // 4. Invalid `[[sites]].target`:
    for bad_target in ["", "ftp://127.0.0.1:21", "127.0.0.1:3000", "http://"] {
        let mut cfg = SilkGateConfig::default_local();
        cfg.sites = vec![SiteConfig::new("blog.example.com", bad_target)];
        assert!(
            cfg.validate().is_err(),
            "expected invalid site target {bad_target:?} to fail validation"
        );
    }

    // 5. Partial TLS pair (`cert_file` without `key_file`, `key_file` without `cert_file`, or empty path):
    let mut half_cert = SilkGateConfig::default_local();
    let mut site_only_cert = SiteConfig::new("a.example.com", "http://127.0.0.1:3001");
    site_only_cert.cert_file = Some(PathBuf::from("/etc/ssl/a.crt"));
    half_cert.sites = vec![site_only_cert];
    assert!(half_cert.validate().is_err());

    let mut half_key = SilkGateConfig::default_local();
    let mut site_only_key = SiteConfig::new("a.example.com", "http://127.0.0.1:3001");
    site_only_key.key_file = Some(PathBuf::from("/etc/ssl/a.key"));
    half_key.sites = vec![site_only_key];
    assert!(half_key.validate().is_err());

    let mut empty_tls_path = SilkGateConfig::default_local();
    let mut site_empty_cert = SiteConfig::new("a.example.com", "http://127.0.0.1:3001");
    site_empty_cert.cert_file = Some(PathBuf::new());
    site_empty_cert.key_file = Some(PathBuf::from("/etc/ssl/a.key"));
    empty_tls_path.sites = vec![site_empty_cert];
    assert!(empty_tls_path.validate().is_err());

    // 6. Invalid per-site `target_host` / `target_sni` and invalid `[[routes]].host`:
    let mut bad_override = SilkGateConfig::default_local();
    let mut site_bad_th = SiteConfig::new("a.example.com", "http://127.0.0.1:3001");
    site_bad_th.target_host = Some(String::from("bad host\r\nInjected: 1"));
    bad_override.sites = vec![site_bad_th];
    assert!(bad_override.validate().is_err());

    let mut bad_sni = SilkGateConfig::default_local();
    let mut site_bad_sni = SiteConfig::new("a.example.com", "https://127.0.0.1:8443");
    site_bad_sni.target_sni = Some(String::from("sni:8443"));
    bad_sni.sites = vec![site_bad_sni];
    assert!(bad_sni.validate().is_err());

    let mut bad_route_host = SilkGateConfig::default_local();
    bad_route_host.routes =
        vec![RouteRule::new("/api/*", RouteGateLevel::Silent).with_host("example.com:443")];
    assert!(bad_route_host.validate().is_err());
}

#[test]
fn site_dispatch_precedence_and_upstream_override_isolation_never_leak_server_target_host() {
    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = String::from("http://127.0.0.1:3000");
    cfg.server.preserve_host = false;
    cfg.server.target_host = Some(String::from("default.internal"));
    cfg.server.target_sni = Some(String::from("default.sni.internal"));

    // Declare broader wildcard first, narrower wildcard second, and exact host last:
    cfg.sites = vec![
        SiteConfig::new("*.example.com", "http://127.0.0.1:4001"),
        SiteConfig::new("*.dev.example.com", "http://127.0.0.1:4002"),
        SiteConfig {
            host: String::from("api.dev.example.com"),
            target: String::from("https://127.0.0.1:4003"),
            preserve_host: Some(true),
            target_host: Some(String::from("api-origin.internal")),
            target_sni: Some(String::from("api-origin.internal")),
            cert_file: None,
            key_file: None,
        },
    ];

    // Exact match beats both wildcards:
    let exact = cfg.resolve_upstream_for_host(Some("API.dev.example.com:443"));
    assert_eq!(exact.target, "https://127.0.0.1:4003");
    assert!(exact.preserve_host);
    assert_eq!(exact.target_host, Some("api-origin.internal"));
    assert_eq!(exact.target_sni, Some("api-origin.internal"));

    // Longer wildcard `*.dev.example.com` beats `*.example.com`, inherits `server.preserve_host` (false),
    // and MUST NOT leak `server.target_host` or `server.target_sni`:
    let narrow_wild = cfg.resolve_upstream_for_host(Some("pr-7.dev.example.com"));
    assert_eq!(narrow_wild.target, "http://127.0.0.1:4002");
    assert!(!narrow_wild.preserve_host);
    assert_eq!(narrow_wild.target_host, None);
    assert_eq!(narrow_wild.target_sni, None);

    // Broader wildcard `*.example.com` matches `blog.example.com`:
    let broad_wild = cfg.resolve_upstream_for_host(Some("blog.example.com"));
    assert_eq!(broad_wild.target, "http://127.0.0.1:4001");

    // Apex `example.com`, unrelated domain, malformed host, and `None` fall back to `[server]`:
    for unmatched in [
        Some("example.com"),
        Some("other.org"),
        Some("bad@host"),
        None,
    ] {
        let fb = cfg.resolve_upstream_for_host(unmatched);
        assert_eq!(fb.target, "http://127.0.0.1:3000");
        assert_eq!(fb.target_host, Some("default.internal"));
        assert_eq!(fb.target_sni, Some("default.sni.internal"));
    }
}

#[test]
fn resolve_tls_files_for_sni_enforces_rfc6125_single_label_wildcards_and_fallback_order() {
    let mut cfg = SilkGateConfig::default_local();
    cfg.tls.cert_file = Some(PathBuf::from("/certs/default.crt"));
    cfg.tls.key_file = Some(PathBuf::from("/certs/default.key"));

    let mut wild_a = SiteConfig::new("*.example.com", "http://127.0.0.1:3001");
    wild_a.cert_file = Some(PathBuf::from("/certs/wild-root.crt"));
    wild_a.key_file = Some(PathBuf::from("/certs/wild-root.key"));

    let mut wild_sub = SiteConfig::new("*.dev.example.com", "http://127.0.0.1:3002");
    wild_sub.cert_file = Some(PathBuf::from("/certs/wild-dev.crt"));
    wild_sub.key_file = Some(PathBuf::from("/certs/wild-dev.key"));

    let mut exact = SiteConfig::new("auth.dev.example.com", "http://127.0.0.1:3003");
    exact.cert_file = Some(PathBuf::from("/certs/auth.crt"));
    exact.key_file = Some(PathBuf::from("/certs/auth.key"));

    // Site without custom `cert_file` inherits `[tls]` default cert:
    let inherited = SiteConfig::new("plain.example.com", "http://127.0.0.1:3004");

    cfg.sites = vec![wild_a, wild_sub, exact, inherited];

    assert_eq!(
        cfg.resolve_tls_files_for_sni(Some("auth.dev.example.com")),
        Some((Path::new("/certs/auth.crt"), Path::new("/certs/auth.key")))
    );
    assert_eq!(
        cfg.resolve_tls_files_for_sni(Some("pr-1.dev.example.com")),
        Some((
            Path::new("/certs/wild-dev.crt"),
            Path::new("/certs/wild-dev.key")
        ))
    );
    // Single-label under `*.example.com` matches `wild-root.crt`:
    assert_eq!(
        cfg.resolve_tls_files_for_sni(Some("plain.example.com")),
        Some((
            Path::new("/certs/wild-root.crt"),
            Path::new("/certs/wild-root.key")
        ))
    );
    // Two labels `deep.sub.other.example.com` MUST NOT match `*.example.com` -> falls back to `[tls]` default:
    assert_eq!(
        cfg.resolve_tls_files_for_sni(Some("deep.sub.example.com")),
        Some((
            Path::new("/certs/default.crt"),
            Path::new("/certs/default.key")
        ))
    );
    assert_eq!(
        cfg.resolve_tls_files_for_sni(None),
        Some((
            Path::new("/certs/default.crt"),
            Path::new("/certs/default.key")
        ))
    );
}

#[test]
fn route_matching_evaluates_host_scoped_and_global_rules_in_declaration_order() {
    let mut cfg = SilkGateConfig::default_local();
    cfg.routes = vec![
        RouteRule {
            host: Some(String::from("chat.example.com")),
            pattern: String::from("/api/*"),
            level: RouteGateLevel::Checkbox,
            session_rpm: Some(15),
            require_dynamic_sig: true,
        },
        RouteRule::new("/api/*", RouteGateLevel::Silent),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let chat_match = cfg.match_route_for_host(Some("Chat.Example.com:443"), "/api/completions");
    assert_eq!(chat_match.route_index, 0);
    assert_eq!(chat_match.level, GateLevel::Checkbox);
    assert_eq!(chat_match.session_rpm, Some(15));
    assert!(chat_match.require_dynamic_sig);

    let blog_match = cfg.match_route_for_host(Some("blog.example.com"), "/api/completions");
    assert_eq!(blog_match.route_index, 1);
    assert_eq!(blog_match.level, GateLevel::Silent);
    assert_eq!(blog_match.session_rpm, None);
    assert!(!blog_match.require_dynamic_sig);
}

#[test]
fn http_hot_reload_locks_sites_against_ssrf_while_disk_sighup_reloads_and_allowlist_blocks_hostless()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("reload-and-allowlist");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");

    let initial_toml = "\
# Operator header comment
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

[[sites]]
host = \"blog.example.com\"
target = \"http://127.0.0.1:3001\"

[[routes]]
host = \"blog.example.com\"
pattern = \"/admin/*\"
level = \"checkbox\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
";
    fs::write(&cfg_path, initial_toml)?;

    let store = ConfigStore::from_file(cfg_path.clone())?;
    let summary = store.validate_raw_toml(initial_toml)?;
    assert_eq!(summary.sites_count, 1);
    assert_eq!(summary.routes_count, 2);

    let before = store.load();

    // 1. Authenticated Web Admin hot-reload allows updating `sites` and `server.target`, while
    //    rejecting startup socket bindings (`server.bind`, `security.master_secret_file`):
    let mut mutated_sites = (**before).clone();
    mutated_sites
        .sites
        .push(SiteConfig::new("shop.example.com", "http://127.0.0.1:4500"));
    assert!(ensure_http_hot_reload_safe(&before, &mutated_sites).is_ok());

    let mut mutated_bind = (**before).clone();
    mutated_bind.server.bind = String::from("0.0.0.0:9090");
    assert!(ensure_http_hot_reload_safe(&before, &mutated_bind).is_err());

    // 2. Hostless 1-click `prepend_exempt_route_for_host(None, ...)` is REJECTED whenever multi-domain is active
    //    (both with `[[sites]]` AND in `ForwardAuth`-only configs where `sites` is empty but `routes` has `host`):
    assert!(
        store
            .prepend_exempt_route_for_host(None, "/webhook/stripe")
            .is_err()
    );
    let mut fauth_only = SilkGateConfig::default_local();
    fauth_only.routes = vec![
        RouteRule::new("/api/*", RouteGateLevel::Checkbox).with_host("bank.example.com"),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    let fauth_store = ConfigStore::in_memory(fauth_only)?;
    assert!(
        fauth_store
            .prepend_exempt_route_for_host(None, "/webhook/stripe")
            .is_err()
    );

    // 3. Host-scoped 1-click allowlist canonicalizes `Host`, pins at index 0, deduplicates repeat clicks,
    //    and preserves manual comments + `[[sites]]`:
    let updated =
        store.prepend_exempt_route_for_host(Some("Blog.Example.COM."), "/webhook/stripe")?;
    assert_eq!(
        updated.routes.first().and_then(|r| r.host.as_deref()),
        Some("blog.example.com")
    );
    assert_eq!(
        updated.routes.first().map(|r| r.pattern.as_str()),
        Some("/webhook/stripe")
    );
    let idempotent =
        store.prepend_exempt_route_for_host(Some("blog.example.com"), "/webhook/stripe")?;
    assert_eq!(idempotent.routes.len(), updated.routes.len());

    let disk_after_allowlist = fs::read_to_string(&cfg_path)?;
    assert!(disk_after_allowlist.contains("# Operator header comment"));
    assert!(disk_after_allowlist.contains("[[sites]]"));
    assert!(disk_after_allowlist.contains("target = \"http://127.0.0.1:3001\""));

    // 4. Visual `AdminConfigPatch` updating `upstream_target`, `sites`, and `routes` preserves
    //    comments and `host` fields cleanly on disk:
    let mut patched_routes = (*idempotent.routes).to_vec();
    patched_routes
        .push(RouteRule::new("/health", RouteGateLevel::Exempt).with_host("*.example.com"));
    let after_patch = store.apply_admin_patch(&AdminConfigPatch {
        upstream_target: Some(String::from("http://127.0.0.1:3050")),
        sites: Some(vec![
            SiteConfig::new("blog.example.com", "http://127.0.0.1:3001"),
            SiteConfig::new("Shop.Example.COM.", "http://127.0.0.1:4050"),
        ]),
        routes: Some(patched_routes),
        ..AdminConfigPatch::default()
    })?;
    assert_eq!(after_patch.server.target, "http://127.0.0.1:3050");
    assert_eq!(after_patch.sites.len(), 2);
    assert_eq!(
        after_patch
            .resolve_upstream_for_host(Some("shop.example.com"))
            .target,
        "http://127.0.0.1:4050"
    );
    assert_eq!(after_patch.routes.len(), 4);

    // 5. `SIGHUP` `reload_from_disk_with` rolls back completely if preflight TLS validation fails,
    //    and atomically swaps + increments `revision()` when preflight succeeds:
    let rev_before_sighup = store.revision();
    let sighup_toml = format!(
        "{}\n[[sites]]\nhost = \"chat.example.com\"\ntarget = \"http://127.0.0.1:8000\"\n",
        fs::read_to_string(&cfg_path)?
    );
    fs::write(&cfg_path, sighup_toml)?;

    let failed_preflight = store.reload_from_disk_with(|_candidate| {
        Err::<(), ConfigError>(ConfigError::Validation(String::from(
            "simulated broken site PEM certificate",
        )))
    });
    assert!(failed_preflight.is_err());
    assert_eq!(store.revision(), rev_before_sighup);
    assert_eq!(store.load().sites.len(), 2);
    assert!(
        store
            .load()
            .find_site_for_host(Some("chat.example.com"))
            .is_none()
    );

    let (reloaded, preflight_sites_count) =
        store.reload_from_disk_with(|candidate| Ok(candidate.sites.len()))?;
    assert_eq!(preflight_sites_count, 3);
    assert_eq!(store.revision(), rev_before_sighup + 1);
    assert_eq!(reloaded.sites.len(), 3);
    assert_eq!(
        reloaded
            .resolve_upstream_for_host(Some("chat.example.com"))
            .target,
        "http://127.0.0.1:8000"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn serialized_commit_callbacks_keep_site_trend_admission_ordered_under_concurrent_mutations()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    use std::sync::mpsc::sync_channel;

    use crate::core::metrics::{GatewayMetrics, TrendTrafficKind};

    let store = Arc::new(ConfigStore::in_memory(SilkGateConfig::default_local())?);
    let metrics = Arc::new(GatewayMetrics::new());
    metrics.reconcile_site_trends(&store.load().configured_site_trend_keys());

    // Thread A commits `[alpha.example.com]` first, then pauses AFTER releasing `write_gate`.
    // While Thread A is paused post-commit, Thread B commits `[alpha.example.com, beta.example.com]`.
    // Because site trend reconciliation runs INSIDE the `write_gate`-serialized commit closure,
    // Thread A's resumption can never overwrite Thread B's admission of `beta.example.com`!
    let (a_committed_tx, a_committed_rx) = sync_channel::<()>(1);
    let (a_resume_tx, a_resume_rx) = sync_channel::<()>(1);

    let store_a = Arc::clone(&store);
    let metrics_a = Arc::clone(&metrics);
    let handle_a = std::thread::spawn(move || -> Result<(), ConfigError> {
        let patch_a = AdminConfigPatch {
            sites: Some(vec![SiteConfig::new(
                "alpha.example.com",
                "http://127.0.0.1:4001",
            )]),
            ..AdminConfigPatch::default()
        };
        let _updated_a = store_a.apply_admin_patch_and_commit(
            &patch_a,
            |_| Ok(()),
            |committed, ()| {
                metrics_a.reconcile_site_trends(&committed.configured_site_trend_keys());
            },
        )?;
        let _ = a_committed_tx.send(());
        let _ = a_resume_rx.recv();
        Ok(())
    });

    assert!(
        a_committed_rx
            .recv_timeout(std::time::Duration::from_secs(1))
            .is_ok()
    );

    let patch_b = AdminConfigPatch {
        sites: Some(vec![
            SiteConfig::new("alpha.example.com", "http://127.0.0.1:4001"),
            SiteConfig::new("beta.example.com", "http://127.0.0.1:4002"),
        ]),
        ..AdminConfigPatch::default()
    };
    let _updated_b = store.apply_admin_patch_and_commit(
        &patch_b,
        |_| Ok(()),
        |committed, ()| {
            metrics.reconcile_site_trends(&committed.configured_site_trend_keys());
        },
    )?;

    let _ = a_resume_tx.send(());
    if let Ok(res) = handle_a.join() {
        res?;
    }

    metrics.record_site_trend_at(1_780_000_060, "beta.example.com", TrendTrafficKind::Passed);
    let snap = metrics.trends_snapshot_at(1_780_000_060);
    assert!(
        snap.sites.contains_key("beta.example.com"),
        "latest committed site beta.example.com must remain admitted and track traffic"
    );
    Ok(())
}

#[test]
fn canonicalizes_ipv6_sites_preserves_toml_comments_and_defers_startup_binds_on_reload()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("ipv6-comments-sighup");
    fs::create_dir_all(&dir)?;

    let commented_toml = "\
[server]
bind = \"127.0.0.1:8080\"
target = \"http://127.0.0.1:3000\"

# Primary blog site comment
[[sites]]
host = \"blog.example.com\" # inline host note
target = \"http://127.0.0.1:3001\" # inline port note

# Uncompressed IPv6 origin site comment
[[sites]]
host = \"[2001:DB8:0:0::1]\"
target = \"http://127.0.0.1:6001\"

[[routes]]
host = \"[2001:db8:0:0::1]\"
pattern = \"/secure/*\"
level = \"checkbox\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
";
    let commented_path = dir.join("commented.toml");
    fs::write(&commented_path, commented_toml)?;
    let commented_store = ConfigStore::from_file(commented_path.clone())?;
    let loaded_v6 = commented_store.load();
    assert_eq!(
        loaded_v6
            .resolve_upstream_for_host(Some("[2001:db8::1]:443"))
            .target,
        "http://127.0.0.1:6001"
    );
    assert_eq!(
        loaded_v6.resolve_route_level_for_host(Some("[2001:db8::1]:443"), "/secure/pay"),
        GateLevel::Checkbox
    );
    drop(loaded_v6);

    // Editing `blog.example.com`'s target via Visual Builder patch MUST preserve all `[[sites]]` comments:
    commented_store.apply_admin_patch(&AdminConfigPatch {
        sites: Some(vec![
            SiteConfig::new("blog.example.com", "http://127.0.0.1:3999"),
            SiteConfig::new("2001:db8::1", "http://127.0.0.1:6001"),
        ]),
        ..AdminConfigPatch::default()
    })?;
    let disk_after_site_edit = fs::read_to_string(&commented_path)?;
    assert!(disk_after_site_edit.contains("# Primary blog site comment"));
    assert!(disk_after_site_edit.contains("# inline host note"));
    assert!(disk_after_site_edit.contains("# inline port note"));
    assert!(disk_after_site_edit.contains("# Uncompressed IPv6 origin site comment"));
    assert!(disk_after_site_edit.contains("http://127.0.0.1:3999"));

    // Changing `server.bind` + `[[sites]]` on disk and running daemon reload preserves bound `server.bind`
    // while hot-reloading the new site:
    let edited_bind_on_disk = disk_after_site_edit
        .replace("127.0.0.1:8080", "0.0.0.0:9090")
        .replace("http://127.0.0.1:3999", "http://127.0.0.1:4111");
    fs::write(&commented_path, edited_bind_on_disk)?;
    let (daemon_reloaded, deferred) =
        commented_store.reload_from_disk_preserving_startup_and_commit(|_| Ok(()), |_, ()| {})?;
    assert_eq!(deferred, vec!["server.bind"]);
    assert_eq!(daemon_reloaded.server.bind, "127.0.0.1:8080");
    assert_eq!(
        daemon_reloaded
            .resolve_upstream_for_host(Some("blog.example.com"))
            .target,
        "http://127.0.0.1:4111"
    );

    // Subsequent Web Admin visual saves AND raw TOML edits succeed cleanly while keeping the deferred
    // `0.0.0.0:9090` staged on disk for next restart and `127.0.0.1:8080` active in memory:
    let after_ui_patch = commented_store.apply_admin_patch(&AdminConfigPatch {
        upstream_target: Some(String::from("http://127.0.0.1:3222")),
        ..AdminConfigPatch::default()
    })?;
    assert_eq!(after_ui_patch.server.bind, "127.0.0.1:8080");
    assert_eq!(after_ui_patch.server.target, "http://127.0.0.1:3222");
    let exported = commented_store.export_redacted_toml()?;
    assert!(exported.contains("0.0.0.0:9090"));
    let after_raw_apply = commented_store.apply_raw_toml(&exported.replace("3222", "3333"))?;
    assert_eq!(after_raw_apply.server.bind, "127.0.0.1:8080");
    assert_eq!(after_raw_apply.server.target, "http://127.0.0.1:3333");
    assert!(
        commented_store
            .validate_raw_toml(&exported.replace("0.0.0.0:9090", "0.0.0.0:9999"))
            .is_err(),
        "mutating server.bind via HTTP raw TOML editor must still fail validation"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
