//! Automated documentation-to-schema parity, TOML snippet validation, and local link guard.

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use silkgate::config::{
    BotPolicyAction, CustomAlertRuleConfig, RemoteBotFeedConfig, RouteGateLevel, RouteRule,
    SilkGateConfig, SiteConfig,
};
use silkgate::core::agent_readiness::{OriginDiscoveryInput, analyze_origin_discovery};
use silkgate::core::alerts_signals::{AlertChannelTarget, CustomAlertSignal};
use silkgate::core::bot_feeds::RemoteFeedTarget;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn workspace_root() -> TestResult<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve workspace root".into())
}

fn collect_all_schema_keys() -> TestResult<BTreeSet<String>> {
    let mut sample = SilkGateConfig::default_local();
    sample.server.unix_socket = Some(PathBuf::from("/run/silkgate/silkgate.sock"));
    sample.server.target_host = Some(String::from("app.internal"));
    sample.server.target_sni = Some(String::from("app.internal"));
    sample.server.target_ca_cert_file = Some(PathBuf::from("/etc/silkgate/ca.pem"));
    sample.server.real_ip_header = Some(String::from("CF-Connecting-IP"));
    sample.tls.cert_file = Some(PathBuf::from("/etc/silkgate/fullchain.pem"));
    sample.tls.key_file = Some(PathBuf::from("/etc/silkgate/privkey.pem"));
    sample.tls.acme_email = Some(String::from("ops@example.com"));
    sample.tls.acme_domains = vec![String::from("example.com")];
    sample.tls.acme_directory_url = Some(String::from(
        "https://acme-v02.api.letsencrypt.org/directory",
    ));
    sample.tls.acme_storage_dir = Some(PathBuf::from("./data/acme"));
    sample.tls.http_redirect_bind = Some(String::from("0.0.0.0:80"));
    sample.admin.credentials_file = Some(PathBuf::from("./data/admin.cred"));
    sample.admin.telemetry_file = Some(PathBuf::from("./data/telemetry.json"));
    sample.admin.auth_token = Some(String::from("sg_adm_123456789012345678901234"));
    sample.admin.metrics_token = Some(String::from("sg_met_123456789012345678901234"));
    sample.security.cookie_domain = Some(String::from("example.com"));
    sample.security.api_sig_domains = vec![String::from("example.com")];
    sample.security.bypass_token = Some(String::from("sg_byp_123456789012345678901234"));
    sample.challenge.contact_email = Some(String::from("support@example.com"));
    sample.challenge.legal_url = Some(String::from("/privacy"));
    sample.challenge.legal_label = Some(String::from("Privacy"));
    sample.bots.remote_feeds = vec![RemoteBotFeedConfig {
        name: String::from("partner"),
        url: String::from("https://partner.example.com/ips.json"),
        target: RemoteFeedTarget::VerifiedBots,
    }];
    sample.logging.exclude_paths = vec![String::from("/healthz")];
    sample.alerts.webhook_url = Some(String::from("https://hooks.example.com/silkgate"));
    sample.alerts.secret = Some(String::from("whsec_123456789012345678901234"));
    sample.alerts.email.smtp_host = Some(String::from("smtp.example.com"));
    sample.alerts.email.username = Some(String::from("alerts@example.com"));
    sample.alerts.email.password = Some(String::from("smtp_app_secret_123456"));
    sample.alerts.email.from = Some(String::from("alerts@example.com"));
    sample.alerts.email.from_name = Some(String::from("SilkGate"));
    sample.alerts.email.to = vec![String::from("ops@example.com")];
    sample.alerts.rules = vec![CustomAlertRuleConfig {
        name: String::from("SMS API abuse"),
        enabled: true,
        signal: CustomAlertSignal::ApiAbuse,
        host: Some(String::from("api.example.com")),
        path: Some(String::from("/api/sms/*")),
        window_secs: 300,
        threshold: 20,
        cooldown_secs: Some(600),
        channels: AlertChannelTarget::All,
    }];
    sample.sites = vec![SiteConfig {
        host: String::from("chat.example.com"),
        target: String::from("http://127.0.0.1:8000"),
        preserve_host: Some(true),
        target_host: Some(String::from("chat.internal")),
        target_sni: Some(String::from("chat.internal")),
        cert_file: Some(PathBuf::from("/etc/silkgate/chat-fullchain.pem")),
        key_file: Some(PathBuf::from("/etc/silkgate/chat-privkey.pem")),
    }];
    sample.routes = vec![RouteRule {
        host: Some(String::from("chat.example.com")),
        pattern: String::from("/*"),
        level: RouteGateLevel::Silent,
        session_rpm: Some(60),
        require_dynamic_sig: true,
    }];

    let value = toml::Value::try_from(sample)?;
    let mut keys = BTreeSet::new();
    collect_toml_field_names(&value, &mut keys);
    Ok(keys)
}

fn collect_toml_field_names(value: &toml::Value, out: &mut BTreeSet<String>) {
    match value {
        toml::Value::Table(table) => {
            for (key, child) in table {
                out.insert(key.clone());
                collect_toml_field_names(child, out);
            }
        }
        toml::Value::Array(items) => {
            for item in items {
                collect_toml_field_names(item, out);
            }
        }
        _ => {}
    }
}

#[test]
fn canonical_config_docs_and_example_toml_cover_every_silkgate_config_field() -> TestResult {
    let root = workspace_root()?;
    let schema_keys = collect_all_schema_keys()?;
    assert!(
        schema_keys.len() >= 45,
        "expected comprehensive SilkGateConfig field set, got {}",
        schema_keys.len()
    );

    for doc_rel in [
        "deploy/silkgate.example.toml",
        "website/docs/configuration.md",
        "website/zh/docs/configuration.md",
    ] {
        let content = fs::read_to_string(root.join(doc_rel))?;
        for key in &schema_keys {
            assert!(
                content.contains(key.as_str()),
                "canonical config reference `{doc_rel}` is missing SilkGateConfig key `{key}`"
            );
        }
    }
    Ok(())
}

#[test]
fn every_documented_toml_snippet_matches_real_silkgate_schema() -> TestResult {
    let root = workspace_root()?;
    let mut md_files = vec![
        root.join("README.md"),
        root.join("README.zh-CN.md"),
        root.join("docs/guide/en/overview.md"),
        root.join("docs/guide/en/configuration.md"),
        root.join("docs/guide/zh-CN/overview.md"),
        root.join("docs/guide/zh-CN/configuration.md"),
    ];
    for dir_rel in ["website/docs", "website/zh/docs"] {
        for entry in fs::read_dir(root.join(dir_rel))? {
            let path = entry?.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
                md_files.push(path);
            }
        }
    }
    md_files.sort();

    let baseline_value = toml::Value::try_from(SilkGateConfig::default_local())?;
    let mut checked_blocks = 0_usize;

    for file in &md_files {
        let text = fs::read_to_string(file)?;
        for snippet in extract_fenced_blocks(&text, "toml") {
            checked_blocks += 1;
            let parsed_snippet: toml::Value = toml::from_str(&snippet).map_err(|err| {
                format!(
                    "invalid TOML snippet in `{}`:\n{snippet}\nerror: {err}",
                    file.display()
                )
            })?;

            // Standalone single-line `target = "..."` assignment inside `[server]` explanation:
            let normalized_overlay = if parsed_snippet
                .as_table()
                .is_some_and(|tbl| tbl.len() == 1 && tbl.contains_key("target"))
            {
                let mut server_tbl = toml::map::Map::new();
                server_tbl.insert(String::from("server"), parsed_snippet);
                toml::Value::Table(server_tbl)
            } else {
                parsed_snippet
            };

            let mut merged = baseline_value.clone();
            merge_toml_tables(&mut merged, normalized_overlay);
            let merged_str = toml::to_string(&merged)?;
            let _: SilkGateConfig = toml::from_str(&merged_str).map_err(|err| {
                format!(
                    "TOML snippet in `{}` used unknown field or invalid type:\n{snippet}\nerror: {err}",
                    file.display()
                )
            })?;
        }
    }

    assert!(
        checked_blocks >= 25,
        "expected >= 25 documented TOML snippets, checked {checked_blocks}"
    );
    Ok(())
}

#[test]
fn markdown_relative_links_across_repo_and_website_docs_resolve_cleanly() -> TestResult {
    let root = workspace_root()?;
    let mut md_files = vec![
        root.join("README.md"),
        root.join("README.zh-CN.md"),
        root.join("AGENTS.md"),
        root.join("CONTRIBUTING.md"),
        root.join("SECURITY.md"),
        root.join("docs/architecture.md"),
        root.join("docs/guide/en/overview.md"),
        root.join("docs/guide/en/configuration.md"),
        root.join("docs/guide/zh-CN/overview.md"),
        root.join("docs/guide/zh-CN/configuration.md"),
    ];
    for dir_rel in [
        ".agents/skills/silkgate-dev",
        ".agents/skills/silkgate-security",
        ".agents/skills/silkgate-ui",
        ".agents/skills/silkgate-release",
        ".agents/skills/silkgate-github-pr",
        ".agents/skills/silkgate-github-issue",
    ] {
        md_files.push(root.join(dir_rel).join("SKILL.md"));
    }
    for dir_rel in ["website/docs", "website/zh/docs"] {
        for entry in fs::read_dir(root.join(dir_rel))? {
            let path = entry?.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("md") {
                md_files.push(path);
            }
        }
    }

    for file in &md_files {
        let content = fs::read_to_string(file)?;
        let parent = file.parent().unwrap_or(&root);
        for target in extract_markdown_link_targets(&content) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let path_part = target.split('#').next().unwrap_or("").trim();
            if path_part.is_empty() {
                continue;
            }

            let resolved = if let Some(site_rel) = path_part.strip_prefix('/') {
                resolve_website_route(&root, site_rel)
            } else {
                parent.join(path_part)
            };

            assert!(
                resolved.exists(),
                "broken Markdown link `{target}` in `{}` (expected `{}`)",
                file.display(),
                resolved.display()
            );
        }
    }
    Ok(())
}

#[test]
fn official_website_robots_and_llms_txt_align_with_agent_readiness_policy() -> TestResult {
    let root = workspace_root()?;
    let robots_txt = fs::read_to_string(root.join("website/public/robots.txt"))?;
    let llms_txt = fs::read_to_string(root.join("website/public/llms.txt"))?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.bots.seo_engines = BotPolicyAction::Allow;
    cfg.bots.ai_search = BotPolicyAction::Allow;
    cfg.bots.ai_coding = BotPolicyAction::Challenge;
    cfg.bots.ai_training = BotPolicyAction::Deny;
    cfg.routes = vec![
        RouteRule::new("/install.sh", RouteGateLevel::Exempt),
        RouteRule::new("/downloads/*", RouteGateLevel::Exempt),
        RouteRule::new("/docs/*", RouteGateLevel::Exempt),
        RouteRule::new("/zh/docs/*", RouteGateLevel::Exempt),
        RouteRule::new("/llms.txt", RouteGateLevel::Exempt),
        RouteRule::new("/llms-full.txt", RouteGateLevel::Exempt),
        RouteRule::new("/sitemap.xml", RouteGateLevel::Exempt),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];

    let report = analyze_origin_discovery(
        &OriginDiscoveryInput {
            expected_host: Some(String::from("silkgate.io")),
            robots_txt: Some(robots_txt),
            llms_txt: Some(llms_txt),
            has_llms_full_txt: true,
            has_api_catalog: false,
            has_mcp_json: false,
        },
        &cfg.bots,
        &cfg.routes,
        cfg.security.exempt_static_assets,
    );

    assert!(
        report.bot_conflicts.is_empty(),
        "unexpected robots.txt vs [bots] policy conflicts: {:?}",
        report.bot_conflicts
    );
    assert!(
        report.missing_exempt_routes.is_empty(),
        "agent discovery paths not exempted on silkgate.io: {:?}",
        report.missing_exempt_routes
    );
    assert_eq!(
        report.content_signal_preview,
        "search=yes, ai-input=yes, ai-train=no"
    );
    Ok(())
}

fn resolve_website_route(root: &Path, site_rel: &str) -> PathBuf {
    let trimmed = site_rel.trim_end_matches('/');
    let website_dir = root.join("website");
    if trimmed.is_empty() {
        return website_dir.join("index.md");
    }
    let as_md = website_dir.join(format!("{trimmed}.md"));
    if as_md.is_file() {
        return as_md;
    }
    let as_index = website_dir.join(trimmed).join("index.md");
    if as_index.is_file() {
        return as_index;
    }
    website_dir.join(trimmed)
}

fn extract_fenced_blocks(markdown: &str, info_tag: &str) -> Vec<String> {
    let open_prefix = format!("```{info_tag}");
    let mut blocks = Vec::new();
    let mut current: Option<String> = None;

    for line in markdown.lines() {
        if let Some(buf) = &mut current {
            if line.trim() == "```" {
                blocks.push(buf.clone());
                current = None;
            } else {
                buf.push_str(line);
                buf.push('\n');
            }
        } else if line.trim() == open_prefix {
            current = Some(String::new());
        }
    }
    blocks
}

fn merge_toml_tables(base: &mut toml::Value, overlay: toml::Value) {
    if let (toml::Value::Table(base_tbl), toml::Value::Table(over_tbl)) = (base, overlay) {
        for (key, over_val) in over_tbl {
            if let Some(existing) = base_tbl.get_mut(&key) {
                if existing.is_table() && over_val.is_table() {
                    merge_toml_tables(existing, over_val);
                } else {
                    *existing = over_val;
                }
            } else {
                base_tbl.insert(key, over_val);
            }
        }
    }
}

fn extract_markdown_link_targets(markdown: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_fence = false;
    for line in markdown.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let bytes = line.as_bytes();
        let mut idx = 0_usize;
        while idx + 3 < bytes.len() {
            if bytes.get(idx) == Some(&b']') && bytes.get(idx + 1) == Some(&b'(') {
                let start = idx + 2;
                let mut end = start;
                while end < bytes.len() && bytes.get(end) != Some(&b')') {
                    end += 1;
                }
                if end < bytes.len()
                    && let Some(raw_slice) = line.get(start..end)
                {
                    let target = raw_slice
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .trim_matches('<')
                        .trim_matches('>');
                    if !target.is_empty() {
                        out.push(target.to_owned());
                    }
                }
                idx = end + 1;
            } else {
                idx += 1;
            }
        }
    }
    out
}
