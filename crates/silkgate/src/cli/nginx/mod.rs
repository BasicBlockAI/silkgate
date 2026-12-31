//! Drop-in `silkgate-nginx` container subcommands (`silkgate nginx <weave | supervise | healthcheck>`).

mod guard_templates;
mod lexer;
mod origin_headers;
mod supervise;
mod weave;
mod weave_includes;

#[cfg(test)]
mod tests_nginx;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::{Deserialize, Serialize};

use self::guard_templates::can_fast_bypass_static_assets;
use self::weave::{WeaveOptions, weave_nginx_tree};
use super::{admin, extract_flag_value};
use crate::admin::credentials::AdminCredentialManager;
use crate::config::SilkGateConfig;

const DEFAULT_NGINX_STATE_DIR: &str = "/var/lib/silkgate";
const DEFAULT_NGINX_CONF_PATH: &str = "/etc/nginx/nginx.conf";
const DEFAULT_NGINX_RUNTIME_DIR: &str = "/run/silkgate";
const SUPERVISOR_PATHS_FILENAME: &str = "supervisor-paths.json";

/// Persisted startup paths written by `silkgate nginx supervise` so subsequent `docker exec ... nginx -t / -s reload`
/// shim invocations inherit custom `--config`, `--out-dir`, and `-- nginx -c <path>` overrides.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSupervisorPaths {
    config_path: PathBuf,
    nginx_conf_path: PathBuf,
    output_dir: PathBuf,
}

/// Resolved CLI and environment paths for `silkgate nginx` subcommands.
#[derive(Debug, Clone)]
struct NginxRuntimeOptions {
    config_path: PathBuf,
    nginx_conf_path: PathBuf,
    socket_dir: PathBuf,
    output_dir: PathBuf,
    nginx_bin: PathBuf,
    auto_inject: bool,
    quiet: bool,
    print_conf: bool,
    extra_nginx_args: Vec<String>,
}

/// Dispatches `silkgate nginx <weave | supervise | healthcheck | help>`.
pub(super) async fn run_nginx_cli(rest: &[String]) -> ExitCode {
    let action = rest.first().map_or("help", String::as_str);
    let tail = rest.get(1..).unwrap_or(&[]);

    if matches!(action, "help" | "--help" | "-h") {
        print!("{}", nginx_usage_text());
        return ExitCode::SUCCESS;
    }

    let options = parse_nginx_runtime_options(tail, action != "supervise");
    match action {
        "weave" => run_weave_cli(&options),
        "supervise" => supervise::run_supervise(options).await,
        "healthcheck" => supervise::run_nginx_healthcheck(&options).await,
        other => {
            eprintln!("unknown `silkgate nginx` subcommand `{other}`");
            print!("{}", nginx_usage_text());
            ExitCode::FAILURE
        }
    }
}

fn run_weave_cli(options: &NginxRuntimeOptions) -> ExitCode {
    if let Err(err) = ensure_nginx_dropin_config(&options.config_path, &options.socket_dir) {
        eprintln!("silkgate-nginx config bootstrap failed: {err}");
        return ExitCode::FAILURE;
    }

    let config = match SilkGateConfig::from_file_with_env(&options.config_path) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("failed to load `{}`: {err}", options.config_path.display());
            return ExitCode::FAILURE;
        }
    };

    let admin_slug = if config.admin.enabled {
        match AdminCredentialManager::load_or_create(&config.admin_credentials_file()) {
            Ok((_manager, report)) => {
                admin::print_first_boot_admin_banner(&config, "http", &report);
                Some(report.entry_path)
            }
            Err(err) => {
                eprintln!("failed to load admin credentials: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let weave_opts = build_weave_options(options, &config, admin_slug);
    match weave_nginx_tree(&weave_opts) {
        Ok(summary) => {
            if options.print_conf {
                println!("{}", summary.woven_nginx_conf.display());
            } else if !options.quiet {
                println!(
                    "woven Nginx config ready at `{}` (injected_servers={}, skipped_servers={}, pid_file=`{}`)",
                    summary.woven_nginx_conf.display(),
                    summary.injected_servers,
                    summary.skipped_servers,
                    summary.pid_file.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("silkgate-nginx weave FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}

fn build_weave_options(
    options: &NginxRuntimeOptions,
    config: &SilkGateConfig,
    admin_entry_path: Option<String>,
) -> WeaveOptions {
    let unix_socket_path = config
        .server
        .unix_socket
        .clone()
        .unwrap_or_else(|| options.socket_dir.join("silkgate.sock"));
    WeaveOptions {
        nginx_conf_path: options.nginx_conf_path.clone(),
        output_dir: options.output_dir.clone(),
        unix_socket_path,
        admin_entry_path,
        auto_inject: options.auto_inject,
        enable_static_fast_bypass: can_fast_bypass_static_assets(config),
        enable_sdk_html_injection: config.security.auto_inject_sdk
            && config.has_any_dynamic_sig_route(),
    }
}

/// Initializes a persistent `silkgate.toml` (defaulting to `protection_mode = "observe"`) on first boot.
fn ensure_nginx_dropin_config(config_path: &Path, socket_dir: &Path) -> Result<(), String> {
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create `{}`: {err}", parent.display()))?;
    }
    fs::create_dir_all(socket_dir)
        .map_err(|err| format!("failed to create `{}`: {err}", socket_dir.display()))?;

    if config_path.is_file() {
        return Ok(());
    }

    let state_dir = config_path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(DEFAULT_NGINX_STATE_DIR));

    let initial_mode = match env::var("SILKGATE_INITIAL_MODE") {
        Ok(raw) if raw.trim().eq_ignore_ascii_case("enforce") => "enforce",
        _ => "observe",
    };

    let unix_socket = socket_dir.join("silkgate.sock");
    let rendered = format!(
        "\
# Auto-initialized by `silkgate-nginx` (persisted in `{state}`)
# Switch `Observe (Dry-Run)` -> `Enforce` anytime in the Web Admin Console on your Nginx port.

[server]
bind = \"127.0.0.1:18080\"
unix_socket = \"{sock}\"
target = \"http://127.0.0.1:80\"
preserve_host = true
trusted_proxies = [\"127.0.0.1/32\", \"::1/128\"]

[admin]
enabled = true
credentials_file = \"{state}/admin.cred\"
telemetry_file = \"{state}/telemetry.json\"
default_locale = \"auto\"

[security]
protection_mode = \"{initial_mode}\"
master_secret_file = \"{state}/master.key\"
cookie_name = \"__sg_pass\"
cookie_ttl_secs = 14400
spa_grace_secs = 300
strict_ip_binding = false
exempt_static_assets = true
verify_rate_limit_per_min = 0
allow_ips = []
deny_ips = []

[bots]
seo_engines = \"allow\"
social_previews = \"allow\"
social_preview_rpm = 12
ai_search = \"allow\"
ai_coding = \"challenge\"
ai_coding_rpm = 10
ai_training = \"deny\"
spoofed_bots = \"deny\"
emit_content_signals = false
verified_bot_cidrs = []
auto_sync_official_feeds = false
feed_refresh_secs = 43200
feeds_cache_file = \"{state}/bot-feeds-cache.json\"

[geoip]
asn_db_file = \"{state}/silkgate-asn.mmdb\"
country_db_file = \"{state}/silkgate-country.mmdb\"
escalate_datacenter_asn = true
escalate_asns = []
deny_asns = []

[gearbox]
enabled = false
sensitivity = \"balanced\"

[logging]
event_log = \"off\"
file = \"{state}/events.jsonl\"
max_file_size_mb = 10

[[routes]]
pattern = \"/*\"
level = \"silent\"
",
        state = state_dir.display(),
        sock = unix_socket.display(),
    );

    SilkGateConfig::from_toml_str(&rendered)
        .map_err(|err| format!("generated invalid bootstrap `silkgate.toml`: {err}"))?;
    fs::write(config_path, rendered)
        .map_err(|err| format!("failed to write `{}`: {err}", config_path.display()))?;
    Ok(())
}

fn persist_supervisor_paths(options: &NginxRuntimeOptions) {
    let record = PersistedSupervisorPaths {
        config_path: options.config_path.clone(),
        nginx_conf_path: options.nginx_conf_path.clone(),
        output_dir: options.output_dir.clone(),
    };
    let Ok(payload) = serde_json::to_vec(&record) else {
        return;
    };
    let runtime_dir = env_non_empty("SILKGATE_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from(DEFAULT_NGINX_RUNTIME_DIR), PathBuf::from);
    for dir in [&options.socket_dir, &runtime_dir] {
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(dir.join(SUPERVISOR_PATHS_FILENAME), &payload);
    }
}

fn clear_persisted_supervisor_paths(options: &NginxRuntimeOptions) {
    let runtime_dir = env_non_empty("SILKGATE_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from(DEFAULT_NGINX_RUNTIME_DIR), PathBuf::from);
    for dir in [&options.socket_dir, &runtime_dir] {
        let _ = fs::remove_file(dir.join(SUPERVISOR_PATHS_FILENAME));
    }
}

fn load_persisted_supervisor_paths(runtime_dir: &Path) -> Option<PersistedSupervisorPaths> {
    let raw = fs::read_to_string(runtime_dir.join(SUPERVISOR_PATHS_FILENAME)).ok()?;
    serde_json::from_str(&raw).ok()
}

fn parse_nginx_runtime_options(args: &[String], honor_persisted: bool) -> NginxRuntimeOptions {
    let runtime_dir = env_non_empty("SILKGATE_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from(DEFAULT_NGINX_RUNTIME_DIR), PathBuf::from);
    let persisted = honor_persisted
        .then(|| load_persisted_supervisor_paths(&runtime_dir))
        .flatten();
    resolve_nginx_runtime_options(args, persisted.as_ref(), env_non_empty)
}

fn resolve_nginx_runtime_options(
    args: &[String],
    persisted: Option<&PersistedSupervisorPaths>,
    env_lookup: impl Fn(&str) -> Option<String>,
) -> NginxRuntimeOptions {
    let split_pos = args.iter().position(|arg| arg == "--");
    let (own_args, extra_slice) = match split_pos {
        Some(idx) => (
            args.get(..idx).unwrap_or(&[]),
            args.get(idx.saturating_add(1)..).unwrap_or(&[]),
        ),
        None => (args, &[][..]),
    };

    let runtime_dir = env_lookup("SILKGATE_RUNTIME_DIR")
        .map_or_else(|| PathBuf::from(DEFAULT_NGINX_RUNTIME_DIR), PathBuf::from);
    let state_dir = env_lookup("SILKGATE_STATE_DIR")
        .map_or_else(|| PathBuf::from(DEFAULT_NGINX_STATE_DIR), PathBuf::from);

    // Explicit CLI flags win first; active supervisor paths win next over ambient container ENV defaults
    // so `docker exec ... nginx -t / -s reload` never reverts a startup `--config` / `-c` / `--out-dir` override.
    let config_path = extract_flag_value(own_args, "--config")
        .or_else(|| extract_flag_value(own_args, "-c"))
        .map(PathBuf::from)
        .or_else(|| persisted.map(|p| p.config_path.clone()))
        .or_else(|| env_lookup("SILKGATE_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| state_dir.join("silkgate.toml"));

    let nginx_conf_path = extract_flag_value(own_args, "--nginx-conf")
        .or_else(|| extract_flag_value(extra_slice, "-c"))
        .map(PathBuf::from)
        .or_else(|| persisted.map(|p| p.nginx_conf_path.clone()))
        .or_else(|| env_lookup("SILKGATE_NGINX_CONF").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_NGINX_CONF_PATH));

    let output_dir = extract_flag_value(own_args, "--out-dir")
        .map(PathBuf::from)
        .or_else(|| persisted.map(|p| p.output_dir.clone()))
        .or_else(|| env_lookup("SILKGATE_NGINX_OUT_DIR").map(PathBuf::from))
        .unwrap_or_else(|| runtime_dir.join("nginx"));
    let socket_dir = output_dir
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map_or_else(|| runtime_dir.clone(), Path::to_path_buf);

    let nginx_bin = extract_flag_value(own_args, "--nginx-bin")
        .or_else(|| env_lookup("SILKGATE_NGINX_BIN"))
        .map_or_else(resolve_real_nginx_binary, PathBuf::from);

    let auto_inject = env_lookup("SILKGATE_AUTO_INJECT").is_none_or(|val| {
        !matches!(
            val.to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        )
    });
    let print_conf = own_args.iter().any(|arg| arg == "--print-conf");
    let quiet = print_conf || own_args.iter().any(|arg| arg == "--quiet" || arg == "-q");

    NginxRuntimeOptions {
        config_path,
        nginx_conf_path,
        socket_dir,
        output_dir,
        nginx_bin,
        auto_inject,
        quiet,
        print_conf,
        extra_nginx_args: extra_slice.to_vec(),
    }
}

fn resolve_real_nginx_binary() -> PathBuf {
    for candidate in ["/usr/sbin/nginx", "/sbin/nginx"] {
        let path = Path::new(candidate);
        if path.is_file() {
            return path.to_path_buf();
        }
    }
    PathBuf::from("nginx")
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|val| val.trim().to_owned())
        .filter(|val| !val.is_empty())
}

pub(super) const fn nginx_usage_text() -> &'static str {
    "\
USAGE:
    silkgate nginx weave [--config <silkgate.toml>] [--nginx-conf </etc/nginx/nginx.conf>] [--out-dir </run/silkgate/nginx>]
    silkgate nginx supervise [--config <silkgate.toml>] [--nginx-conf </etc/nginx/nginx.conf>] [--nginx-bin </usr/sbin/nginx>] [-- <nginx args>]
    silkgate nginx healthcheck [--config <silkgate.toml>] [--out-dir </run/silkgate/nginx>]
"
}
