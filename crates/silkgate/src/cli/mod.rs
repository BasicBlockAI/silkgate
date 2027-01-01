//! Command-line interface (`serve`, `admin`, `check`, `healthcheck`, `init`, `nginx`,
//! `geoip update`, `bots sync`, `top`, `version`) parsed and validated via [`clap`].

mod admin;
mod init;
mod nginx;
mod serve;
mod top;

#[cfg(test)]
mod tests_cli;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{Args, Parser, Subcommand};

use self::admin::{AdminArgs, run_admin_cli};
use self::init::{InitArgs, run_init};
use self::nginx::{NginxArgs, run_nginx_subcommand};
use self::top::{TopArgs, run_top};
use crate::config::SilkGateConfig;
use crate::proxy::bot_feeds::BotFeedManager;
use crate::proxy::geoip_update::update_public_mmdb_databases;
use crate::proxy::healthcheck::check_gateway_health;
use crate::proxy::sni_tls::load_gateway_rustls_server_config;

#[derive(Debug, Parser)]
#[command(
    name = "silkgate",
    version,
    about = "SilkGate — Ultra-Lightweight AI & Bot Traffic Gateway",
    args_conflicts_with_subcommands = true
)]
struct Cli {
    /// Path to `silkgate.toml` when running default `serve` (or `--healthcheck`) without a subcommand.
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    config: Option<PathBuf>,

    /// Legacy top-level alias for `silkgate healthcheck`.
    #[arg(long = "healthcheck", hide = true)]
    healthcheck: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    #[command(about = "Start the SilkGate reverse-proxy / ForwardAuth gateway daemon")]
    Serve(ConfigFileArgs),
    #[command(about = "Inspect or rotate Web Admin credentials and secret entrance sub-path")]
    Admin(AdminArgs),
    #[command(
        about = "Validate silkgate.toml syntax, policy invariants, and TLS certificate chains"
    )]
    Check(ConfigFileArgs),
    #[command(about = "Probe the active local gateway /__silkgate/healthz listener")]
    Healthcheck(ConfigFileArgs),
    #[command(about = "Print ready-to-paste ForwardAuth snippets (--nginx, --caddy, or --traefik)")]
    Init(InitArgs),
    #[command(about = "Drop-in silkgate-nginx container configuration weaver and supervisor")]
    Nginx(NginxArgs),
    #[command(about = "Download or refresh offline ASN & Country MMDB databases")]
    Geoip(GeoipArgs),
    #[command(about = "Synchronize remote crawler IP/CIDR allowlist feeds")]
    Bots(BotsArgs),
    #[command(about = "Launch the live terminal telemetry dashboard")]
    Top(TopArgs),
    #[command(about = "Print the silkgate binary version")]
    Version,
}

#[derive(Debug, Clone, Default, Args)]
pub(super) struct ConfigFileArgs {
    /// Path to `silkgate.toml` (defaults to `./silkgate.toml` when present).
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    pub(super) config: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct GeoipArgs {
    #[command(subcommand)]
    action: GeoipAction,
}

#[derive(Debug, Subcommand)]
enum GeoipAction {
    /// Download and verify fresh ASN and Country `.mmdb` databases.
    Update {
        /// Path to `silkgate.toml`.
        #[arg(short = 'c', long = "config", value_name = "FILE")]
        config: Option<PathBuf>,
        /// Optional mirror base URL overriding the default public `MMDB` mirror.
        #[arg(long = "base-url", value_name = "URL")]
        base_url: Option<String>,
    },
}

#[derive(Debug, Args)]
struct BotsArgs {
    #[command(subcommand)]
    action: BotsAction,
}

#[derive(Debug, Subcommand)]
enum BotsAction {
    /// Fetch and atomically cache remote verified crawler CIDR feeds.
    Sync(ConfigFileArgs),
}

/// Parses `args` (excluding `argv[0]`) with [`clap`] and executes the selected command.
pub async fn run_cli(args: &[String]) -> ExitCode {
    let parsed = match Cli::try_parse_from(
        std::iter::once("silkgate").chain(args.iter().map(String::as_str)),
    ) {
        Ok(cli) => cli,
        Err(err) => return render_clap_error(&err),
    };

    match parsed.command {
        Some(Commands::Serve(cfg)) => serve::run_serve(cfg.config.as_deref()).await,
        Some(Commands::Admin(admin_args)) => run_admin_cli(&admin_args),
        Some(Commands::Check(cfg)) => run_check(cfg.config.as_deref()),
        Some(Commands::Healthcheck(cfg)) => run_healthcheck(cfg.config.as_deref()).await,
        Some(Commands::Init(init_args)) => run_init(init_args),
        Some(Commands::Nginx(nginx_args)) => run_nginx_subcommand(nginx_args).await,
        Some(Commands::Geoip(GeoipArgs {
            action: GeoipAction::Update { config, base_url },
        })) => run_geoip_update(config.as_deref(), base_url.as_deref()).await,
        Some(Commands::Bots(BotsArgs {
            action: BotsAction::Sync(cfg),
        })) => run_bots_sync(cfg.config.as_deref()).await,
        Some(Commands::Top(top_args)) => run_top(&top_args).await,
        Some(Commands::Version) => {
            println!("silkgate {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        None if parsed.healthcheck => run_healthcheck(parsed.config.as_deref()).await,
        None => serve::run_serve(parsed.config.as_deref()).await,
    }
}

pub(super) fn render_clap_error(err: &clap::Error) -> ExitCode {
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        print!("{err}");
        ExitCode::SUCCESS
    } else {
        eprint!("{err}");
        ExitCode::FAILURE
    }
}

pub(super) fn resolve_optional_config_path(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    let default_path = Path::new("silkgate.toml");
    default_path.is_file().then(|| default_path.to_path_buf())
}

pub(super) fn load_cli_config_or_default(
    explicit: Option<&Path>,
) -> Result<SilkGateConfig, String> {
    match resolve_optional_config_path(explicit) {
        Some(path) => SilkGateConfig::from_file_with_env(&path)
            .map_err(|err| format!("failed to load `{}`: {err}", path.display())),
        None => SilkGateConfig::default_local_with_env()
            .map_err(|err| format!("invalid environment configuration: {err}")),
    }
}

async fn run_geoip_update(explicit_config: Option<&Path>, base_url: Option<&str>) -> ExitCode {
    let config = match load_cli_config_or_default(explicit_config) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    match update_public_mmdb_databases(&config.geoip, base_url).await {
        Ok(report) => {
            println!(
                "updated ASN MMDB `{}` ({} bytes, sha256={})",
                config.geoip.asn_db_file.display(),
                report.asn_bytes,
                report.asn_sha256
            );
            println!(
                "updated Country MMDB `{}` ({} bytes, sha256={})",
                config.geoip.country_db_file.display(),
                report.country_bytes,
                report.country_sha256
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("geoip update error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_bots_sync(explicit_config: Option<&Path>) -> ExitCode {
    let config = match load_cli_config_or_default(explicit_config) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let manager = BotFeedManager::from_config(&config.bots);
    let status = manager.sync_now().await;
    if let Some(err) = status.last_error {
        eprintln!("bot feed sync error: {err}");
        return ExitCode::FAILURE;
    }
    println!(
        "synced {} remote bot feed(s): {} validated CIDR prefixes cached at `{}`",
        status.configured_feeds,
        status.synced_prefixes,
        config.bots.feeds_cache_file.display()
    );
    ExitCode::SUCCESS
}

fn run_check(explicit_config: Option<&Path>) -> ExitCode {
    let path = explicit_config.map_or_else(|| PathBuf::from("silkgate.toml"), Path::to_path_buf);

    let config = match SilkGateConfig::from_file_with_env(&path) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("configuration check FAILED (`{}`): {err}", path.display());
            return ExitCode::FAILURE;
        }
    };

    if let Err(err) = load_gateway_rustls_server_config(&config) {
        eprintln!("TLS check FAILED: {err}");
        return ExitCode::FAILURE;
    }

    println!("{}", format_check_summary(&path, &config));
    ExitCode::SUCCESS
}

pub(super) fn format_check_summary(path: &Path, config: &SilkGateConfig) -> String {
    let geoip_ready = config.geoip.asn_db_file.is_file() && config.geoip.country_db_file.is_file();
    let geoip_status = if geoip_ready {
        "ready"
    } else {
        "not-installed (optional: `silkgate geoip update`)"
    };
    let subpath_status = if config.admin.enabled {
        "enabled"
    } else {
        "disabled"
    };
    format!(
        "configuration OK (`{}`: proxy={}, upstream={}, sites={}, routes={}, mode={}, admin_subpath={subpath_status}, event_log={}, geoip={geoip_status})",
        path.display(),
        config.bind_addr(),
        config.upstream_target(),
        config.sites.len(),
        config.routes.len(),
        config.security.protection_mode.as_str(),
        config.logging.event_log.as_str(),
    )
}

pub(super) fn format_socket_bind_error(
    listener_role: &str,
    bind_addr: &str,
    err: &std::io::Error,
) -> String {
    let hint = match err.kind() {
        std::io::ErrorKind::AddrInUse => {
            " (hint: another process is already using this address/port; check running services or update `silkgate.toml`)"
        }
        std::io::ErrorKind::PermissionDenied => {
            " (hint: ports below 1024 require `CAP_NET_BIND_SERVICE` on Linux, or bind an unprivileged port like `:8080`)"
        }
        _ => "",
    };
    format!("failed to bind {listener_role} listener `{bind_addr}`: {err}{hint}")
}

async fn run_healthcheck(explicit_config: Option<&Path>) -> ExitCode {
    let config = match load_cli_config_or_default(explicit_config) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("healthcheck FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    match check_gateway_health(&config).await {
        Ok(endpoint) => {
            println!("healthcheck OK ({endpoint})");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("healthcheck FAILED: {err}");
            ExitCode::FAILURE
        }
    }
}
