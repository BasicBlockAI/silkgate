//! Command-line subcommands (`serve`, `admin`, `check`, `healthcheck`, `init`, `nginx`, `geoip update`, `bots sync`, `top`, `version`, `help`).

mod admin;
mod init;
mod nginx;
mod serve;
mod top;

#[cfg(test)]
mod tests_cli;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::config::SilkGateConfig;
use crate::proxy::bot_feeds::BotFeedManager;
use crate::proxy::geoip_update::update_public_mmdb_databases;
use crate::proxy::healthcheck::check_gateway_health;
use crate::proxy::listener::load_rustls_server_config;

/// Executes the parsed CLI invocation and returns an OS [`ExitCode`].
pub async fn run_cli(args: &[String]) -> ExitCode {
    let subcommand = args.first().map_or("serve", String::as_str);
    let rest = args.get(1..).unwrap_or(&[]);
    match subcommand {
        "serve" => serve::run_serve(rest).await,
        "admin" => admin::run_admin_cli(rest),
        "check" => run_check(rest),
        "healthcheck" | "--healthcheck" => run_healthcheck(rest).await,
        "init" => init::run_init(rest),
        "nginx" => nginx::run_nginx_cli(rest).await,
        "geoip" => run_geoip(rest).await,
        "bots" => run_bots(rest).await,
        "top" => top::run_top(rest).await,
        "version" | "--version" | "-V" => {
            println!("silkgate {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        "help" | "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("error: unknown command `{other}` (run `silkgate --help` for usage)");
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!(
        "\
SilkGate {} — Ultra-Lightweight AI & Bot Traffic Gateway

USAGE:
    silkgate serve [--config <silkgate.toml>]
    silkgate admin <info | reset-password | rotate-path> [--config <silkgate.toml>]
    silkgate check [--config <silkgate.toml>]
    silkgate healthcheck [--config <silkgate.toml>]
    silkgate init <--nginx | --caddy | --traefik>
    silkgate nginx <weave | supervise | healthcheck> [options]
    silkgate geoip update [--config <silkgate.toml>] [--base-url <url>]
    silkgate bots sync [--config <silkgate.toml>]
    silkgate top [--config <silkgate.toml>] [--admin <http://127.0.0.1:8080/<slug>>] [--token <bearer>] [--insecure] [--once]
    silkgate version",
        env!("CARGO_PKG_VERSION")
    );
}

fn load_cli_config_or_default(args: &[String]) -> Result<SilkGateConfig, String> {
    match resolve_config_path(args) {
        Some(path) => SilkGateConfig::from_file_with_env(&path)
            .map_err(|err| format!("failed to load `{}`: {err}", path.display())),
        None => SilkGateConfig::default_local_with_env()
            .map_err(|err| format!("invalid environment configuration: {err}")),
    }
}

async fn run_geoip(rest: &[String]) -> ExitCode {
    if rest.first().map(String::as_str) != Some("update") {
        eprintln!("usage: silkgate geoip update [--config <silkgate.toml>] [--base-url <url>]");
        return ExitCode::FAILURE;
    }
    let tail = rest.get(1..).unwrap_or(&[]);
    let config = match load_cli_config_or_default(tail) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };
    let base_url = extract_flag_value(tail, "--base-url");

    match update_public_mmdb_databases(&config.geoip, base_url.as_deref()).await {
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

async fn run_bots(rest: &[String]) -> ExitCode {
    if rest.first().map(String::as_str) != Some("sync") {
        eprintln!("usage: silkgate bots sync [--config <silkgate.toml>]");
        return ExitCode::FAILURE;
    }
    let tail = rest.get(1..).unwrap_or(&[]);
    let config = match load_cli_config_or_default(tail) {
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

pub(super) fn extract_flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().cloned();
        }
        if let Some(val) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(val.to_owned());
        }
    }
    None
}

pub(super) fn resolve_config_path(args: &[String]) -> Option<PathBuf> {
    if let Some(explicit) =
        extract_flag_value(args, "--config").or_else(|| extract_flag_value(args, "-c"))
    {
        return Some(PathBuf::from(explicit));
    }
    let default_path = Path::new("silkgate.toml");
    default_path.is_file().then(|| default_path.to_path_buf())
}

fn run_check(args: &[String]) -> ExitCode {
    let path = extract_flag_value(args, "--config")
        .or_else(|| extract_flag_value(args, "-c"))
        .map_or_else(|| PathBuf::from("silkgate.toml"), PathBuf::from);

    let config = match SilkGateConfig::from_file_with_env(&path) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("configuration check FAILED (`{}`): {err}", path.display());
            return ExitCode::FAILURE;
        }
    };

    if let Some((cert, key)) = config.tls.files()
        && let Err(err) = load_rustls_server_config(cert, key)
    {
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
        "configuration OK (`{}`: proxy={}, upstream={}, routes={}, mode={}, admin_subpath={subpath_status}, event_log={}, geoip={geoip_status})",
        path.display(),
        config.bind_addr(),
        config.upstream_target(),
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

async fn run_healthcheck(args: &[String]) -> ExitCode {
    let config = match load_cli_config_or_default(args) {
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
