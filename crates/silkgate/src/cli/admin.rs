//! CLI operator commands (`silkgate admin <info | reset-password | rotate-path>`) and one-time
//! deployment credential banner formatting.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand};

use super::load_cli_config_or_default;
use crate::admin::credentials::{AdminBootstrapReport, AdminCredentialManager};
use crate::config::SilkGateConfig;

#[derive(Debug, Args)]
pub(super) struct AdminArgs {
    /// Path to `silkgate.toml`.
    #[arg(short = 'c', long = "config", global = true, value_name = "FILE")]
    pub(super) config: Option<PathBuf>,

    #[command(subcommand)]
    pub(super) action: Option<AdminAction>,
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub(super) enum AdminAction {
    /// Display Web Admin entrance URL, username, and hash store status.
    Info,
    /// Generate a fresh one-time Web Admin password (optionally rotating the secret sub-path).
    #[command(visible_alias = "reset", alias = "passwd")]
    ResetPassword {
        /// Also rotate the random secret entrance sub-path (`/<slug>/`).
        #[arg(long = "rotate-path")]
        rotate_path: bool,
    },
    /// Rotate only the random secret entrance sub-path without changing the password.
    RotatePath,
}

/// Executes `silkgate admin [info | reset-password | rotate-path]`.
pub(super) fn run_admin_cli(args: &AdminArgs) -> ExitCode {
    let config = match load_cli_config_or_default(args.config.as_deref()) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("admin command error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let credentials_path = config.admin_credentials_file();
    let scheme = if config.has_tls_configured() {
        "https"
    } else {
        "http"
    };

    match args.action.unwrap_or(AdminAction::Info) {
        AdminAction::Info => match AdminCredentialManager::load_or_create(&credentials_path) {
            Ok((_manager, report)) => {
                print!(
                    "{}",
                    render_admin_report(&config, scheme, &report, "Web Admin Entrance Info")
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!(
                    "failed to load admin credentials `{}`: {err}",
                    credentials_path.display()
                );
                ExitCode::FAILURE
            }
        },
        AdminAction::ResetPassword { rotate_path } => {
            match AdminCredentialManager::reset_on_disk(&credentials_path, rotate_path) {
                Ok(report) => {
                    print!(
                        "{}",
                        render_admin_report(
                            &config,
                            scheme,
                            &report,
                            "Web Admin Password Reset (SAVE NOW — SHOWN ONLY ONCE)",
                        )
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!(
                        "failed to reset admin credentials `{}`: {err}",
                        credentials_path.display()
                    );
                    ExitCode::FAILURE
                }
            }
        }
        AdminAction::RotatePath => {
            match AdminCredentialManager::rotate_path_only_on_disk(&credentials_path) {
                Ok(report) => {
                    print!(
                        "{}",
                        render_admin_report(
                            &config,
                            scheme,
                            &report,
                            "Web Admin Secret Sub-Path Rotated",
                        )
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!(
                        "failed to rotate admin sub-path `{}`: {err}",
                        credentials_path.display()
                    );
                    ExitCode::FAILURE
                }
            }
        }
    }
}

/// Prints the one-time deployment banner when `admin.cred` is newly created during `silkgate serve`.
pub(super) fn print_first_boot_admin_banner(
    config: &SilkGateConfig,
    scheme: &str,
    report: &AdminBootstrapReport,
) {
    if report.one_time_password.is_some() {
        print!(
            "{}",
            render_admin_report(
                config,
                scheme,
                report,
                "SilkGate Web Admin Initialized (SAVE NOW — PASSWORD SHOWN ONLY ONCE)",
            )
        );
    }
}

pub(super) fn render_admin_report(
    config: &SilkGateConfig,
    scheme: &str,
    report: &AdminBootstrapReport,
    heading: &str,
) -> String {
    let bind = config.bind_addr();
    let host_hint = if config.server.unix_socket.is_some()
        && (bind.starts_with("127.0.0.1:") || bind.starts_with("[::1]:"))
    {
        String::from("http(s)://<your-domain>")
    } else if bind.starts_with("0.0.0.0:") || bind.starts_with("[::]:") {
        let port = bind
            .rsplit_once(':')
            .map_or("8080", |(_, port_str)| port_str);
        match (scheme, port) {
            ("https", "443") | ("http", "80") => format!("{scheme}://<your-domain>"),
            _ => format!("{scheme}://<your-server-ip>:{port}"),
        }
    } else {
        format!("{scheme}://{bind}")
    };

    let mut out = String::with_capacity(512);
    let _ = writeln!(
        out,
        "===================================================================="
    );
    let _ = writeln!(out, "  {heading}");
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------"
    );
    if config.admin.enabled {
        let _ = writeln!(out, "  Admin URL   : {host_hint}{}/", report.entry_path);
        let _ = writeln!(out, "  Secret Path : {}/", report.entry_path);
    } else {
        let _ = writeln!(out, "  Admin URL   : disabled ([admin] enabled = false)");
    }
    let _ = writeln!(out, "  Username    : {}", report.username);
    if let Some(one_time_password) = &report.one_time_password {
        let _ = writeln!(out, "  Password    : {}", one_time_password.as_str());
    } else {
        let _ = writeln!(
            out,
            "  Password    : [Salted PBKDF2-HMAC-SHA384 hash stored; rotate in Web Admin -> Change password or run `silkgate admin reset-password`]"
        );
    }
    let _ = writeln!(
        out,
        "  Hash Store  : {} (0600, zero plaintext)",
        report.credentials_file.display()
    );
    let _ = writeln!(
        out,
        "===================================================================="
    );
    out
}

#[cfg(test)]
pub(super) const fn admin_usage_text() -> &'static str {
    "\
USAGE:
    silkgate admin info [--config <silkgate.toml>]
    silkgate admin reset-password [--config <silkgate.toml>] [--rotate-path]
    silkgate admin rotate-path [--config <silkgate.toml>]
"
}
