//! CLI operator commands (`silkgate admin <info | reset-password | rotate-path>`) and one-time
//! deployment credential banner formatting.

use std::fmt::Write as _;
use std::process::ExitCode;

use super::load_cli_config_or_default;
use crate::admin::credentials::{AdminBootstrapReport, AdminCredentialManager};
use crate::config::SilkGateConfig;

/// Executes `silkgate admin <info | reset-password | rotate-path>`.
pub(super) fn run_admin_cli(rest: &[String]) -> ExitCode {
    let action = rest.first().map_or("info", String::as_str);
    let tail = rest.get(1..).unwrap_or(&[]);

    if matches!(action, "help" | "--help" | "-h") {
        print!("{}", admin_usage_text());
        return ExitCode::SUCCESS;
    }

    let config = match load_cli_config_or_default(tail) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("admin command error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let credentials_path = config.admin_credentials_file();
    let scheme = if config.tls.files().is_some() {
        "https"
    } else {
        "http"
    };

    match action {
        "info" => match AdminCredentialManager::load_or_create(&credentials_path) {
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
        "reset-password" | "reset" | "passwd" => {
            let rotate_path = tail.iter().any(|arg| arg == "--rotate-path");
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
        "rotate-path" => {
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
        other => {
            eprintln!("unknown `silkgate admin` subcommand `{other}`");
            print!("{}", admin_usage_text());
            ExitCode::FAILURE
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

pub(super) const fn admin_usage_text() -> &'static str {
    "\
USAGE:
    silkgate admin info [--config <silkgate.toml>]
    silkgate admin reset-password [--config <silkgate.toml>] [--rotate-path]
    silkgate admin rotate-path [--config <silkgate.toml>]
"
}
