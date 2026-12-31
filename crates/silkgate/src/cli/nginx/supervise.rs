//! In-process `SilkGate` + `Nginx` dual-daemon supervisor, live secret-path reloader, and container healthcheck.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use tokio::process::{Child, Command};

use super::guard_templates::can_fast_bypass_static_assets;
use super::weave::{WeaveOptions, WeaveSummary, weave_nginx_tree, write_server_guard_conf};
use super::{
    NginxRuntimeOptions, build_weave_options, clear_persisted_supervisor_paths,
    ensure_nginx_dropin_config, persist_supervisor_paths,
};
use crate::cli::serve::{RunningGateway, arm_unix_signal_streams, start_gateway_listeners};
use crate::config::{ConfigStore, SilkGateConfig};
use crate::proxy::healthcheck::check_gateway_health;

const CREDENTIAL_PATH_POLL_INTERVAL: Duration = Duration::from_secs(2);
const NGINX_SHUTDOWN_GRACE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveWeaveFingerprint {
    admin_slug: Option<String>,
    static_fast_bypass: bool,
    sdk_html_injection: bool,
}

struct SupervisorPathsCleanupGuard<'a>(&'a NginxRuntimeOptions);

impl Drop for SupervisorPathsCleanupGuard<'_> {
    fn drop(&mut self) {
        clear_persisted_supervisor_paths(self.0);
    }
}

/// Supervises in-process `SilkGate` listeners alongside the official `Nginx` master daemon.
pub(super) async fn run_supervise(options: NginxRuntimeOptions) -> ExitCode {
    if let Err(err) = ensure_nginx_dropin_config(&options.config_path, &options.socket_dir) {
        eprintln!("silkgate-nginx bootstrap error: {err}");
        return ExitCode::FAILURE;
    }
    persist_supervisor_paths(&options);
    let _paths_cleanup = SupervisorPathsCleanupGuard(&options);

    let store = match ConfigStore::from_file_with_env(options.config_path.clone()) {
        Ok(loaded) => std::sync::Arc::new(loaded),
        Err(err) => {
            eprintln!("failed to load `{}`: {err}", options.config_path.display());
            return ExitCode::FAILURE;
        }
    };

    let signal_handles = arm_unix_signal_streams();
    let gateway = match start_gateway_listeners(store, 0o666).await {
        Ok(running) => running,
        Err(code) => return code,
    };

    let initial_snapshot = gateway.store.load();
    let mut active_state = ActiveWeaveFingerprint {
        admin_slug: initial_snapshot
            .admin
            .enabled
            .then(|| gateway.runtime.admin_creds.entry_path()),
        static_fast_bypass: can_fast_bypass_static_assets(&initial_snapshot),
        sdk_html_injection: initial_snapshot.security.auto_inject_sdk
            && initial_snapshot.has_any_dynamic_sig_route(),
    };
    let weave_opts =
        build_weave_options(&options, &initial_snapshot, active_state.admin_slug.clone());
    drop(initial_snapshot);

    let weave_summary = match weave_and_validate_nginx(&options.nginx_bin, &weave_opts).await {
        Ok(summary) => summary,
        Err(err) => {
            eprintln!("silkgate-nginx configuration weave/validation failed: {err}");
            gateway.shutdown_and_flush().await;
            return ExitCode::FAILURE;
        }
    };

    println!(
        "silkgate-nginx wove {} HTTP server(s) ({} skipped) -> `{}`",
        weave_summary.injected_servers,
        weave_summary.skipped_servers,
        weave_summary.woven_nginx_conf.display()
    );

    let mut nginx_child = match spawn_nginx_master(
        &options.nginx_bin,
        &weave_summary.woven_nginx_conf,
        &options.extra_nginx_args,
    ) {
        Ok(child) => child,
        Err(err) => {
            eprintln!(
                "failed to spawn Nginx master (`{}`): {err}",
                options.nginx_bin.display()
            );
            gateway.shutdown_and_flush().await;
            return ExitCode::FAILURE;
        }
    };

    let exit_code = supervise_event_loop(
        signal_handles,
        &gateway,
        &mut nginx_child,
        &options,
        &weave_summary.woven_nginx_conf,
        &mut active_state,
    )
    .await;

    gateway.shutdown_and_flush().await;
    exit_code
}

/// Verifies both local `SilkGate` listeners (`TCP` + `UnixSocket`) and the `Nginx` master PID.
pub(super) async fn run_nginx_healthcheck(options: &NginxRuntimeOptions) -> ExitCode {
    let config = match SilkGateConfig::from_file_with_env(&options.config_path) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!(
                "silkgate-nginx healthcheck FAILED (config `{}`): {err}",
                options.config_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let gateway_endpoint = match check_gateway_health(&config).await {
        Ok(endpoint) => endpoint,
        Err(err) => {
            eprintln!("silkgate-nginx healthcheck FAILED (gateway): {err}");
            return ExitCode::FAILURE;
        }
    };

    let pid_file = resolve_woven_pid_file(&options.output_dir);
    match check_nginx_master_alive(&pid_file) {
        Ok(pid) => {
            println!("silkgate-nginx healthcheck OK (gateway={gateway_endpoint}, nginx_pid={pid})");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!(
                "silkgate-nginx healthcheck FAILED (nginx pid `{}`): {err}",
                pid_file.display()
            );
            ExitCode::FAILURE
        }
    }
}

async fn weave_and_validate_nginx(
    nginx_bin: &Path,
    weave_opts: &WeaveOptions,
) -> Result<WeaveSummary, String> {
    let summary = weave_nginx_tree(weave_opts).map_err(|err| err.to_string())?;
    run_nginx_config_test(nginx_bin, &summary.woven_nginx_conf).await?;
    Ok(summary)
}

pub(super) async fn run_nginx_config_test(
    nginx_bin: &Path,
    woven_conf: &Path,
) -> Result<(), String> {
    let output = Command::new(nginx_bin)
        .arg("-t")
        .arg("-c")
        .arg(woven_conf)
        .output()
        .await
        .map_err(|err| format!("failed to execute `{}` -t: {err}", nginx_bin.display()))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);
    Err(format!(
        "`{} -t -c {}` exited with {}:\n{}{}",
        nginx_bin.display(),
        woven_conf.display(),
        output.status,
        stderr.trim(),
        if stdout.trim().is_empty() {
            String::new()
        } else {
            format!("\n{}", stdout.trim())
        }
    ))
}

fn spawn_nginx_master(
    nginx_bin: &Path,
    woven_conf: &Path,
    extra_args: &[String],
) -> Result<Child, std::io::Error> {
    let mut cmd = Command::new(nginx_bin);
    cmd.arg("-c").arg(woven_conf);

    let sanitized_args = strip_conflicting_nginx_flags(extra_args);
    let has_daemon_off = sanitized_args.iter().any(|arg| arg.contains("daemon off"));
    if !has_daemon_off {
        cmd.arg("-g").arg("daemon off;");
    }
    cmd.args(sanitized_args);
    cmd.spawn()
}

fn strip_conflicting_nginx_flags(extra_args: &[String]) -> Vec<String> {
    let mut filtered = Vec::new();
    let mut iter = extra_args.iter();
    if let Some(first) = iter.next() {
        let base = Path::new(first)
            .file_name()
            .and_then(|os| os.to_str())
            .unwrap_or(first.as_str());
        if base != "nginx" && base != "nginx-debug" {
            if first == "-c" {
                let _ = iter.next();
            } else {
                filtered.push(first.clone());
            }
        }
    }
    while let Some(arg) = iter.next() {
        if arg == "-c" {
            let _ = iter.next();
        } else {
            filtered.push(arg.clone());
        }
    }
    filtered
}

async fn supervise_event_loop(
    signals: crate::cli::serve::ArmedSignals,
    gateway: &RunningGateway,
    nginx_child: &mut Child,
    options: &NginxRuntimeOptions,
    woven_conf: &Path,
    active_state: &mut ActiveWeaveFingerprint,
) -> ExitCode {
    #[cfg(unix)]
    {
        use crate::cli::serve::recv_optional_signal;

        let mut maybe_sigterm = signals.sigterm;
        let mut maybe_sigquit = signals.sigquit;
        let mut maybe_sighup = signals.sighup;
        let mut failed_rx = gateway.listener_failed_rx.clone();
        let mut poll_ticker = tokio::time::interval(CREDENTIAL_PATH_POLL_INTERVAL);
        poll_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                changed = failed_rx.changed() => {
                    if changed.is_ok() && *failed_rx.borrow() {
                        gracefully_stop_nginx(&options.nginx_bin, woven_conf, nginx_child).await;
                        return ExitCode::FAILURE;
                    }
                }
                status_res = nginx_child.wait() => {
                    match status_res {
                        Ok(status) => {
                            eprintln!("silkgate-nginx: Nginx master exited unexpectedly ({status}); shutting down container");
                        }
                        Err(err) => {
                            eprintln!("silkgate-nginx: failed waiting on Nginx master ({err}); shutting down container");
                        }
                    }
                    return ExitCode::FAILURE;
                }
                _ = tokio::signal::ctrl_c() => {
                    gracefully_stop_nginx(&options.nginx_bin, woven_conf, nginx_child).await;
                    return ExitCode::SUCCESS;
                }
                () = recv_optional_signal(&mut maybe_sigterm) => {
                    gracefully_stop_nginx(&options.nginx_bin, woven_conf, nginx_child).await;
                    return ExitCode::SUCCESS;
                }
                () = recv_optional_signal(&mut maybe_sigquit) => {
                    gracefully_stop_nginx(&options.nginx_bin, woven_conf, nginx_child).await;
                    return ExitCode::SUCCESS;
                }
                () = recv_optional_signal(&mut maybe_sighup) => {
                    gateway.reload_from_disk();
                    reload_woven_nginx(gateway, options, woven_conf, active_state, true).await;
                }
                _ = poll_ticker.tick() => {
                    let latest_cfg = gateway.store.load();
                    let desired = ActiveWeaveFingerprint {
                        admin_slug: latest_cfg
                            .admin
                            .enabled
                            .then(|| gateway.runtime.admin_creds.entry_path()),
                        static_fast_bypass: can_fast_bypass_static_assets(&latest_cfg),
                        sdk_html_injection: latest_cfg.security.auto_inject_sdk
                            && latest_cfg.has_any_dynamic_sig_route(),
                    };
                    drop(latest_cfg);
                    if desired != *active_state {
                        let full_reweave = desired.static_fast_bypass != active_state.static_fast_bypass;
                        reload_woven_nginx(gateway, options, woven_conf, active_state, full_reweave).await;
                    }
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (signals, gateway, options, woven_conf, active_state);
        let _ = tokio::signal::ctrl_c().await;
        let _ = nginx_child.kill().await;
        ExitCode::SUCCESS
    }
}

#[cfg(unix)]
async fn reload_woven_nginx(
    gateway: &RunningGateway,
    options: &NginxRuntimeOptions,
    woven_conf: &Path,
    active_state: &mut ActiveWeaveFingerprint,
    full_reweave: bool,
) {
    let snapshot = gateway.store.load();
    let desired = ActiveWeaveFingerprint {
        admin_slug: snapshot
            .admin
            .enabled
            .then(|| gateway.runtime.admin_creds.entry_path()),
        static_fast_bypass: can_fast_bypass_static_assets(&snapshot),
        sdk_html_injection: snapshot.security.auto_inject_sdk
            && snapshot.has_any_dynamic_sig_route(),
    };
    let weave_result = if full_reweave {
        let weave_opts = build_weave_options(options, &snapshot, desired.admin_slug.clone());
        weave_nginx_tree(&weave_opts)
            .map(|_| ())
            .map_err(|err| err.to_string())
    } else {
        write_server_guard_conf(
            &options.output_dir,
            desired.admin_slug.as_deref(),
            desired.sdk_html_injection,
        )
        .map(|_| ())
        .map_err(|err| err.to_string())
    };
    drop(snapshot);

    if let Err(err) = weave_result {
        eprintln!("silkgate-nginx reload skipped (weave error): {err}");
        return;
    }
    if let Err(err) = run_nginx_config_test(&options.nginx_bin, woven_conf).await {
        eprintln!("silkgate-nginx reload rejected (`nginx -t` failed): {err}");
        return;
    }
    match Command::new(&options.nginx_bin)
        .arg("-c")
        .arg(woven_conf)
        .arg("-s")
        .arg("reload")
        .output()
        .await
    {
        Ok(out) if out.status.success() => {
            *active_state = desired;
            println!("silkgate-nginx reloaded Nginx configuration cleanly");
        }
        Ok(out) => {
            eprintln!(
                "silkgate-nginx `nginx -s reload` failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Err(err) => {
            eprintln!("silkgate-nginx failed to invoke `nginx -s reload`: {err}");
        }
    }
}

#[cfg(unix)]
async fn gracefully_stop_nginx(nginx_bin: &Path, woven_conf: &Path, nginx_child: &mut Child) {
    let _ = Command::new(nginx_bin)
        .arg("-c")
        .arg(woven_conf)
        .arg("-s")
        .arg("quit")
        .output()
        .await;

    if tokio::time::timeout(NGINX_SHUTDOWN_GRACE_TIMEOUT, nginx_child.wait())
        .await
        .is_err()
    {
        let _ = nginx_child.kill().await;
        let _ = nginx_child.wait().await;
    }
}

fn resolve_woven_pid_file(output_dir: &Path) -> PathBuf {
    let meta_path = output_dir.join("meta.json");
    if let Ok(raw) = fs::read_to_string(&meta_path)
        && let Ok(summary) = serde_json::from_str::<WeaveSummary>(&raw)
        && summary.pid_file.is_file()
    {
        return summary.pid_file;
    }
    for candidate in ["/var/run/nginx.pid", "/run/nginx.pid"] {
        let path = Path::new(candidate);
        if path.is_file() {
            return path.to_path_buf();
        }
    }
    PathBuf::from("/var/run/nginx.pid")
}

fn check_nginx_master_alive(pid_file: &Path) -> Result<u32, String> {
    let raw = fs::read_to_string(pid_file)
        .map_err(|err| format!("cannot read `{}`: {err}", pid_file.display()))?;
    let pid: u32 = raw
        .trim()
        .parse()
        .map_err(|err| format!("invalid PID `{}`: {err}", raw.trim()))?;
    if pid == 0 {
        return Err(String::from("PID in nginx.pid cannot be 0"));
    }

    #[cfg(target_os = "linux")]
    {
        let proc_stat = PathBuf::from(format!("/proc/{pid}/stat"));
        let stat_text =
            fs::read_to_string(&proc_stat).map_err(|_| format!("process {pid} is not running"))?;
        if let Some((_, after_comm)) = stat_text.rsplit_once(')')
            && after_comm.trim_start().starts_with('Z')
        {
            return Err(format!("process {pid} is a defunct zombie"));
        }
    }
    Ok(pid)
}
