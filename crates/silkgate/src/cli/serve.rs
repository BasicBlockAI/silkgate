//! Gateway daemon startup (`silkgate serve`), socket listener orchestration, and Unix `SIGHUP`/`SIGTERM`/`SIGQUIT` handling.

use std::process::ExitCode;
use std::sync::Arc;

use arc_swap::ArcSwap;
use rustls::ServerConfig as RustlsServerConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;

use super::{admin, format_socket_bind_error, resolve_config_path};
use crate::admin::credentials::{AdminBootstrapReport, AdminCredentialManager};
use crate::admin::telemetry_store::{TelemetrySnapshotStore, spawn_telemetry_flush_loop};
use crate::config::{ConfigError, ConfigStore, MasterSecret, SilkGateConfig};
use crate::core::metrics::GatewayMetrics;
use crate::proxy::bot_feeds::spawn_bot_feed_sync_loop;
use crate::proxy::fcrdns::FcrDnsVerifier;
use crate::proxy::handlers::ProxyRuntime;
use crate::proxy::listener::serve_reloadable_tcp_listener;
use crate::proxy::sni_tls::{ListenerTlsReloadHandle, load_gateway_rustls_server_config};

/// Active in-process `SilkGate` listener fleet shared between `silkgate serve` and `silkgate nginx supervise`.
pub(super) struct RunningGateway {
    pub(super) store: Arc<ConfigStore>,
    pub(super) runtime: Arc<ProxyRuntime>,
    pub(super) metrics: Arc<GatewayMetrics>,
    pub(super) telemetry_store: Arc<TelemetrySnapshotStore>,
    pub(super) tls_holder: Option<Arc<ArcSwap<RustlsServerConfig>>>,
    pub(super) listener_failed_rx: watch::Receiver<bool>,
    shutdown_tx: watch::Sender<bool>,
    join_handles: Vec<tokio::task::JoinHandle<()>>,
}

impl RunningGateway {
    /// Atomically reloads `silkgate.toml`, `GeoIP` databases, `admin.cred`, and TLS certificates from disk.
    ///
    /// Replacement TLS certificate chains are parsed and verified *before* committing the new
    /// [`SilkGateConfig`] snapshot so a broken PEM file never leaves `[[sites]]` half-updated.
    pub(super) fn reload_from_disk(&self) {
        let tls_active = self.tls_holder.is_some();
        match self
            .store
            .reload_from_disk_with(|candidate| prepare_reloadable_tls_config(tls_active, candidate))
        {
            Ok((fresh, maybe_fresh_tls)) => {
                if let (Some(tls_swap), Some(fresh_tls)) =
                    (self.tls_holder.as_deref(), maybe_fresh_tls)
                {
                    tls_swap.store(fresh_tls);
                }
                self.runtime.geoip.reload_if_changed(&fresh.geoip);
                self.runtime
                    .bot_feeds
                    .reconcile_configured_specs(&fresh.bots);
                self.runtime.admin_creds.reload_from_disk();
                println!(
                    "reloaded configuration via SIGHUP (upstream={}, sites={}, routes={})",
                    fresh.upstream_target(),
                    fresh.sites.len(),
                    fresh.routes.len()
                );
            }
            Err(err) => {
                eprintln!("SIGHUP configuration reload rejected (keeping active config): {err}");
            }
        }
    }

    /// Signals all bound listeners and background tasks to drain, then flushes event logs and `telemetry.json`.
    pub(super) async fn shutdown_and_flush(self) {
        let _ = self.shutdown_tx.send(true);
        for handle in self.join_handles {
            let _ = handle.await;
        }
        self.runtime.event_log.flush();
        let _ = self.telemetry_store.flush_if_dirty(&self.metrics);
    }
}

pub(super) fn load_serve_config_store(args: &[String]) -> Result<Arc<ConfigStore>, ExitCode> {
    match resolve_config_path(args) {
        Some(path) => match ConfigStore::from_file_with_env(path.clone()) {
            Ok(loaded_store) => Ok(Arc::new(loaded_store)),
            Err(err) => {
                eprintln!("failed to load `{}`: {err}", path.display());
                Err(ExitCode::FAILURE)
            }
        },
        None => match SilkGateConfig::default_local_with_env().and_then(ConfigStore::in_memory) {
            Ok(default_store) => Ok(Arc::new(default_store)),
            Err(err) => {
                eprintln!("failed to initialize default config: {err}");
                Err(ExitCode::FAILURE)
            }
        },
    }
}

struct BoundGatewaySockets {
    proxy_listener: TcpListener,
    #[cfg(unix)]
    maybe_unix_listener: Option<(tokio::net::UnixListener, std::path::PathBuf)>,
    tls_config: Option<Arc<RustlsServerConfig>>,
}

async fn bind_configured_sockets(
    initial_config: &SilkGateConfig,
    unix_socket_mode: u32,
) -> Result<BoundGatewaySockets, ExitCode> {
    let tls_config = match load_gateway_rustls_server_config(initial_config) {
        Ok(maybe_tls) => maybe_tls,
        Err(err) => {
            eprintln!("failed to load TLS certificates: {err}");
            return Err(ExitCode::FAILURE);
        }
    };

    let proxy_listener = match TcpListener::bind(initial_config.bind_addr()).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!(
                "{}",
                format_socket_bind_error("proxy", initial_config.bind_addr(), &err)
            );
            return Err(ExitCode::FAILURE);
        }
    };

    #[cfg(unix)]
    let maybe_unix_listener = match initial_config.server.unix_socket.clone() {
        Some(socket_path) => {
            match crate::proxy::listener::bind_unix_socket_with_mode(&socket_path, unix_socket_mode)
            {
                Ok(listener) => Some((listener, socket_path)),
                Err(err) => {
                    eprintln!(
                        "failed to bind Unix domain socket `{}`: {err}",
                        socket_path.display()
                    );
                    return Err(ExitCode::FAILURE);
                }
            }
        }
        None => None,
    };
    #[cfg(not(unix))]
    let _ = unix_socket_mode;

    Ok(BoundGatewaySockets {
        proxy_listener,
        #[cfg(unix)]
        maybe_unix_listener,
        tls_config,
    })
}

/// Binds TCP and optional Unix domain socket listeners synchronously before
/// spawning their Tokio accept loops so callers know every socket is live upon return.
pub(super) async fn start_gateway_listeners(
    store: Arc<ConfigStore>,
    unix_socket_mode: u32,
) -> Result<RunningGateway, ExitCode> {
    let initial_config = store.load();
    let BoundGatewaySockets {
        proxy_listener,
        #[cfg(unix)]
        maybe_unix_listener,
        tls_config,
    } = bind_configured_sockets(&initial_config, unix_socket_mode).await?;

    let tls_holder = tls_config.map(|cfg| Arc::new(ArcSwap::new(cfg)));
    let tls_reload_handle = match &tls_holder {
        Some(holder) => ListenerTlsReloadHandle::Https(Arc::clone(holder)),
        None => ListenerTlsReloadHandle::PlainHttp,
    };
    let metrics = Arc::new(GatewayMetrics::new());
    let telemetry_store =
        TelemetrySnapshotStore::open_and_restore(initial_config.admin_telemetry_file(), &metrics);
    let (runtime, admin_bootstrap) = match build_proxy_runtime(
        &store,
        &initial_config,
        &metrics,
        &telemetry_store,
        tls_reload_handle,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("failed to initialize gateway secrets or admin credentials: {err}");
            return Err(ExitCode::FAILURE);
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (listener_failed_tx, listener_failed_rx) = watch::channel(false);
    let scheme = if tls_holder.is_some() {
        "https"
    } else {
        "http"
    };
    let entry_note = if initial_config.admin.enabled {
        format!("{}/", admin_bootstrap.entry_path)
    } else {
        String::from("off")
    };
    println!(
        "silkgate {} listening on {scheme}://{} -> {} (admin_path={entry_note})",
        env!("CARGO_PKG_VERSION"),
        initial_config.bind_addr(),
        initial_config.upstream_target(),
    );
    admin::print_first_boot_admin_banner(&initial_config, scheme, &admin_bootstrap);
    drop(admin_bootstrap);

    let mut join_handles = Vec::new();
    let tcp_shutdown = shutdown_rx.clone();
    let tcp_runtime = Arc::clone(&runtime);
    let tcp_tls = tls_holder.clone();
    let tcp_failed_tx = listener_failed_tx.clone();
    join_handles.push(tokio::spawn(async move {
        if let Err(err) =
            serve_reloadable_tcp_listener(proxy_listener, tcp_tls, tcp_runtime, tcp_shutdown).await
        {
            eprintln!("fatal TCP listener error: {err}");
            let _ = tcp_failed_tx.send(true);
        }
    }));

    #[cfg(unix)]
    if let Some((unix_listener, socket_path)) = maybe_unix_listener {
        let uds_shutdown = shutdown_rx.clone();
        let uds_runtime = Arc::clone(&runtime);
        let uds_failed_tx = listener_failed_tx.clone();
        join_handles.push(tokio::spawn(async move {
            if let Err(err) = crate::proxy::listener::serve_bound_unix_listener(
                unix_listener,
                &socket_path,
                uds_runtime,
                uds_shutdown,
            )
            .await
            {
                eprintln!("fatal Unix socket listener error: {err}");
                let _ = uds_failed_tx.send(true);
            }
        }));
    }
    drop(listener_failed_tx);

    join_handles.push(spawn_bot_feed_sync_loop(
        Arc::clone(&store),
        Arc::clone(&runtime.bot_feeds),
        shutdown_rx.clone(),
    ));
    join_handles.push(AdminCredentialManager::spawn_credentials_watch_loop(
        Arc::clone(&runtime.admin_creds),
        shutdown_rx.clone(),
    ));
    join_handles.push(spawn_telemetry_flush_loop(
        Arc::clone(&telemetry_store),
        Arc::clone(&metrics),
        shutdown_rx,
    ));
    drop(initial_config);

    Ok(RunningGateway {
        store,
        runtime,
        metrics,
        telemetry_store,
        tls_holder,
        listener_failed_rx,
        shutdown_tx,
        join_handles,
    })
}

pub(super) async fn run_serve(args: &[String]) -> ExitCode {
    let store = match load_serve_config_store(args) {
        Ok(loaded) => loaded,
        Err(code) => return code,
    };
    let signal_handles = arm_unix_signal_streams();
    let gateway = match start_gateway_listeners(store, 0o660).await {
        Ok(running) => running,
        Err(code) => return code,
    };
    let exit_code = run_signal_loop(signal_handles, &gateway).await;
    gateway.shutdown_and_flush().await;
    exit_code
}

/// Loads [`MasterSecret`] on a synchronous stack frame and moves it directly into [`ProxyRuntime`]'s
/// heap `Arc<MasterSecret>` so raw key bytes never enter `run_serve`'s `Future` generator layout.
fn build_proxy_runtime(
    store: &Arc<ConfigStore>,
    initial_config: &SilkGateConfig,
    metrics: &Arc<GatewayMetrics>,
    telemetry_store: &Arc<TelemetrySnapshotStore>,
    tls_listener: ListenerTlsReloadHandle,
) -> Result<(Arc<ProxyRuntime>, AdminBootstrapReport), ConfigError> {
    let master_secret = MasterSecret::load_or_create(initial_config.master_secret_file())?;
    let (admin_creds, bootstrap_report) =
        AdminCredentialManager::load_or_create(&initial_config.admin_credentials_file())?;
    let fcrdns = Arc::new(FcrDnsVerifier::new_system_or_fallback());
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(store),
            master_secret,
            fcrdns,
            Arc::clone(metrics),
        )
        .with_admin_credentials(admin_creds)
        .with_telemetry_store(Arc::clone(telemetry_store))
        .with_tls_listener(tls_listener),
    );
    Ok((runtime, bootstrap_report))
}

#[cfg(unix)]
pub(super) struct ArmedSignals {
    pub(super) sigterm: Option<tokio::signal::unix::Signal>,
    pub(super) sigquit: Option<tokio::signal::unix::Signal>,
    pub(super) sighup: Option<tokio::signal::unix::Signal>,
}

#[cfg(not(unix))]
pub(super) struct ArmedSignals;

pub(super) fn arm_unix_signal_streams() -> ArmedSignals {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        ArmedSignals {
            sigterm: signal(SignalKind::terminate()).ok(),
            sigquit: signal(SignalKind::quit()).ok(),
            sighup: signal(SignalKind::hangup()).ok(),
        }
    }
    #[cfg(not(unix))]
    {
        ArmedSignals
    }
}

async fn run_signal_loop(signals: ArmedSignals, gateway: &RunningGateway) -> ExitCode {
    let mut failed_rx = gateway.listener_failed_rx.clone();
    #[cfg(unix)]
    {
        let mut maybe_sigterm = signals.sigterm;
        let mut maybe_sigquit = signals.sigquit;
        let mut maybe_sighup = signals.sighup;

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => return ExitCode::SUCCESS,
                () = recv_optional_signal(&mut maybe_sigterm) => return ExitCode::SUCCESS,
                () = recv_optional_signal(&mut maybe_sigquit) => return ExitCode::SUCCESS,
                changed = failed_rx.changed() => {
                    if changed.is_ok() && *failed_rx.borrow() {
                        return ExitCode::FAILURE;
                    }
                }
                () = recv_optional_signal(&mut maybe_sighup) => {
                    gateway.reload_from_disk();
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = signals;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => ExitCode::SUCCESS,
            changed = failed_rx.changed() => {
                if changed.is_ok() && *failed_rx.borrow() {
                    ExitCode::FAILURE
                } else {
                    ExitCode::SUCCESS
                }
            }
        }
    }
}

#[cfg(unix)]
pub(super) async fn recv_optional_signal(maybe_signal: &mut Option<tokio::signal::unix::Signal>) {
    match maybe_signal {
        Some(stream) => {
            let _ = stream.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

pub(super) fn prepare_reloadable_tls_config(
    tls_listener_active: bool,
    candidate: &SilkGateConfig,
) -> Result<Option<Arc<RustlsServerConfig>>, ConfigError> {
    if !tls_listener_active {
        return Ok(None);
    }
    match load_gateway_rustls_server_config(candidate) {
        Ok(Some(fresh_tls)) => Ok(Some(fresh_tls)),
        Ok(None) => Err(ConfigError::Validation(
            "cannot disable TLS on an active HTTPS listener via SIGHUP; restart SilkGate instead"
                .to_owned(),
        )),
        Err(err) => Err(ConfigError::Validation(format!(
            "TLS certificate reload failed: {err}"
        ))),
    }
}
