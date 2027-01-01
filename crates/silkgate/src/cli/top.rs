//! Terminal live telemetry dashboard (`silkgate top`) authenticating over the same-port secret
//! sub-path via local `0600` credentials or explicit `--token` Bearer credentials.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use clap::Args;
use http::{HeaderValue, Request, Uri, header};
use http_body_util::{BodyExt, Full};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::load_cli_config_or_default;
use crate::admin::credentials::{ADMIN_SESSION_COOKIE_NAME, AdminCredentialManager};
use crate::config::MasterSecret;
use crate::core::gearbox::GearboxGear;
use crate::core::metrics::{InterceptRecord, MetricsSnapshot};
use crate::proxy::upstream_tls::build_upstream_tls_client_config;

type TopHttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

#[derive(Debug, Deserialize)]
struct InterceptListDto {
    items: Vec<InterceptRecord>,
}

enum TopAuthSource {
    Bearer(Zeroizing<String>),
    LocalCredentials {
        credentials: Arc<AdminCredentialManager>,
        master_secret: MasterSecret,
    },
    None,
}

struct ResolvedTopTarget {
    base_url: String,
    auth: TopAuthSource,
    is_local_daemon: bool,
}

#[derive(Debug, Clone, Default, Args)]
pub(super) struct TopArgs {
    /// Path to `silkgate.toml`.
    #[arg(short = 'c', long = "config", value_name = "FILE")]
    pub(super) config: Option<PathBuf>,
    /// Explicit Web Admin base URL (`http(s)://host:port/<slug>`).
    #[arg(long = "admin", value_name = "URL")]
    pub(super) admin: Option<String>,
    /// Admin or read-only metrics Bearer token.
    #[arg(long = "token", value_name = "BEARER")]
    pub(super) token: Option<String>,
    /// Skip TLS certificate verification when connecting to a self-signed remote `--admin` URL.
    #[arg(long = "insecure")]
    pub(super) insecure: bool,
    /// Render a single telemetry snapshot and exit.
    #[arg(long = "once")]
    pub(super) once: bool,
}

/// Connects to the local or remote Web Admin `/<slug>/api/metrics` endpoint and renders live gateway stats.
pub(super) async fn run_top(args: &TopArgs) -> ExitCode {
    let target = match resolve_top_target(args) {
        Ok(resolved) => resolved,
        Err(err) => {
            eprintln!("silkgate top error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let once = args.once;
    let insecure = args.insecure;
    let skip_tls_verify =
        insecure || target.is_local_daemon || is_loopback_admin_url(&target.base_url);
    let client = match build_top_http_client(skip_tls_verify) {
        Ok(built) => built,
        Err(err) => {
            eprintln!("silkgate top TLS client error: {err}");
            return ExitCode::FAILURE;
        }
    };

    loop {
        let trimmed_base = target.base_url.trim_end_matches('/');
        let metrics_url = format!("{trimmed_base}/api/metrics");
        let intercepts_url = format!("{trimmed_base}/api/intercepts");

        let snapshot: MetricsSnapshot =
            match fetch_admin_json(&client, &metrics_url, &target.auth).await {
                Ok(metrics) => metrics,
                Err(err) => {
                    eprintln!("silkgate top error (`{metrics_url}`): {err}");
                    return ExitCode::FAILURE;
                }
            };
        let intercepts: InterceptListDto = fetch_admin_json(&client, &intercepts_url, &target.auth)
            .await
            .unwrap_or(InterceptListDto { items: Vec::new() });

        if !once {
            print!("\x1B[2J\x1B[H");
        }
        print!(
            "{}",
            format_top_frame(&target.base_url, &snapshot, &intercepts.items)
        );
        if once {
            return ExitCode::SUCCESS;
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => return ExitCode::SUCCESS,
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

fn resolve_top_target(args: &TopArgs) -> Result<ResolvedTopTarget, String> {
    let cli_bearer = args
        .token
        .clone()
        .or_else(|| std::env::var("SILKGATE_ADMIN_TOKEN").ok())
        .or_else(|| std::env::var("SILKGATE_METRICS_TOKEN").ok())
        .map(|raw| Zeroizing::new(raw.trim().to_owned()))
        .filter(|tok| !tok.is_empty());

    if let Some(explicit_admin_url) = args.admin.as_ref().filter(|u| !u.trim().is_empty()) {
        let auth = cli_bearer.map_or(TopAuthSource::None, TopAuthSource::Bearer);
        return Ok(ResolvedTopTarget {
            base_url: explicit_admin_url.clone(),
            auth,
            is_local_daemon: false,
        });
    }

    let config = load_cli_config_or_default(args.config.as_deref())?;
    if !config.admin.enabled {
        return Err(String::from(
            "Web Admin is disabled (`[admin] enabled = false`); enable it or pass `--admin <url>`",
        ));
    }
    let cred_path = config.admin_credentials_file();
    if !cred_path.is_file() {
        return Err(format!(
            "admin credentials `{}` not found; start `silkgate serve` first or pass `--admin <url>`",
            cred_path.display()
        ));
    }
    let (credentials, _report) = AdminCredentialManager::load_or_create(&cred_path)
        .map_err(|err| format!("cannot read `{}`: {err}", cred_path.display()))?;

    let bind_addr: SocketAddr = config
        .bind_addr()
        .trim()
        .parse()
        .map_err(|err| format!("invalid `server.bind` `{}`: {err}", config.bind_addr()))?;
    let loopback_addr = normalize_loopback_socket(bind_addr);
    let scheme = if config.has_tls_configured() {
        "https"
    } else {
        "http"
    };
    let base_url = format!("{scheme}://{loopback_addr}{}", credentials.entry_path());

    if let Some(bearer) = cli_bearer
        .or_else(|| config.admin.effective_auth_token())
        .or_else(|| config.admin.effective_metrics_token())
    {
        return Ok(ResolvedTopTarget {
            base_url,
            auth: TopAuthSource::Bearer(bearer),
            is_local_daemon: true,
        });
    }

    let master_path = config.master_secret_file();
    let has_env_master =
        std::env::var("SILKGATE_MASTER_SECRET").is_ok_and(|val| !val.trim().is_empty());
    if !has_env_master && !master_path.is_file() {
        return Err(format!(
            "master secret `{}` not found; start `silkgate serve` first or pass `--token <bearer>`",
            master_path.display()
        ));
    }
    let master_secret = MasterSecret::load_or_create(master_path)
        .map_err(|err| format!("cannot read `{}`: {err}", master_path.display()))?;

    Ok(ResolvedTopTarget {
        base_url,
        auth: TopAuthSource::LocalCredentials {
            credentials,
            master_secret,
        },
        is_local_daemon: true,
    })
}

const fn normalize_loopback_socket(bind_addr: SocketAddr) -> SocketAddr {
    let ip = match bind_addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        concrete => concrete,
    };
    SocketAddr::new(ip, bind_addr.port())
}

pub(super) fn is_loopback_admin_url(base_url: &str) -> bool {
    let Ok(uri) = Uri::from_str(base_url.trim()) else {
        return false;
    };
    let Some(raw_host) = uri.host() else {
        return false;
    };
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    IpAddr::from_str(host).is_ok_and(|ip| ip.is_loopback())
}

pub(super) fn build_top_http_client(skip_tls_verify: bool) -> Result<TopHttpClient, String> {
    let tls_cfg = build_upstream_tls_client_config(None, skip_tls_verify)
        .map_err(|err| format!("failed building TLS client config: {err}"))?;
    let mut raw_tls = (*tls_cfg).clone();
    raw_tls.alpn_protocols.clear();
    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    connector.set_nodelay(true);
    let https = HttpsConnectorBuilder::new()
        .with_tls_config(raw_tls)
        .https_or_http()
        .enable_http1()
        .wrap_connector(connector);
    Ok(Client::builder(TokioExecutor::new()).build(https))
}

#[cfg(test)]
pub(super) fn build_admin_get_request(
    url: &str,
    explicit_token: Option<&str>,
) -> Result<Request<Full<Bytes>>, String> {
    let auth = explicit_token
        .map(str::to_owned)
        .or_else(|| std::env::var("SILKGATE_ADMIN_TOKEN").ok())
        .or_else(|| std::env::var("SILKGATE_METRICS_TOKEN").ok())
        .map(|raw| Zeroizing::new(raw.trim().to_owned()))
        .filter(|tok| !tok.is_empty())
        .map_or(TopAuthSource::None, TopAuthSource::Bearer);
    build_authenticated_get_request(url, &auth)
}

fn build_authenticated_get_request(
    url: &str,
    auth: &TopAuthSource,
) -> Result<Request<Full<Bytes>>, String> {
    let uri = Uri::from_str(url).map_err(|err| err.to_string())?;
    let mut builder = Request::builder().method("GET").uri(uri);
    match auth {
        TopAuthSource::Bearer(raw_secret) => {
            let formatted_header = Zeroizing::new(format!("Bearer {}", raw_secret.trim()));
            if let Ok(mut header_value) = HeaderValue::from_str(formatted_header.as_str())
                && let Some(headers) = builder.headers_mut()
            {
                header_value.set_sensitive(true);
                headers.insert(header::AUTHORIZATION, header_value);
            }
        }
        TopAuthSource::LocalCredentials {
            credentials,
            master_secret,
        } => {
            let session_token =
                Zeroizing::new(credentials.mint_ephemeral_cli_session(master_secret, 60));
            let cookie_header = Zeroizing::new(format!(
                "{ADMIN_SESSION_COOKIE_NAME}={}",
                session_token.as_str()
            ));
            if let Ok(mut header_value) = HeaderValue::from_str(cookie_header.as_str())
                && let Some(headers) = builder.headers_mut()
            {
                header_value.set_sensitive(true);
                headers.insert(header::COOKIE, header_value);
            }
        }
        TopAuthSource::None => {}
    }
    builder
        .body(Full::new(Bytes::new()))
        .map_err(|err| err.to_string())
}

async fn fetch_admin_json<T: serde::de::DeserializeOwned>(
    client: &TopHttpClient,
    url: &str,
    auth: &TopAuthSource,
) -> Result<T, String> {
    let request = build_authenticated_get_request(url, auth)?;
    let response = client
        .request(request)
        .await
        .map_err(|err| err.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status()));
    }
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|err| err.to_string())?
        .to_bytes();
    serde_json::from_slice(&bytes).map_err(|err| err.to_string())
}

pub(super) fn format_top_frame(
    admin_url: &str,
    snapshot: &MetricsSnapshot,
    recent: &[InterceptRecord],
) -> String {
    let mut out = String::with_capacity(1_024);
    let _ = writeln!(out, "SilkGate Top ({admin_url}) — AI & Bot Traffic Gateway");
    let _ = writeln!(
        out,
        "=========================================================================="
    );
    let _ = writeln!(
        out,
        "Human Passed: {:<8} Exempt: {:<8} Last 60s (pass/int): {}/{}   Origin Err: {}",
        snapshot.human_passed_total,
        snapshot.exempt_passed_total,
        snapshot.recent_60s_passed,
        snapshot.recent_60s_intercepted,
        snapshot.upstream_errors_total
    );
    let _ = writeln!(
        out,
        "Silent (<15ms): {}/{} solved   Checkbox: {}/{} solved   Escalated: {} (DC: {})",
        snapshot.silent_challenges_solved,
        snapshot.silent_challenges_issued,
        snapshot.checkbox_challenges_solved,
        snapshot.checkbox_challenges_issued,
        snapshot.challenges_escalated,
        snapshot.datacenter_escalations_total
    );
    let gearbox_label = if !snapshot.gearbox.enabled {
        String::from("OFF")
    } else if snapshot.gearbox.active_gear == GearboxGear::Escalated {
        format!("D2 ESCALATED ({}%)", snapshot.gearbox.origin_stress_pct)
    } else {
        format!("D1 Normal ({}%)", snapshot.gearbox.origin_stress_pct)
    };
    let _ = writeln!(
        out,
        "Cookie Exports Blocked: {:<8} Replays Blocked: {:<6} Rejected: {:<6} Gearbox: {}",
        snapshot.cookie_exports_blocked,
        snapshot.replays_or_pools_blocked,
        snapshot.challenges_rejected,
        gearbox_label
    );
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------"
    );
    let _ = writeln!(
        out,
        "Crawlers | SEO ok/deny: {}/{} | AI Search: {}/{} | AI Coding: {}/{} | AI Train deny: {} | Spoofed deny: {}",
        snapshot.verified_seo.allowed,
        snapshot.verified_seo.denied,
        snapshot.ai_search.allowed,
        snapshot.ai_search.denied,
        snapshot.ai_coding.allowed,
        snapshot.ai_coding.denied,
        snapshot.ai_training.denied,
        snapshot.spoofed_seo.denied
    );
    let _ = writeln!(
        out,
        "--------------------------------------------------------------------------"
    );
    let _ = writeln!(out, "Recent Intercepts (newest 8):");
    for record in recent.iter().take(8) {
        let asn_badge = match (record.country.as_str(), record.asn) {
            ("", None) => String::from("-"),
            ("", Some(asn)) => format!("AS{asn}"),
            (country_code, Some(asn)) => format!("{country_code}/AS{asn}"),
            (country_code, None) => country_code.to_owned(),
        };
        let target_label = if record.host.is_empty() {
            record.path.clone()
        } else {
            format!("{}{}", record.host, record.path)
        };
        let _ = writeln!(
            out,
            "  #{:<4} {:<15} {:<12} {:<5} {:<22} {:<18} {}",
            record.id,
            record.client_ip,
            asn_badge,
            record.method,
            target_label,
            record.reason,
            record.action
        );
    }
    out
}
