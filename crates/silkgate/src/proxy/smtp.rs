//! Async outbound SMTP email delivery backed by [`lettre::AsyncSmtpTransport`] (`Tokio + Rustls`),
//! supporting Implicit TLS (`:465`), mandatory `STARTTLS` (`:587`), local/intranet relays (`:25`),
//! DNS-rebind-safe IMDS/reserved IP blocking, and `Zeroizing` credential handling.

use std::net::SocketAddr;
use std::time::Duration;

use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, CertificateStore, Tls, TlsParametersBuilder};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

use crate::core::alerts_email::{SmtpTlsMode, validate_smtp_host};
use crate::core::alerts_format::is_forbidden_webhook_ip;
use crate::core::bot_feeds::is_safe_remote_public_ip;

/// Overall wall-clock timeout for an outbound SMTP delivery session (`10 seconds`).
const SMTP_DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Parameters for a single outbound SMTP email delivery via [`lettre`].
#[derive(Debug, Clone)]
pub struct SmtpDeliveryParams {
    /// SMTP server hostname or IP.
    pub smtp_host: String,
    /// SMTP server TCP port.
    pub smtp_port: u16,
    /// TLS encryption mode (`ImplicitTls`, `Starttls`, or `None`).
    pub tls: SmtpTlsMode,
    /// Optional `AUTH` username.
    pub username: Option<String>,
    /// Optional `AUTH` password wrapped in [`Zeroizing`].
    pub password: Option<Zeroizing<String>>,
    /// Built RFC 5322 [`lettre::Message`] ready for transmission.
    pub message: Message,
}

/// Connects, authenticates, and transmits an RFC 5322 email via [`lettre`] using optional custom
/// root certificates (used by self-signed TLS integration tests; pass `&[]` in production).
///
/// # Errors
///
/// Returns a sanitized human-readable diagnostic string on DNS, TLS, `AUTH`, or SMTP status failure.
pub async fn deliver_smtp_email_with_root_certs(
    params: SmtpDeliveryParams,
    custom_roots: &[CertificateDer<'static>],
) -> Result<(), String> {
    tokio::time::timeout(
        SMTP_DELIVERY_TIMEOUT,
        deliver_smtp_inner(params, custom_roots),
    )
    .await
    .map_err(|_| String::from("SMTP connection or delivery timed out (10s)"))?
}

/// Connects, authenticates, and transmits an RFC 5322 email via [`lettre`] within a strict `10s` budget.
///
/// # Errors
///
/// Returns a sanitized human-readable diagnostic string on DNS, TLS, `AUTH`, or SMTP status failure.
pub async fn deliver_smtp_email(params: SmtpDeliveryParams) -> Result<(), String> {
    deliver_smtp_email_with_root_certs(params, &[]).await
}

async fn deliver_smtp_inner(
    params: SmtpDeliveryParams,
    custom_roots: &[CertificateDer<'static>],
) -> Result<(), String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let clean_host = validate_smtp_host(&params.smtp_host)?;
    let resolved_addrs = resolve_safe_smtp_addrs(
        &clean_host,
        params.smtp_port,
        params.tls,
        params.password.is_some(),
    )
    .await?;

    let ehlo_domain = params
        .message
        .envelope()
        .from()
        .map_or("silkgate.local", lettre::Address::domain)
        .to_owned();

    let tls_mode = build_lettre_tls(&clean_host, params.tls, custom_roots)?;
    let credentials = params
        .username
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .zip(params.password.as_ref())
        .map(|(user, pw)| Credentials::new(user.to_owned(), pw.as_str().to_owned()));

    let mut last_err = String::from("no reachable SMTP socket address");
    for addr in resolved_addrs {
        // Connect directly to the pre-validated IP while pinning TLS SNI/certificate verification
        // to `clean_host`, eliminating check-then-connect DNS rebinding (TOCTOU).
        let ip_literal = addr.ip().to_string();
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&ip_literal)
            .port(addr.port())
            .hello_name(ClientId::Domain(ehlo_domain.clone()))
            .timeout(Some(SMTP_DELIVERY_TIMEOUT))
            .tls(tls_mode.clone());
        if let Some(creds) = credentials.clone() {
            builder = builder.credentials(creds);
        }
        let mailer = builder.build();
        match mailer.send(params.message.clone()).await {
            Ok(_) => return Ok(()),
            Err(err) => {
                last_err =
                    format_lettre_smtp_error(&clean_host, params.smtp_port, params.tls, &err);
                if err.is_permanent() || err.is_tls() || err.is_client() {
                    return Err(last_err);
                }
            }
        }
    }
    Err(last_err)
}

fn build_lettre_tls(
    clean_host: &str,
    mode: SmtpTlsMode,
    custom_roots: &[CertificateDer<'static>],
) -> Result<Tls, String> {
    if mode == SmtpTlsMode::None {
        return Ok(Tls::None);
    }
    let mut tls_builder = TlsParametersBuilder::new(clean_host.to_owned());
    if !custom_roots.is_empty() {
        tls_builder = tls_builder.certificate_store(CertificateStore::None);
        for cert_der in custom_roots {
            let cert = Certificate::from_der(cert_der.as_ref().to_vec())
                .map_err(|err| format!("invalid custom SMTP TLS root certificate: {err}"))?;
            tls_builder = tls_builder.add_root_certificate(cert);
        }
    }
    let tls_params = tls_builder.build_rustls().map_err(|err| {
        format!("failed to initialize SMTP TLS parameters for `{clean_host}`: {err}")
    })?;
    Ok(match mode {
        SmtpTlsMode::ImplicitTls => Tls::Wrapper(tls_params),
        SmtpTlsMode::Starttls => Tls::Required(tls_params),
        SmtpTlsMode::None => Tls::None,
    })
}

async fn resolve_safe_smtp_addrs(
    host: &str,
    port: u16,
    tls: SmtpTlsMode,
    has_password: bool,
) -> Result<Vec<SocketAddr>, String> {
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|err| format!("failed to resolve SMTP host `{host}:{port}`: {err}"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("SMTP host `{host}` resolved to zero IP addresses"));
    }
    if resolved.iter().any(|sa| is_forbidden_webhook_ip(sa.ip())) {
        return Err(String::from(
            "blocked SMTP connection to link-local, cloud metadata, or reserved IP",
        ));
    }
    if tls == SmtpTlsMode::None
        && has_password
        && resolved.iter().any(|sa| is_safe_remote_public_ip(sa.ip()))
    {
        return Err(String::from(
            "refusing to transmit SMTP password without TLS to a public IP; use `implicit_tls` (:465) or `starttls` (:587)",
        ));
    }
    Ok(resolved)
}

fn format_lettre_smtp_error(
    host: &str,
    port: u16,
    tls: SmtpTlsMode,
    err: &lettre::transport::smtp::Error,
) -> String {
    let cleaned: String = err
        .to_string()
        .chars()
        .filter(|c| !c.is_control())
        .take(220)
        .collect::<String>()
        .trim()
        .to_owned();
    match (tls, port) {
        (SmtpTlsMode::ImplicitTls, 587) => {
            format!(
                "SMTP delivery on {host}:{port} failed (port 587 typically uses STARTTLS): {cleaned}"
            )
        }
        (SmtpTlsMode::Starttls, 465) => {
            format!(
                "SMTP delivery on {host}:{port} failed (port 465 typically uses SSL/TLS): {cleaned}"
            )
        }
        _ => format!("SMTP delivery on {host}:{port} failed: {cleaned}"),
    }
}
