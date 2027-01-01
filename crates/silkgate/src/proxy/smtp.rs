//! Pure-Rust async outbound SMTP client (`Tokio + Rustls`) supporting Implicit TLS (`:465`),
//! `STARTTLS` (`:587` with pre-TLS read-buffer discard), local/intranet plain relays (`:25`),
//! IMDS/reserved IP blocking, and `Zeroizing` `AUTH PLAIN` / `AUTH LOGIN` authentication.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::core::alerts_email::{SmtpTlsMode, validate_email_address, validate_smtp_host};
use crate::core::alerts_format::is_forbidden_webhook_ip;
use crate::core::bot_feeds::is_safe_remote_public_ip;

/// Overall wall-clock timeout for an outbound SMTP delivery session (`10 seconds`).
const SMTP_DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum bytes accepted per single SMTP response line (`2 KiB`).
const MAX_SMTP_LINE_BYTES: usize = 2_048;

/// Maximum lines accepted in a multi-line SMTP reply (`32`).
const MAX_SMTP_REPLY_LINES: usize = 32;

/// Borrowed parameters for a single outbound SMTP email delivery.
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
    /// Canonical `MAIL FROM` envelope address.
    pub from_addr: String,
    /// Canonical `RCPT TO` recipient addresses (`1..=16`).
    pub to_addrs: Vec<String>,
    /// Complete RFC 5322 / MIME message bytes (without trailing `\r\n.\r\n`).
    pub mime_message: Vec<u8>,
}

fn shared_smtp_tls_connector() -> Result<TlsConnector, String> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    if let Some(existing) = CONFIG.get() {
        return Ok(TlsConnector::from(Arc::clone(existing)));
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(String::from(
            "no system TLS root certificates available for outbound SMTP",
        ));
    }
    let cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let _ = CONFIG.set(Arc::clone(&cfg));
    Ok(TlsConnector::from(cfg))
}

/// Connects, authenticates, and transmits an RFC 5322 email via SMTP using an optional custom
/// [`ClientConfig`] (used by self-signed TLS integration tests; pass `None` in production).
///
/// # Errors
///
/// Returns a sanitized human-readable diagnostic string on DNS, TLS, `AUTH`, or SMTP status failure.
pub async fn deliver_smtp_email_with_tls_config(
    params: SmtpDeliveryParams,
    custom_tls: Option<Arc<ClientConfig>>,
) -> Result<(), String> {
    tokio::time::timeout(
        SMTP_DELIVERY_TIMEOUT,
        deliver_smtp_inner(params, custom_tls),
    )
    .await
    .map_err(|_| String::from("SMTP connection or delivery timed out (10s)"))?
}

/// Connects, authenticates, and transmits an RFC 5322 email via SMTP within a strict `10s` budget.
///
/// # Errors
///
/// Returns a sanitized human-readable diagnostic string on DNS, TLS, `AUTH`, or SMTP status failure.
pub async fn deliver_smtp_email(params: SmtpDeliveryParams) -> Result<(), String> {
    tokio::time::timeout(SMTP_DELIVERY_TIMEOUT, deliver_smtp_inner(params, None))
        .await
        .map_err(|_| String::from("SMTP connection or delivery timed out (10s)"))?
}

async fn deliver_smtp_inner(
    params: SmtpDeliveryParams,
    custom_tls: Option<Arc<ClientConfig>>,
) -> Result<(), String> {
    let clean_host = validate_smtp_host(&params.smtp_host)?;
    let clean_from = validate_email_address(&params.from_addr)?;
    if params.to_addrs.is_empty() {
        return Err(String::from("at least one recipient email is required"));
    }
    let mut clean_rcpts = Vec::with_capacity(params.to_addrs.len());
    for raw_to in &params.to_addrs {
        clean_rcpts.push(validate_email_address(raw_to)?);
    }

    let addrs = resolve_safe_smtp_addrs(
        &clean_host,
        params.smtp_port,
        params.tls,
        params.password.is_some(),
    )
    .await?;
    let tcp = connect_first_reachable(&addrs).await?;
    let ehlo_domain = clean_from
        .rsplit_once('@')
        .map_or("silkgate.local", |(_, dom)| dom);

    match params.tls {
        SmtpTlsMode::ImplicitTls => {
            let connector = build_connector(custom_tls)?;
            let sni = parse_sni(&clean_host)?;
            let tls_stream = connector.connect(sni, tcp).await.map_err(|err| {
                format!(
                    "SMTP TLS handshake on {}:{} failed (if using port 587, switch TLS mode to STARTTLS): {err}",
                    clean_host, params.smtp_port
                )
            })?;
            let mut reader = BufReader::new(tls_stream);
            expect_reply(&mut reader, &[220], "SMTP greeting").await?;
            let caps = send_ehlo(&mut reader, ehlo_domain).await?;
            authenticate_and_send_mail(
                &mut reader,
                &caps,
                params.username.as_deref(),
                params.password.as_ref(),
                &clean_from,
                &clean_rcpts,
                &params.mime_message,
            )
            .await
        }
        SmtpTlsMode::Starttls => {
            let mut plain_reader = BufReader::new(tcp);
            expect_reply(&mut plain_reader, &[220], "SMTP greeting").await?;
            let pre_caps = send_ehlo(&mut plain_reader, ehlo_domain).await?;
            if !pre_caps
                .iter()
                .any(|line| line.to_ascii_uppercase().contains("STARTTLS"))
            {
                return Err(format!(
                    "SMTP server {}:{} did not advertise STARTTLS (if using port 465, switch TLS mode to SSL/TLS)",
                    clean_host, params.smtp_port
                ));
            }
            write_cmd(&mut plain_reader, "STARTTLS").await?;
            expect_reply(&mut plain_reader, &[220], "STARTTLS").await?;
            if !plain_reader.buffer().is_empty() {
                return Err(String::from(
                    "SMTP server sent unexpected trailing bytes before STARTTLS handshake",
                ));
            }
            let raw_tcp = plain_reader.into_inner();
            let connector = build_connector(custom_tls)?;
            let sni = parse_sni(&clean_host)?;
            let tls_stream = connector
                .connect(sni, raw_tcp)
                .await
                .map_err(|err| format!("STARTTLS upgrade failed: {err}"))?;
            let mut tls_reader = BufReader::new(tls_stream);
            let post_caps = send_ehlo(&mut tls_reader, ehlo_domain).await?;
            authenticate_and_send_mail(
                &mut tls_reader,
                &post_caps,
                params.username.as_deref(),
                params.password.as_ref(),
                &clean_from,
                &clean_rcpts,
                &params.mime_message,
            )
            .await
        }
        SmtpTlsMode::None => {
            let mut reader = BufReader::new(tcp);
            expect_reply(&mut reader, &[220], "SMTP greeting").await?;
            let caps = send_ehlo(&mut reader, ehlo_domain).await?;
            authenticate_and_send_mail(
                &mut reader,
                &caps,
                params.username.as_deref(),
                params.password.as_ref(),
                &clean_from,
                &clean_rcpts,
                &params.mime_message,
            )
            .await
        }
    }
}

fn build_connector(custom_tls: Option<Arc<ClientConfig>>) -> Result<TlsConnector, String> {
    match custom_tls {
        Some(cfg) => Ok(TlsConnector::from(cfg)),
        None => shared_smtp_tls_connector(),
    }
}

fn parse_sni(host: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(host.to_owned())
        .map_err(|_| format!("invalid TLS SNI server name `{host}`"))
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

async fn connect_first_reachable(addrs: &[SocketAddr]) -> Result<TcpStream, String> {
    let mut last_err = String::from("no reachable SMTP socket address");
    for &addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => {
                last_err = format!("failed to connect to SMTP `{addr}`: {err}");
            }
        }
    }
    Err(last_err)
}

async fn send_ehlo<S>(reader: &mut BufReader<S>, domain: &str) -> Result<Vec<String>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_cmd(reader, &format!("EHLO {domain}")).await?;
    let (code, lines) = read_smtp_reply(reader).await?;
    if code == 250 {
        return Ok(lines);
    }
    write_cmd(reader, &format!("HELO {domain}")).await?;
    expect_reply(reader, &[250], "HELO").await
}

async fn authenticate_and_send_mail<S>(
    reader: &mut BufReader<S>,
    caps: &[String],
    username: Option<&str>,
    password: Option<&Zeroizing<String>>,
    from_addr: &str,
    rcpts: &[String],
    mime_bytes: &[u8],
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let (Some(user), Some(pw)) = (username.filter(|u| !u.trim().is_empty()), password) {
        perform_smtp_auth(reader, caps, user.trim(), pw.as_str()).await?;
    }

    write_cmd(reader, &format!("MAIL FROM:<{from_addr}>")).await?;
    expect_reply(reader, &[250], "MAIL FROM").await?;

    for rcpt in rcpts {
        write_cmd(reader, &format!("RCPT TO:<{rcpt}>")).await?;
        expect_reply(reader, &[250, 251], "RCPT TO").await?;
    }

    write_cmd(reader, "DATA").await?;
    expect_reply(reader, &[354], "DATA").await?;

    write_dot_stuffed_mime(reader, mime_bytes).await?;
    expect_reply(reader, &[250], "message body").await?;

    let _ = write_cmd(reader, "QUIT").await;
    Ok(())
}

async fn perform_smtp_auth<S>(
    reader: &mut BufReader<S>,
    caps: &[String],
    user: &str,
    pw: &str,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let auth_line = caps
        .iter()
        .map(|l| l.to_ascii_uppercase())
        .find(|l| l.starts_with("AUTH ") || l.starts_with("AUTH="));
    let login_only = auth_line
        .as_deref()
        .is_some_and(|l| l.contains("LOGIN") && !l.contains("PLAIN"));

    if login_only {
        write_cmd(reader, "AUTH LOGIN").await?;
        expect_reply(reader, &[334], "AUTH LOGIN username challenge").await?;
        let user_b64 = Zeroizing::new(BASE64_STANDARD.encode(user.as_bytes()));
        write_cmd(reader, &user_b64).await?;
        expect_reply(reader, &[334], "AUTH LOGIN password challenge").await?;
        let pw_b64 = Zeroizing::new(BASE64_STANDARD.encode(pw.as_bytes()));
        write_cmd(reader, &pw_b64).await?;
    } else {
        let mut raw_plain = Zeroizing::new(Vec::with_capacity(user.len() + pw.len() + 2));
        raw_plain.push(0);
        raw_plain.extend_from_slice(user.as_bytes());
        raw_plain.push(0);
        raw_plain.extend_from_slice(pw.as_bytes());
        let encoded = Zeroizing::new(BASE64_STANDARD.encode(&*raw_plain));
        let cmd = Zeroizing::new(format!("AUTH PLAIN {}", encoded.as_str()));
        write_cmd(reader, &cmd).await?;
    }
    let (code, lines) = read_smtp_reply(reader).await?;
    if code != 235 {
        let msg = sanitize_smtp_msg(lines.last().map_or("", String::as_str));
        return Err(format!(
            "SMTP authentication failed ({code}): {msg} (check username and authorization code / password)"
        ));
    }
    Ok(())
}

async fn write_dot_stuffed_mime<S>(
    reader: &mut BufReader<S>,
    mime_bytes: &[u8],
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = reader.get_mut();
    let mut at_line_start = true;
    for &byte in mime_bytes {
        if at_line_start && byte == b'.' {
            stream
                .write_all(b".")
                .await
                .map_err(|err| format!("SMTP DATA write failed: {err}"))?;
        }
        stream
            .write_all(&[byte])
            .await
            .map_err(|err| format!("SMTP DATA write failed: {err}"))?;
        at_line_start = byte == b'\n';
    }
    if !mime_bytes.ends_with(b"\r\n") {
        stream
            .write_all(b"\r\n")
            .await
            .map_err(|err| format!("SMTP DATA write failed: {err}"))?;
    }
    stream
        .write_all(b".\r\n")
        .await
        .map_err(|err| format!("SMTP DATA terminator failed: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("SMTP flush failed: {err}"))
}

async fn write_cmd<S>(reader: &mut BufReader<S>, line_without_crlf: &str) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = reader.get_mut();
    stream
        .write_all(line_without_crlf.as_bytes())
        .await
        .map_err(|err| format!("SMTP write failed: {err}"))?;
    stream
        .write_all(b"\r\n")
        .await
        .map_err(|err| format!("SMTP write failed: {err}"))?;
    stream
        .flush()
        .await
        .map_err(|err| format!("SMTP flush failed: {err}"))
}

async fn expect_reply<S>(
    reader: &mut BufReader<S>,
    accepted_codes: &[u16],
    stage: &str,
) -> Result<Vec<String>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (code, lines) = read_smtp_reply(reader).await?;
    if accepted_codes.contains(&code) {
        return Ok(lines);
    }
    let detail = sanitize_smtp_msg(lines.last().map_or("", String::as_str));
    Err(format!("SMTP {stage} rejected ({code}): {detail}"))
}

async fn read_smtp_reply<S>(reader: &mut BufReader<S>) -> Result<(u16, Vec<String>), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut lines = Vec::with_capacity(4);
    let mut reply_code: Option<u16> = None;

    for _ in 0..MAX_SMTP_REPLY_LINES {
        let mut buf = Vec::with_capacity(128);
        let n = (&mut *reader)
            .take((MAX_SMTP_LINE_BYTES as u64) + 1)
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|err| format!("SMTP read error: {err}"))?;
        if n == 0 {
            return Err(String::from("SMTP server closed connection unexpectedly"));
        }
        if buf.len() > MAX_SMTP_LINE_BYTES {
            return Err(String::from("SMTP server sent an oversized response line"));
        }
        let line = String::from_utf8_lossy(&buf)
            .trim_end_matches(['\r', '\n'])
            .to_owned();
        if line.len() < 3 {
            return Err(String::from("malformed short SMTP response line"));
        }
        let code = line
            .get(..3)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| String::from("malformed SMTP 3-digit reply code"))?;
        reply_code = Some(code);
        let sep = line.as_bytes().get(3).copied().unwrap_or(b' ');
        let text = line.get(4..).unwrap_or("").trim().to_owned();
        lines.push(text);
        if sep != b'-' {
            return Ok((code, lines));
        }
    }
    Err(format!(
        "SMTP server exceeded {MAX_SMTP_REPLY_LINES} continuation lines (last code {reply_code:?})"
    ))
}

fn sanitize_smtp_msg(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .take(140)
        .collect::<String>()
        .trim()
        .to_owned();
    if cleaned.is_empty() {
        String::from("server returned error")
    } else {
        cleaned
    }
}
