//! Unified upstream transport connector supporting `http://`, `https://` (custom CA, `target_sni`,
//! and opt-in `target_insecure_skip_verify`), and `#[cfg(unix)]` `unix://` domain sockets.

use std::fmt::Write as _;
use std::io::{self, IoSlice};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig as RustlsClientConfig, DigitallySignedStruct, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tower_service::Service;

use crate::config::UpstreamTarget;

const UNIX_URI_HOST_PREFIX: &str = "sock-";

/// Multiplexed concrete upstream byte stream avoiding per-read `dyn` heap boxing.
#[derive(Debug)]
pub(crate) enum UpstreamStream {
    /// Plaintext TCP connection (`http://`).
    Tcp(TokioIo<TcpStream>),
    /// `Rustls` client TLS connection (`https://`, boxed to keep `Tcp`/`Unix` enum size `<= 48 B`).
    Tls(Box<TokioIo<TlsStream<TcpStream>>>),
    /// Local Unix domain socket connection (`unix://`).
    #[cfg(unix)]
    Unix(TokioIo<tokio::net::UnixStream>),
}

impl hyper::rt::Read for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl hyper::rt::Write for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Tcp(stream) => stream.is_write_vectored(),
            Self::Tls(stream) => stream.is_write_vectored(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_write_vectored(cx, bufs),
            #[cfg(unix)]
            Self::Unix(stream) => Pin::new(stream).poll_write_vectored(cx, bufs),
        }
    }
}

impl Connection for UpstreamStream {
    fn connected(&self) -> Connected {
        match self {
            Self::Tcp(_) => Connected::new(),
            #[cfg(unix)]
            Self::Unix(_) => Connected::new(),
            Self::Tls(tls_io) => {
                let (_, session) = tls_io.inner().get_ref();
                if session.alpn_protocol() == Some(b"h2") {
                    Connected::new().negotiated_h2()
                } else {
                    Connected::new()
                }
            }
        }
    }
}

/// Pooled `Hyper 1.x` client connector handling `http://`, `https://`, and `unix://` upstream origins.
#[derive(Debug, Clone)]
pub(crate) struct UpstreamConnector {
    pub(crate) tls_config: Arc<RustlsClientConfig>,
    pub(crate) override_sni: Option<String>,
}

impl Service<Uri> for UpstreamConnector {
    type Response = UpstreamStream;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let tls_config = Arc::clone(&self.tls_config);
        let override_sni = self.override_sni.clone();
        Box::pin(async move {
            connect_pooled_destination(&dst, &tls_config, override_sni.as_deref()).await
        })
    }
}

async fn connect_pooled_destination(
    dst: &Uri,
    tls_config: &Arc<RustlsClientConfig>,
    override_sni: Option<&str>,
) -> Result<UpstreamStream, io::Error> {
    match dst.scheme_str() {
        Some("http") => {
            let tcp = connect_tcp_authority(dst, 80).await?;
            Ok(UpstreamStream::Tcp(TokioIo::new(tcp)))
        }
        Some("https") => {
            let tcp = connect_tcp_authority(dst, 443).await?;
            let fallback_host = extract_unbracketed_host(dst)?;
            let tls_stream =
                perform_tls_handshake(tcp, tls_config, override_sni, fallback_host).await?;
            Ok(UpstreamStream::Tls(Box::new(TokioIo::new(tls_stream))))
        }
        #[cfg(unix)]
        Some("unix") => {
            let encoded_host = dst
                .host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing unix host"))?;
            let socket_path = decode_unix_uri_host(encoded_host).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "malformed unix socket authority",
                )
            })?;
            let unix_stream = tokio::net::UnixStream::connect(socket_path).await?;
            Ok(UpstreamStream::Unix(TokioIo::new(unix_stream)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported upstream URI scheme",
        )),
    }
}

/// Dials a dedicated unpooled connection for `101 Switching Protocols` (`WebSocket`) upgrades across
/// `http://`, `https://` (`wss://` with custom CA / `target_sni` / `target_insecure_skip_verify`), and `unix://`.
pub(crate) async fn connect_direct_upgrade_stream(
    target: &UpstreamTarget,
    tls_config: &Arc<RustlsClientConfig>,
    override_sni: Option<&str>,
) -> Result<UpstreamStream, io::Error> {
    match target {
        UpstreamTarget::Http(uri) => {
            let tcp = connect_tcp_authority(uri, 80).await?;
            Ok(UpstreamStream::Tcp(TokioIo::new(tcp)))
        }
        UpstreamTarget::Https(uri) => {
            let tcp = connect_tcp_authority(uri, 443).await?;
            let fallback_host = extract_unbracketed_host(uri)?;
            let tls_stream =
                perform_tls_handshake(tcp, tls_config, override_sni, fallback_host).await?;
            Ok(UpstreamStream::Tls(Box::new(TokioIo::new(tls_stream))))
        }
        #[cfg(unix)]
        UpstreamTarget::Unix(socket_path) => {
            let unix_stream = tokio::net::UnixStream::connect(socket_path).await?;
            Ok(UpstreamStream::Unix(TokioIo::new(unix_stream)))
        }
        #[cfg(not(unix))]
        UpstreamTarget::Unix(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unix:// upstream sockets are only supported on Unix platforms",
        )),
    }
}

async fn connect_tcp_authority(uri: &Uri, default_port: u16) -> Result<TcpStream, io::Error> {
    let host = extract_unbracketed_host(uri)?;
    let port = uri.port_u16().unwrap_or(default_port);
    let tcp = TcpStream::connect((host, port)).await?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

fn extract_unbracketed_host(uri: &Uri) -> Result<&str, io::Error> {
    let raw_host = uri
        .host()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "upstream URI missing host"))?;
    let unbracketed = raw_host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream URI has empty host",
        ));
    }
    Ok(unbracketed)
}

async fn perform_tls_handshake(
    tcp: TcpStream,
    tls_config: &Arc<RustlsClientConfig>,
    override_sni: Option<&str>,
    fallback_host: &str,
) -> Result<TlsStream<TcpStream>, io::Error> {
    let sni_target = override_sni
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_host);
    let server_name = ServerName::try_from(sni_target.to_owned()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS SNI server name `{sni_target}`"),
        )
    })?;
    let connector = TlsConnector::from(Arc::clone(tls_config));
    connector.connect(server_name, tcp).await
}

/// Builds a `Rustls` [`RustlsClientConfig`] honoring `target_ca_cert_file` and `target_insecure_skip_verify`.
///
/// Offers `http/1.1` ALPN (matching Nginx `proxy_http_version 1.1`) so virtual-host `Host` preservation,
/// `SSE` zero-buffer streaming, and `101 WebSocket` upgrades operate identically without HTTP/2 `:authority` conflicts.
pub(crate) fn build_upstream_tls_client_config(
    ca_cert_file: Option<&Path>,
    insecure_skip_verify: bool,
) -> Result<Arc<RustlsClientConfig>, io::Error> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut client_config = if insecure_skip_verify {
        RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureSkipServerCertVerifier::new()))
            .with_no_client_auth()
    } else {
        let mut root_store = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = root_store.add(cert);
        }
        if let Some(ca_path) = ca_cert_file {
            append_pem_ca_file(&mut root_store, ca_path)?;
        }
        RustlsClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };

    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(client_config))
}

fn append_pem_ca_file(
    root_store: &mut rustls::RootCertStore,
    ca_path: &Path,
) -> Result<(), io::Error> {
    let iter = CertificateDer::pem_file_iter(ca_path).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("failed to read CA file `{}`: {err}", ca_path.display()),
        )
    })?;
    let mut added = 0_usize;
    for item in iter {
        let cert = item.map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed PEM cert in `{}`: {err}", ca_path.display()),
            )
        })?;
        root_store.add(cert).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("rejected CA cert in `{}`: {err}", ca_path.display()),
            )
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("CA file `{}` contains zero certificates", ca_path.display()),
        ));
    }
    Ok(())
}

/// Encodes a Unix domain socket path into a pool-isolated internal `Hyper` request [`Uri`]
/// (`unix://sock-<hex_path><path_and_query>`).
pub(crate) fn encode_unix_pool_uri(socket_path: &Path, path_and_query: &str) -> Option<Uri> {
    #[cfg(unix)]
    let raw_bytes = {
        use std::os::unix::ffi::OsStrExt;
        socket_path.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let raw_bytes = socket_path.to_str()?.as_bytes();

    if raw_bytes.is_empty() {
        return None;
    }
    let mut authority = String::with_capacity(UNIX_URI_HOST_PREFIX.len() + raw_bytes.len() * 2);
    authority.push_str(UNIX_URI_HOST_PREFIX);
    for &byte in raw_bytes {
        let _ = write!(authority, "{byte:02x}");
    }
    Uri::builder()
        .scheme("unix")
        .authority(authority.as_str())
        .path_and_query(path_and_query)
        .build()
        .ok()
}

#[cfg(unix)]
fn decode_unix_uri_host(encoded_host: &str) -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    let hex_part = encoded_host.strip_prefix(UNIX_URI_HOST_PREFIX)?;
    let (pairs, remainder) = hex_part.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_char, lo_char] in pairs {
        let hi = decode_hex_nibble(hi_char)?;
        let lo = decode_hex_nibble(lo_char)?;
        out.push((hi << 4) | lo);
    }
    Some(PathBuf::from(OsString::from_vec(out)))
}

#[cfg(unix)]
const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Custom `Rustls` certificate verifier used exclusively when `server.target_insecure_skip_verify = true`.
///
/// Still verifies TLS 1.2 / TLS 1.3 handshake transcript signatures via `aws_lc_rs` while skipping X.509
/// CA trust-chain and hostname checks for self-signed internal origins.
#[derive(Debug)]
struct InsecureSkipServerCertVerifier {
    supported_algorithms: WebPkiSupportedAlgorithms,
}

impl InsecureSkipServerCertVerifier {
    fn new() -> Self {
        Self {
            supported_algorithms: rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for InsecureSkipServerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algorithms.supported_schemes()
    }
}
