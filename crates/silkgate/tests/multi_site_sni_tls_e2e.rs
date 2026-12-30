//! End-to-end verification of standalone `Rustls` SNI multi-certificate hosting (`[[sites]]`
//! `cert_file` & `key_file`), RFC 6125 single-label wildcard SNI resolution, RFC 9110 §15.5.20
//! `421 Misdirected Request` HTTP/2 connection-coalescing defense, and `SIGHUP` `ArcSwap` hot reload.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use silkgate::config::{
    ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig, SiteConfig,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::healthcheck::check_gateway_health;
use silkgate::proxy::listener::serve_reloadable_tcp_listener;
use silkgate::proxy::sni_tls::{ListenerTlsReloadHandle, load_gateway_rustls_bundle};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const MULTISITE_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBoTCCAUegAwIBAgIUXresYEXBN1PWlJ+cH+bViolOdoMwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMCUxIzAhBgNVBAMMGlNpbGtHYXRlIE11
bHRpU2l0ZSBUZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8wQpThrP
btQAJOIHQ+FtGv/+q49Q2JXkPQ2LQC8aWy/0ai5S1PG9JsSHF0boGPDrtVZs9auH
LMF4GcSe9238GqNTMFEwHQYDVR0OBBYEFJj9OCHkKw2i0e54/Y8swFjoU4i+MB8G
A1UdIwQYMBaAFJj9OCHkKw2i0e54/Y8swFjoU4i+MA8GA1UdEwEB/wQFMAMBAf8w
CgYIKoZIzj0EAwIDSAAwRQIhAN/8wbnn9yrghPbvxm4+baeHpc87V8OvdnMDVy2L
Va+GAiAjMv3guSRwiCv1eTCDv/wVrrXoAUfOmnMi1L2O1hX78Q==
-----END CERTIFICATE-----
";

const DEFAULT_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIB1zCCAX6gAwIBAgIUVnmA+U8Iq15C7+N66+6ceSM0a24wCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMBIxEDAOBgNVBAMMB2RlZmF1bHQwWTAT
BgcqhkjOPQIBBggqhkjOPQMBBwNCAASxgYMZLC0NBET4Y7rK3fZ88SMNv63reebR
5b5TmG5E7RmlBsqpijUeUmvVA9qqglmp6fFalddi4Wy5tc3CQMY6o4GcMIGZMAkG
A1UdEwQCMAAwCwYDVR0PBAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMCoGA1Ud
EQQjMCGCFGRlZmF1bHQuZXhhbXBsZS50ZXN0gglsb2NhbGhvc3QwHQYDVR0OBBYE
FLsSf0oMr5qQ4Lyz+Y0uhGGMY41IMB8GA1UdIwQYMBaAFJj9OCHkKw2i0e54/Y8s
wFjoU4i+MAoGCCqGSM49BAMCA0cAMEQCIGrk9s63fQw1Z9ZIrEeyGE4vrbHddfMZ
z1mnpspCxS2nAiAF7Cbf5llAYSl4ZaIx0DUrr804IYn5sgFyla5thT6MRA==
-----END CERTIFICATE-----
";

const DEFAULT_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgnH0/Zrem96gSGtL6
00vhi9bxKkp98Oqx9uytrH3Ry8uhRANCAASxgYMZLC0NBET4Y7rK3fZ88SMNv63r
eebR5b5TmG5E7RmlBsqpijUeUmvVA9qqglmp6fFalddi4Wy5tc3CQMY6
-----END PRIVATE KEY-----
";

const SITE_A_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIByzCCAXGgAwIBAgIUVnmA+U8Iq15C7+N66+6ceSM0a28wCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMBExDzANBgNVBAMMBnNpdGVfYTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABKx1dCkG1BU/AzAuGR5t0+b+7qEIf0RKZaFk
AhH7KL4/vcgRFR96Y06W0pvz7bt/o/ooyhg95nCZP5gvx4tNYTGjgZAwgY0wCQYD
VR0TBAIwADALBgNVHQ8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHgYDVR0R
BBcwFYITc2l0ZS1hLmV4YW1wbGUudGVzdDAdBgNVHQ4EFgQUSaWrBIBFrG0Nsm/K
+ynOAHLZQBMwHwYDVR0jBBgwFoAUmP04IeQrDaLR7nj9jyzAWOhTiL4wCgYIKoZI
zj0EAwIDSAAwRQIhAPh1m4N/K8RYXRRhdp2n0lmAacASbKA9PqtB5/jygCMZAiBz
0sBFF77yFhrYzFXD1qcohACOKyqBqxZZ9a2w0gto2Q==
-----END CERTIFICATE-----
";

const SITE_A_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgNY2JPyEIRDSBbSee
EZ+WwpHE0rbazDh0U0FHkUfqDxShRANCAASsdXQpBtQVPwMwLhkebdPm/u6hCH9E
SmWhZAIR+yi+P73IERUfemNOltKb8+27f6P6KMoYPeZwmT+YL8eLTWEx
-----END PRIVATE KEY-----
";

const SITE_A_ROTATED_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIB6zCCAZGgAwIBAgIUVnmA+U8Iq15C7+N66+6ceSM0a3AwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMBkxFzAVBgNVBAMMDnNpdGVfYV9yb3Rh
dGVkMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsGzrRyUqwTxZfuWBpwO/G3w4
bsVCcT3jwm8Sx8qLGDnfyl0AiKqpHp0NmJ3lOvw0BsAlRpo3MoDLO4kI/AQEGaOB
qDCBpTAJBgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcD
ATA2BgNVHREELzAtghNzaXRlLWEuZXhhbXBsZS50ZXN0ghZyb3RhdGVkLWEuZXhh
bXBsZS50ZXN0MB0GA1UdDgQWBBQ7dzX7zdUx8C2eZSBsWA7gHUC00jAfBgNVHSME
GDAWgBSY/Tgh5CsNotHueP2PLMBY6FOIvjAKBggqhkjOPQQDAgNIADBFAiAwqYSw
qYzo51m+gWFwoSHeBgGYY7jy/VH1NhzYdS/gzQIhAKauJCXziTNeBcSHeVk6kUNV
DGVdDj4VlsEin+JA7mUc
-----END CERTIFICATE-----
";

const SITE_A_ROTATED_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPB2/jw9YXUpwwr4v
eXuRTAE9lSl7hK2nwBOi+aVYHQKhRANCAASwbOtHJSrBPFl+5YGnA78bfDhuxUJx
PePCbxLHyosYOd/KXQCIqqkenQ2YneU6/DQGwCVGmjcygMs7iQj8BAQZ
-----END PRIVATE KEY-----
";

const WILDCARD_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBzDCCAXOgAwIBAgIUVnmA+U8Iq15C7+N66+6ceSM0a3EwCgYIKoZIzj0EAwIw
JTEjMCEGA1UEAwwaU2lsa0dhdGUgTXVsdGlTaXRlIFRlc3QgQ0EwIBcNMjYxMjI5
MTIwNTQyWhgPMjA1NjEyMjExMjA1NDJaMBMxETAPBgNVBAMMCHdpbGRjYXJkMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE07vXV22TuIAH6WORrOd9XuPpJkzS+BtV
M+QevPePYZBu6Mz7uw1OYxXuCuLLQfBHLFdKddoPJdQhK3r1U2Zw56OBkDCBjTAJ
BgNVHRMEAjAAMAsGA1UdDwQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAeBgNV
HREEFzAVghMqLndpbGQuZXhhbXBsZS50ZXN0MB0GA1UdDgQWBBRvlh5Se48eIRTg
QNwjJxjt8Xj4uzAfBgNVHSMEGDAWgBSY/Tgh5CsNotHueP2PLMBY6FOIvjAKBggq
hkjOPQQDAgNHADBEAiAiTzabzWbFYaVpHyWlITTlPYN56oBfoIuGSJNLv2IuewIg
cOJ9wp9SscLdW+Ne9bM/mrPBQwLUaqmYE5kgvPbfYmg=
-----END CERTIFICATE-----
";

const WILDCARD_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgVHdfEcEiHp37+zBJ
NN49BPuTZJ/XYs9m/4cx9EstfsehRANCAATTu9dXbZO4gAfpY5Gs531e4+kmTNL4
G1Uz5B68949hkG7ozPu7DU5jFe4K4stB8EcsV0p12g8l1CErevVTZnDn
-----END PRIVATE KEY-----
";

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-sni-{label}-{}-{nanos}", std::process::id()))
}

async fn spawn_tagged_origin(
    label: &'static str,
    mut shutdown_rx: watch::Receiver<bool>,
) -> TestResult<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| async move {
                            let host = req
                                .headers()
                                .get(header::HOST)
                                .and_then(|val| val.to_str().ok())
                                .unwrap_or("-");
                            let payload = format!("{label}|host={host}|path={}", req.uri().path());
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(payload))))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn standalone_rustls_sni_serves_per_site_certs_blocks_h2_coalescing_421_and_hot_reloads()
-> TestResult {
    let dir = unique_temp_dir("sni-h2");
    fs::create_dir_all(&dir)?;
    let ca_path = dir.join("ca.pem");
    let def_cert = dir.join("default.crt");
    let def_key = dir.join("default.key");
    let a_cert = dir.join("a.crt");
    let a_key = dir.join("a.key");
    let wild_cert = dir.join("wild.crt");
    let wild_key = dir.join("wild.key");
    fs::write(&ca_path, MULTISITE_CA_PEM)?;
    fs::write(&def_cert, DEFAULT_CERT_PEM)?;
    fs::write(&def_key, DEFAULT_KEY_PEM)?;
    fs::write(&a_cert, SITE_A_CERT_PEM)?;
    fs::write(&a_key, SITE_A_KEY_PEM)?;
    fs::write(&wild_cert, WILDCARD_CERT_PEM)?;
    fs::write(&wild_key, WILDCARD_KEY_PEM)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let default_origin = spawn_tagged_origin("default-https", shutdown_rx.clone()).await?;
    let origin_a = spawn_tagged_origin("origin-a", shutdown_rx.clone()).await?;
    let origin_wild = spawn_tagged_origin("origin-wild", shutdown_rx.clone()).await?;

    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.bind = tls_addr.to_string();
    cfg.server.target = format!("http://{default_origin}");
    cfg.tls.cert_file = Some(def_cert);
    cfg.tls.key_file = Some(def_key);
    cfg.sites = vec![
        SiteConfig {
            host: String::from("site-a.example.test"),
            target: format!("http://{origin_a}"),
            preserve_host: None,
            target_host: None,
            target_sni: None,
            cert_file: Some(a_cert.clone()),
            key_file: Some(a_key.clone()),
        },
        SiteConfig {
            host: String::from("*.wild.example.test"),
            target: format!("http://{origin_wild}"),
            preserve_host: None,
            target_host: None,
            target_sni: None,
            cert_file: Some(wild_cert),
            key_file: Some(wild_key),
        },
    ];
    cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];

    let server_tls_bundle = load_gateway_rustls_bundle(&cfg)?.ok_or("missing TLS config")?;
    let tls_handle = ListenerTlsReloadHandle::bound(Some(server_tls_bundle));
    let tls_swap: Arc<ArcSwapOption<rustls::ServerConfig>> =
        tls_handle.listener_swap().ok_or("missing listener swap")?;
    let store = Arc::new(ConfigStore::in_memory(cfg.clone())?);
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::generate(),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_tls_listener(tls_handle.clone()),
    );
    let tls_for_listener = Arc::clone(&tls_swap);
    let listener_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(
            tls_listener,
            Some(tls_for_listener),
            runtime,
            listener_shutdown,
        )
        .await;
    });

    assert!(
        check_gateway_health(&cfg)
            .await?
            .starts_with("https://127.0.0.1:")
    );

    // Strict CA-verifying HTTP/2 Rustls client (`insecure_skip_verify = false`):
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_file_iter(&ca_path)? {
        roots.add(item?)?;
    }
    let mut client_tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_tls.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls));

    // 1. SNI `site-a.example.test` presents `SITE_A` cert; coalesced HTTP/2 stream for `app.wild.example.test` gets `421`:
    let tcp_a = TcpStream::connect(tls_addr).await?;
    let tls_a = connector
        .connect(ServerName::try_from("site-a.example.test")?, tcp_a)
        .await?;
    let (mut h2_a, h2_conn_a) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_a)).await?;
    tokio::spawn(async move {
        let _ = h2_conn_a.await;
    });
    let res_a = h2_a
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://site-a.example.test/ping")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_a.status(), StatusCode::OK);
    let body_a = res_a.into_body().collect().await?.to_bytes();
    assert_eq!(&body_a[..], b"origin-a|host=site-a.example.test|path=/ping");

    let res_coalesced = h2_a
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://app.wild.example.test/ping")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_coalesced.status(), StatusCode::MISDIRECTED_REQUEST);

    // 2. SNI `app.wild.example.test` presents `WILDCARD` cert and routes to `origin_wild`:
    let tcp_w = TcpStream::connect(tls_addr).await?;
    let tls_w = connector
        .connect(ServerName::try_from("app.wild.example.test")?, tcp_w)
        .await?;
    let (mut h2_w, h2_conn_w) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_w)).await?;
    tokio::spawn(async move {
        let _ = h2_conn_w.await;
    });
    let res_w = h2_w
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://app.wild.example.test/ping")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_w.status(), StatusCode::OK);
    let body_w = res_w.into_body().collect().await?.to_bytes();
    assert_eq!(
        &body_w[..],
        b"origin-wild|host=app.wild.example.test|path=/ping"
    );

    // 2b. Coalescing across TWO single-label subdomains covered by the SAME `WILDCARD` cert
    //     (`app.wild.example.test` -> `peer.wild.example.test`) SUCCEEDS (`200 OK`, zero false `421`),
    //     while coalescing onto `deep.sub.wild.example.test` (2 labels, not covered by RFC 6125 `*.wild`)
    //     or `site-a.example.test` (different cert) returns `421 Misdirected Request`:
    let res_same_wild = h2_w
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://peer.wild.example.test/ping")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(res_same_wild.status(), StatusCode::OK);
    let body_peer = res_same_wild.into_body().collect().await?.to_bytes();
    assert_eq!(
        &body_peer[..],
        b"origin-wild|host=peer.wild.example.test|path=/ping"
    );

    let res_two_label_coalesced = h2_w
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://deep.sub.wild.example.test/ping")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        res_two_label_coalesced.status(),
        StatusCode::MISDIRECTED_REQUEST
    );

    // 2c. Direct HTTP/1.1 over TLS with SNI `site-a.example.test` but mismatched `Host: app.wild.example.test`
    //     or malformed `Host: evil@site-a.example.test` ALSO returns `421 Misdirected Request`:
    let mut h1_tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates({
            let mut store = rustls::RootCertStore::empty();
            for item in CertificateDer::pem_file_iter(&ca_path)? {
                store.add(item?)?;
            }
            store
        })
        .with_no_client_auth();
    h1_tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let h1_connector = TlsConnector::from(Arc::new(h1_tls_cfg));

    for bad_host in ["app.wild.example.test", "evil@site-a.example.test"] {
        let tcp_h1 = TcpStream::connect(tls_addr).await?;
        let tls_h1 = h1_connector
            .connect(ServerName::try_from("site-a.example.test")?, tcp_h1)
            .await?;
        let (mut h1_sender, h1_conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tls_h1)).await?;
        tokio::spawn(async move {
            let _ = h1_conn.await;
        });
        let res_h1 = h1_sender
            .send_request(
                Request::builder()
                    .method(Method::GET)
                    .uri("/ping")
                    .header(header::HOST, bad_host)
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        assert_eq!(
            res_h1.status(),
            StatusCode::MISDIRECTED_REQUEST,
            "expected HTTP/1.1 TLS mismatch on Host `{bad_host}` to return 421"
        );
    }

    // 3. Hot-reload `SITE_A` certificate (`rotated-a.example.test` SAN added) while keeping an ALREADY-OPEN
    //    HTTP/2 connection to `site-a.example.test` alive: verify zero false `421` on in-flight `site-a.example.test`
    //    streams AND verify new handshakes serve the rotated certificate:
    let tcp_inflight = TcpStream::connect(tls_addr).await?;
    let tls_inflight = connector
        .connect(ServerName::try_from("site-a.example.test")?, tcp_inflight)
        .await?;
    let (mut h2_inflight, h2_inflight_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_inflight))
            .await?;
    tokio::spawn(async move {
        let _ = h2_inflight_conn.await;
    });

    fs::write(&a_cert, SITE_A_ROTATED_CERT_PEM)?;
    fs::write(&a_key, SITE_A_ROTATED_KEY_PEM)?;
    let mut next_sites = cfg.sites.clone();
    next_sites.push(SiteConfig {
        host: String::from("rotated-a.example.test"),
        target: format!("http://{origin_a}"),
        preserve_host: None,
        target_host: None,
        target_sni: None,
        cert_file: Some(a_cert.clone()),
        key_file: Some(a_key.clone()),
    });
    store.apply_admin_patch_and_commit(
        &silkgate::config::AdminConfigPatch {
            sites: Some(next_sites),
            ..silkgate::config::AdminConfigPatch::default()
        },
        |candidate| tls_handle.prepare_update(candidate),
        |_, prepared| tls_handle.commit_update(prepared),
    )?;
    let _ = tls_swap;

    let res_inflight_after_rot = h2_inflight
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://site-a.example.test/still-open")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(
        res_inflight_after_rot.status(),
        StatusCode::OK,
        "in-flight H2 connection to site-a.example.test must NOT receive 421 after cert renewal"
    );

    let tcp_rot = TcpStream::connect(tls_addr).await?;
    assert!(
        connector
            .connect(ServerName::try_from("rotated-a.example.test")?, tcp_rot)
            .await
            .is_ok()
    );

    // 4. Plain-HTTP startup -> `0ms` hot-activation of HTTPS via `ListenerTlsReloadHandle` + `check_gateway_health`:
    let http_first_listener = TcpListener::bind("127.0.0.1:0").await?;
    let http_first_addr = http_first_listener.local_addr()?;
    let mut http_cfg = SilkGateConfig::default_local();
    http_cfg.server.bind = http_first_addr.to_string();
    http_cfg.server.target = format!("http://{origin_a}");
    http_cfg.routes = vec![RouteRule::new("/*", RouteGateLevel::Exempt)];

    let http_tls_handle = ListenerTlsReloadHandle::bound(None);
    let http_tls_swap = http_tls_handle.listener_swap();
    let http_store = Arc::new(ConfigStore::in_memory(http_cfg.clone())?);
    let http_runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&http_store),
            MasterSecret::generate(),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_tls_listener(http_tls_handle.clone()),
    );
    let http_shutdown = shutdown_rx.clone();
    tokio::spawn(async move {
        let _ = serve_reloadable_tcp_listener(
            http_first_listener,
            http_tls_swap,
            http_runtime,
            http_shutdown,
        )
        .await;
    });

    assert!(
        check_gateway_health(&http_cfg)
            .await?
            .starts_with("http://127.0.0.1:")
    );

    let updated_https_cfg = http_store.apply_admin_patch_and_commit(
        &silkgate::config::AdminConfigPatch {
            sites: Some(vec![SiteConfig {
                host: String::from("site-a.example.test"),
                target: format!("http://{origin_a}"),
                preserve_host: None,
                target_host: None,
                target_sni: None,
                cert_file: Some(a_cert),
                key_file: Some(a_key),
            }]),
            ..silkgate::config::AdminConfigPatch::default()
        },
        |candidate| http_tls_handle.prepare_update(candidate),
        |_, prepared| http_tls_handle.commit_update(prepared),
    )?;
    assert!(
        check_gateway_health(&updated_https_cfg)
            .await?
            .starts_with("https://127.0.0.1:")
    );

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
