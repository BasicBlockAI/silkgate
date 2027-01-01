//! In-process RFC 8555 (`ACME v2`) & RFC 8737 (`TLS-ALPN-01` / `HTTP-01`) mock CA server for integration tests.

#[path = "mock_acme_probes.rs"]
mod mock_acme_probes;

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use mock_acme_probes::{
    extract_p256_pubkey_from_pkcs10_csr, verify_http_01_probe, verify_tls_alpn_01_probe,
};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::CertificateDer;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio::sync::watch;

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Clone)]
struct MockOrderState {
    domain: String,
    token: String,
    authz_valid: bool,
    authz_failed: Option<String>,
    cert_pem: Option<String>,
}

pub(crate) struct MockAcmeCa {
    base_url: String,
    pub(crate) ca_root_der: CertificateDer<'static>,
    ca_root_pem: String,
    ca_key_pem: String,
    gateway_https_addr: SocketAddr,
    gateway_http_addr: Option<SocketAddr>,
    force_bad_nonce_once: AtomicBool,
    pub(crate) force_fail_challenges: AtomicBool,
    pub(crate) fail_http01_only: AtomicBool,
    nonce_seq: AtomicU64,
    jwk_thumbprint: Mutex<String>,
    orders: Mutex<HashMap<String, MockOrderState>>,
}

impl MockAcmeCa {
    fn next_nonce(&self) -> String {
        let seq = self.nonce_seq.fetch_add(1, Ordering::Relaxed);
        format!("mock-nonce-{seq:08x}")
    }

    fn sign_csr_for_domain(&self, domain: &str, csr_der: &[u8]) -> Result<String, String> {
        let csr_public_key = extract_p256_pubkey_from_pkcs10_csr(csr_der).ok_or_else(|| {
            String::from("failed extracting P-256 SubjectPublicKeyInfo from PKCS#10 CSR")
        })?;
        let ca_key = KeyPair::from_pem(&self.ca_key_pem).map_err(|e| e.to_string())?;
        let mut ca_params = CertificateParams::new(Vec::new()).map_err(|e| e.to_string())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "SilkGate Mock ACME Root CA");
        ca_params.distinguished_name = ca_dn;
        let issuer = Issuer::from_params(&ca_params, ca_key);

        let mut leaf_params =
            CertificateParams::new(vec![domain.to_owned()]).map_err(|e| e.to_string())?;
        let mut leaf_dn = DistinguishedName::new();
        leaf_dn.push(DnType::CommonName, domain);
        leaf_params.distinguished_name = leaf_dn;
        let leaf = leaf_params
            .signed_by(&csr_public_key, &issuer)
            .map_err(|e| format!("Mock CA failed signing CSR: {e}"))?;
        Ok(format!("{}{}", leaf.pem(), self.ca_root_pem))
    }
}

async fn handle_mock_acme_request(
    ca: Arc<MockAcmeCa>,
    req: Request<Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(handle_mock_acme_request_inner(ca, req).await)
}

fn build_acme_response(
    nonce: &str,
    status: StatusCode,
    ctype: &str,
    location: Option<String>,
    body: Bytes,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ctype)
        .header("replay-nonce", nonce);
    if let Some(loc) = location {
        builder = builder.header(header::LOCATION, loc);
    }
    builder
        .body(Full::new(body))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

async fn handle_mock_acme_request_inner(
    ca: Arc<MockAcmeCa>,
    req: Request<Incoming>,
) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let nonce = ca.next_nonce();

    if method == Method::GET && path == "/directory" {
        let body = json!({
            "newNonce": format!("{}/new-nonce", ca.base_url),
            "newAccount": format!("{}/new-account", ca.base_url),
            "newOrder": format!("{}/new-order", ca.base_url),
        })
        .to_string();
        return build_acme_response(
            &nonce,
            StatusCode::OK,
            "application/json",
            None,
            Bytes::from(body),
        );
    }
    if (method == Method::HEAD || method == Method::GET) && path == "/new-nonce" {
        let status = if method == Method::HEAD {
            StatusCode::OK
        } else {
            StatusCode::NO_CONTENT
        };
        return build_acme_response(&nonce, status, "application/json", None, Bytes::new());
    }

    let Ok(collected) = req.into_body().collect().await else {
        return build_acme_response(
            &nonce,
            StatusCode::BAD_REQUEST,
            "application/problem+json",
            None,
            Bytes::from_static(
                br#"{"type":"urn:ietf:params:acme:error:malformed","detail":"bad body"}"#,
            ),
        );
    };
    if ca.force_bad_nonce_once.swap(false, Ordering::SeqCst) {
        return build_acme_response(
            &nonce,
            StatusCode::BAD_REQUEST,
            "application/problem+json",
            None,
            Bytes::from_static(
                br#"{"type":"urn:ietf:params:acme:error:badNonce","detail":"stale nonce"}"#,
            ),
        );
    }

    let Ok(jws) = serde_json::from_slice::<Value>(&collected.to_bytes()) else {
        return build_acme_response(
            &nonce,
            StatusCode::BAD_REQUEST,
            "application/problem+json",
            None,
            Bytes::from_static(br#"{"detail":"invalid JWS JSON"}"#),
        );
    };
    let protected_bytes = jws
        .get("protected")
        .and_then(Value::as_str)
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .unwrap_or_default();
    let protected_val: Value = serde_json::from_slice(&protected_bytes).unwrap_or_default();
    let payload_bytes = jws
        .get("payload")
        .and_then(Value::as_str)
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .unwrap_or_default();
    let payload_val: Value = if payload_bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&payload_bytes).unwrap_or_default()
    };

    dispatch_mock_jws_endpoint(&ca, &path, &nonce, &protected_val, &payload_val).await
}

async fn dispatch_mock_jws_endpoint(
    ca: &MockAcmeCa,
    path: &str,
    nonce: &str,
    protected_val: &Value,
    payload_val: &Value,
) -> Response<Full<Bytes>> {
    if path == "/new-account" {
        if let Some(jwk) = protected_val.get("jwk") {
            let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or("");
            let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or("");
            let x = jwk.get("x").and_then(Value::as_str).unwrap_or("");
            let y = jwk.get("y").and_then(Value::as_str).unwrap_or("");
            let canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#);
            let thumb = URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()));
            if let Ok(mut guard) = ca.jwk_thumbprint.lock() {
                *guard = thumb;
            }
        }
        return build_acme_response(
            nonce,
            StatusCode::CREATED,
            "application/json",
            Some(format!("{}/acct/1", ca.base_url)),
            Bytes::from_static(br#"{"status":"valid"}"#),
        );
    }

    if path.starts_with("/acct/") {
        return build_acme_response(
            nonce,
            StatusCode::OK,
            "application/json",
            Some(format!("{}{path}", ca.base_url)),
            Bytes::from_static(br#"{"status":"valid"}"#),
        );
    }

    if path == "/new-order" {
        let domain = payload_val
            .get("identifiers")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|id| id.get("value"))
            .and_then(Value::as_str)
            .unwrap_or("unknown.example.com")
            .to_owned();
        let order_id = format!("ord-{}", ca.nonce_seq.fetch_add(1, Ordering::Relaxed));
        let token = format!("tok_{}_abcdef0123456789", order_id.replace('-', "_"));
        if let Ok(mut guard) = ca.orders.lock() {
            guard.insert(
                order_id.clone(),
                MockOrderState {
                    domain,
                    token,
                    authz_valid: false,
                    authz_failed: None,
                    cert_pem: None,
                },
            );
        }
        let body = json!({
            "status": "pending",
            "authorizations": [format!("{}/authz/{order_id}", ca.base_url)],
            "finalize": format!("{}/finalize/{order_id}", ca.base_url),
        })
        .to_string();
        return build_acme_response(
            nonce,
            StatusCode::CREATED,
            "application/json",
            Some(format!("{}/order/{order_id}", ca.base_url)),
            Bytes::from(body),
        );
    }

    if let Some(order_id) = path.strip_prefix("/authz/") {
        return handle_mock_authz(ca, order_id, nonce);
    }
    if let Some(rest) = path.strip_prefix("/chal/") {
        return handle_mock_challenge(ca, rest, nonce).await;
    }
    if let Some(order_id) = path.strip_prefix("/order/") {
        return handle_mock_order_poll(ca, order_id, nonce);
    }
    if let Some(order_id) = path.strip_prefix("/finalize/") {
        return handle_mock_finalize(ca, order_id, payload_val, nonce);
    }
    if let Some(order_id) = path.strip_prefix("/cert/")
        && let Some(pem) = ca
            .orders
            .lock()
            .ok()
            .and_then(|g| g.get(order_id).and_then(|s| s.cert_pem.clone()))
    {
        return build_acme_response(
            nonce,
            StatusCode::OK,
            "application/pem-certificate-chain",
            None,
            Bytes::from(pem),
        );
    }

    build_acme_response(
        nonce,
        StatusCode::NOT_FOUND,
        "application/json",
        None,
        Bytes::new(),
    )
}

fn handle_mock_authz(ca: &MockAcmeCa, order_id: &str, nonce: &str) -> Response<Full<Bytes>> {
    let Some(st) = ca.orders.lock().ok().and_then(|g| g.get(order_id).cloned()) else {
        return build_acme_response(
            nonce,
            StatusCode::NOT_FOUND,
            "application/json",
            None,
            Bytes::new(),
        );
    };
    let status_str = if st.authz_valid {
        "valid"
    } else if st.authz_failed.is_some() {
        "invalid"
    } else {
        "pending"
    };
    let err_obj = st
        .authz_failed
        .as_ref()
        .map(|detail| json!({"type":"urn:ietf:params:acme:error:connection","detail": detail}));
    let body = json!({
        "identifier": {
            "type": "dns",
            "value": st.domain,
        },
        "status": status_str,
        "challenges": [
            {
                "type": "http-01",
                "url": format!("{}/chal/{order_id}/http", ca.base_url),
                "token": st.token,
                "status": status_str,
                "error": err_obj,
            },
            {
                "type": "tls-alpn-01",
                "url": format!("{}/chal/{order_id}/alpn", ca.base_url),
                "token": st.token,
                "status": status_str,
                "error": err_obj,
            }
        ]
    })
    .to_string();
    build_acme_response(
        nonce,
        StatusCode::OK,
        "application/json",
        None,
        Bytes::from(body),
    )
}

async fn handle_mock_challenge(ca: &MockAcmeCa, rest: &str, nonce: &str) -> Response<Full<Bytes>> {
    let (order_id, kind) = rest.split_once('/').unwrap_or((rest, "alpn"));
    let Some(st) = ca.orders.lock().ok().and_then(|g| g.get(order_id).cloned()) else {
        return build_acme_response(
            nonce,
            StatusCode::NOT_FOUND,
            "application/json",
            None,
            Bytes::new(),
        );
    };
    let thumb = ca
        .jwk_thumbprint
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let expected_key_auth = format!("{}.{thumb}", st.token);

    let verify_res = if ca.force_fail_challenges.load(Ordering::Acquire) {
        Err(String::from("simulated DNS A record not pointed yet"))
    } else if kind == "http" && ca.fail_http01_only.load(Ordering::Acquire) {
        Err(String::from(
            "simulated cloud firewall blocking external TCP :80",
        ))
    } else if kind == "http" {
        match ca.gateway_http_addr {
            Some(http_addr) => {
                verify_http_01_probe(http_addr, &st.domain, &st.token, &expected_key_auth).await
            }
            None => Err(String::from("Mock CA missing HTTP-01 port")),
        }
    } else {
        verify_tls_alpn_01_probe(ca.gateway_https_addr, &st.domain, &expected_key_auth).await
    };

    if let Ok(mut guard) = ca.orders.lock()
        && let Some(entry) = guard.get_mut(order_id)
    {
        match verify_res {
            Ok(()) => entry.authz_valid = true,
            Err(err) => entry.authz_failed = Some(err),
        }
    }
    let chal_type = if kind == "http" {
        "http-01"
    } else {
        "tls-alpn-01"
    };
    let chal_body = json!({
        "type": chal_type,
        "url": format!("{}/chal/{order_id}/{kind}", ca.base_url),
        "token": st.token,
        "status": "processing",
    })
    .to_string();
    build_acme_response(
        nonce,
        StatusCode::OK,
        "application/json",
        None,
        Bytes::from(chal_body),
    )
}

fn handle_mock_order_poll(ca: &MockAcmeCa, order_id: &str, nonce: &str) -> Response<Full<Bytes>> {
    let Some(st) = ca.orders.lock().ok().and_then(|g| g.get(order_id).cloned()) else {
        return build_acme_response(
            nonce,
            StatusCode::NOT_FOUND,
            "application/json",
            None,
            Bytes::new(),
        );
    };
    let status_str = if st.cert_pem.is_some() {
        "valid"
    } else if st.authz_valid {
        "ready"
    } else if st.authz_failed.is_some() {
        "invalid"
    } else {
        "pending"
    };
    let cert_url = st
        .cert_pem
        .as_ref()
        .map(|_| format!("{}/cert/{order_id}", ca.base_url));
    let body = json!({
        "status": status_str,
        "authorizations": [format!("{}/authz/{order_id}", ca.base_url)],
        "finalize": format!("{}/finalize/{order_id}", ca.base_url),
        "certificate": cert_url,
    })
    .to_string();
    build_acme_response(
        nonce,
        StatusCode::OK,
        "application/json",
        None,
        Bytes::from(body),
    )
}

fn handle_mock_finalize(
    ca: &MockAcmeCa,
    order_id: &str,
    payload_val: &Value,
    nonce: &str,
) -> Response<Full<Bytes>> {
    let csr_der = payload_val
        .get("csr")
        .and_then(Value::as_str)
        .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
        .unwrap_or_default();
    let Some(domain) = ca
        .orders
        .lock()
        .ok()
        .and_then(|g| g.get(order_id).map(|s| s.domain.clone()))
    else {
        return build_acme_response(
            nonce,
            StatusCode::NOT_FOUND,
            "application/json",
            None,
            Bytes::new(),
        );
    };
    match ca.sign_csr_for_domain(&domain, &csr_der) {
        Ok(pem_chain) => {
            if let Ok(mut guard) = ca.orders.lock()
                && let Some(entry) = guard.get_mut(order_id)
            {
                entry.cert_pem = Some(pem_chain);
            }
            let body = json!({
                "status": "valid",
                "authorizations": [format!("{}/authz/{order_id}", ca.base_url)],
                "finalize": format!("{}/finalize/{order_id}", ca.base_url),
                "certificate": format!("{}/cert/{order_id}", ca.base_url),
            })
            .to_string();
            build_acme_response(
                nonce,
                StatusCode::OK,
                "application/json",
                None,
                Bytes::from(body),
            )
        }
        Err(err) => build_acme_response(
            nonce,
            StatusCode::BAD_REQUEST,
            "application/problem+json",
            None,
            Bytes::from(json!({"detail": err}).to_string()),
        ),
    }
}

pub(crate) async fn spawn_mock_acme_ca(
    https_target_addr: SocketAddr,
    http01_redirect_addr: Option<SocketAddr>,
    force_bad_nonce_once: bool,
    mut shutdown_rx: watch::Receiver<bool>,
) -> TestResult<(SocketAddr, Arc<MockAcmeCa>)> {
    let ca_listener = TcpListener::bind("127.0.0.1:0").await?;
    let ca_addr = ca_listener.local_addr()?;

    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut ca_params = CertificateParams::new(Vec::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "SilkGate Mock ACME Root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let mock_ca = Arc::new(MockAcmeCa {
        base_url: format!("http://{ca_addr}"),
        ca_root_der: ca_cert.der().clone(),
        ca_root_pem: ca_cert.pem(),
        ca_key_pem: ca_key.serialize_pem(),
        gateway_https_addr: https_target_addr,
        gateway_http_addr: http01_redirect_addr,
        force_bad_nonce_once: AtomicBool::new(force_bad_nonce_once),
        force_fail_challenges: AtomicBool::new(false),
        fail_http01_only: AtomicBool::new(false),
        nonce_seq: AtomicU64::new(1),
        jwk_thumbprint: Mutex::new(String::new()),
        orders: Mutex::new(HashMap::new()),
    });

    let ca_clone = Arc::clone(&mock_ca);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = ca_listener.accept() => {
                    let ca_svc_ref = Arc::clone(&ca_clone);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req| handle_mock_acme_request(Arc::clone(&ca_svc_ref), req));
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });
    Ok((ca_addr, mock_ca))
}
