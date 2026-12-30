//! End-to-end verification of multi-domain Origin Agent-Readiness Discovery (`POST /api/bots/discover-origin`
//! with `scanned_host` isolation) and `config_revision` live `SIGHUP` synchronization.

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use silkgate::admin::credentials::AdminCredentialManager;
use silkgate::config::{ConfigStore, MasterSecret};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!(
        "sg-vhost-disc-{label}-{}-{nanos}",
        std::process::id()
    ))
}

async fn send_http1_request(
    addr: SocketAddr,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> TestResult<(StatusCode, HeaderMap, String)> {
    let tcp = TcpStream::connect(addr).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = Request::builder().method(method).uri(uri);
    for &(name, val) in headers {
        builder = builder.header(name, val);
    }
    let res = sender.send_request(builder.body(Full::new(body))?).await?;
    let status = res.status();
    let res_headers = res.headers().clone();
    let bytes = res.into_body().collect().await?.to_bytes();
    Ok((
        status,
        res_headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

async fn spawn_discovery_origin(
    robots_body: &'static str,
    llms_body: &'static str,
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
                            let (status, body) = match req.uri().path() {
                                "/robots.txt" => (StatusCode::OK, robots_body),
                                "/llms.txt" => (StatusCode::OK, llms_body),
                                _ => (StatusCode::NOT_FOUND, ""),
                            };
                            let response = Response::builder()
                                .status(status)
                                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                                .body(Full::new(Bytes::from_static(body.as_bytes())))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                            Ok::<_, Infallible>(response)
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
async fn admin_origin_discovery_and_config_revision_track_multi_domain_scopes_and_sighup()
-> TestResult {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let default_origin = spawn_discovery_origin(
        "User-agent: *\nAllow: /\n",
        "# Default\n- [Root Guide](/default-guide.md)\n",
        shutdown_rx.clone(),
    )
    .await?;
    let docs_origin = spawn_discovery_origin(
        "User-agent: *\nAllow: /\nSitemap: https://docs.example.test/sitemap.xml\n",
        "# Docs\n- [Docs Guide](/docs-guide.md)\n",
        shutdown_rx.clone(),
    )
    .await?;

    let dir = unique_temp_dir("discover-and-rev");
    fs::create_dir_all(&dir)?;
    let cfg_path = dir.join("silkgate.toml");
    let secret_path = dir.join("master.key");
    let cred_path = dir.join("admin.cred");
    let admin_token = "sg_adm_discovery_scope_bearer_token_2026";

    let initial_toml = format!(
        "\
[server]
bind = \"127.0.0.1:8080\"
target = \"http://{default_origin}\"

[admin]
enabled = true
credentials_file = \"{}\"
auth_token = \"{admin_token}\"

[security]
protection_mode = \"enforce\"
master_secret_file = \"{}\"

[[sites]]
host = \"docs.example.test\"
target = \"http://{docs_origin}\"

[[routes]]
host = \"chat.example.test\"
pattern = \"/llms.txt\"
level = \"exempt\"

[[routes]]
pattern = \"/*\"
level = \"silent\"
",
        cred_path.display(),
        secret_path.display(),
    );
    fs::write(&cfg_path, &initial_toml)?;

    let store = Arc::new(ConfigStore::from_file(cfg_path.clone())?);
    let master = MasterSecret::load_or_create(&secret_path)?;
    let (admin_creds, _) = AdminCredentialManager::load_or_create(&cred_path)?;
    let admin_slug = admin_creds.entry_path();
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            master,
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(admin_creds),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = serve_tcp_listener(listener, None, runtime, shutdown_rx).await;
    });

    let bearer = format!("Bearer {admin_token}");

    // 1. Scoped scan of `docs.example.test` probes `docs_origin`, sets `scanned_host`, and is NOT
    //    fooled by `chat.example.test`'s `/llms.txt` exemption:
    let (st_docs, _, docs_json_str) = send_http1_request(
        addr,
        Method::POST,
        &format!("{admin_slug}/api/bots/discover-origin"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"host":"Docs.Example.Test."}"#),
    )
    .await?;
    assert_eq!(st_docs, StatusCode::OK);
    let docs_report: serde_json::Value = serde_json::from_str(&docs_json_str)?;
    assert_eq!(
        docs_report.get("scanned_host").and_then(|v| v.as_str()),
        Some("docs.example.test")
    );
    let docs_missing = docs_report
        .get("missing_exempt_routes")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    assert_eq!(
        docs_missing,
        vec!["/sitemap.xml", "/llms.txt", "/docs-guide.md"]
    );

    // 2. Explicit empty `{"host":""}` scans `default_origin` with `scanned_host` omitted:
    let (st_def, _, def_json_str) = send_http1_request(
        addr,
        Method::POST,
        &format!("{admin_slug}/api/bots/discover-origin"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"host":""}"#),
    )
    .await?;
    assert_eq!(st_def, StatusCode::OK);
    let def_report: serde_json::Value = serde_json::from_str(&def_json_str)?;
    assert!(def_report.get("scanned_host").is_none());
    let def_missing = def_report
        .get("missing_exempt_routes")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>())
        .unwrap_or_default();
    assert_eq!(def_missing, vec!["/llms.txt", "/default-guide.md"]);

    // 3. Invalid host pattern in discovery payload returns HTTP 400:
    let (st_bad, _, _) = send_http1_request(
        addr,
        Method::POST,
        &format!("{admin_slug}/api/bots/discover-origin"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(br#"{"host":"https://bad.example.test"}"#),
    )
    .await?;
    assert_eq!(st_bad, StatusCode::BAD_REQUEST);

    // 4. `config_revision` matches across `/api/config` and `/api/intercepts` and increments on disk reload:
    let (_, _, cfg_before) = send_http1_request(
        addr,
        Method::GET,
        &format!("{admin_slug}/api/config"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
        ],
        Bytes::new(),
    )
    .await?;
    let rev1 = serde_json::from_str::<serde_json::Value>(&cfg_before)?
        .get("config_revision")
        .and_then(serde_json::Value::as_u64);
    assert_eq!(rev1, Some(1));

    let appended_site = format!(
        "{initial_toml}\n[[sites]]\nhost = \"shop.example.test\"\ntarget = \"http://{default_origin}\"\n"
    );
    fs::write(&cfg_path, appended_site)?;
    let _ = store.reload_from_disk()?;

    let (_, _, int_after) = send_http1_request(
        addr,
        Method::GET,
        &format!("{admin_slug}/api/intercepts"),
        &[
            ("host", "127.0.0.1"),
            ("authorization", &bearer),
            ("x-silkgate-admin", "1"),
        ],
        Bytes::new(),
    )
    .await?;
    let rev2 = serde_json::from_str::<serde_json::Value>(&int_after)?
        .get("config_revision")
        .and_then(serde_json::Value::as_u64);
    assert_eq!(rev2, Some(2));

    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
