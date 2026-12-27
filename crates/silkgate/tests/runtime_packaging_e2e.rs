//! End-to-end runtime packaging & operational tests covering:
//! 1. `silkgate init <--nginx | --caddy | --traefik>` snippet generators & packaged `deploy/*.toml` templates
//! 2. Zero-config (`0` `silkgate.toml` on disk) binary startup with `SILKGATE_*` 12-factor container env overrides
//! 3. `SIGHUP` (`systemctl reload silkgate`) zero-downtime hot reload & corrupted-TOML survival on live TCP sockets

mod common;

use std::convert::Infallible;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use silkgate::cli::run_cli;
use silkgate::config::SilkGateConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type TestResult = Result<(), Box<dyn Error + Send + Sync>>;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn workspace_root() -> Result<PathBuf, Box<dyn Error + Send + Sync>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| "unable to resolve workspace root".into())
}

async fn reserve_ephemeral_port() -> Result<u16, Box<dyn Error + Send + Sync>> {
    let probe = TcpListener::bind("127.0.0.1:0").await?;
    Ok(probe.local_addr()?.port())
}

fn spawn_simple_origin(listener: TcpListener, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|req: Request<Incoming>| async move {
                            let body = format!("origin-ok:{}", req.uri().path());
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(body))))
                        });
                        let _ = AutoConnBuilder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    });
}

#[tokio::test]
async fn cli_init_snippets_and_packaged_deploy_toml_templates_validate_cleanly() -> TestResult {
    for flag in ["--nginx", "--caddy", "--traefik"] {
        assert_eq!(
            run_cli(&[String::from("init"), String::from(flag)]).await,
            ExitCode::SUCCESS,
            "expected `silkgate init {flag}` to succeed"
        );
    }
    assert_eq!(
        run_cli(&[String::from("init")]).await,
        ExitCode::FAILURE,
        "expected bare `silkgate init` without target proxy flag to fail"
    );

    let root = workspace_root()?;
    for template_rel in [
        "deploy/silkgate.example.toml",
        "deploy/silkgate.container.toml",
    ] {
        let template_path = root.join(template_rel);
        let parsed = SilkGateConfig::from_file(&template_path)?;
        assert!(!parsed.server.bind.is_empty() && !parsed.routes.is_empty());
    }
    let example_cfg = SilkGateConfig::from_file(&root.join("deploy/silkgate.example.toml"))?;
    assert_eq!(
        example_cfg.security.protection_mode,
        silkgate::config::ProtectionMode::Observe
    );
    let container_cfg = SilkGateConfig::from_file(&root.join("deploy/silkgate.container.toml"))?;
    assert_eq!(container_cfg.server.bind, "0.0.0.0:8080");
    assert!(container_cfg.admin.enabled);
    assert_eq!(
        container_cfg.security.protection_mode,
        silkgate::config::ProtectionMode::Observe
    );

    // Verify packaged license, third-party notices, and POSIX container launcher scripts:
    let notices = fs::read_to_string(root.join("THIRD_PARTY_NOTICES.md"))?;
    for required in ["preact", "tokio", "moka", "aws-lc-sys", "Apache License"] {
        assert!(
            notices.contains(required),
            "THIRD_PARTY_NOTICES.md missing `{required}`"
        );
    }
    let site_notices = fs::read_to_string(root.join("website/public/THIRD_PARTY_LICENSES.txt"))?;
    assert!(site_notices.contains("SIL OPEN FONT LICENSE Version 1.1"));

    #[cfg(unix)]
    {
        for script_rel in ["deploy/nginx-entrypoint.sh", "deploy/nginx-cli-shim.sh"] {
            let syntax_ok = Command::new("sh")
                .arg("-n")
                .arg(root.join(script_rel))
                .status()?
                .success();
            assert!(syntax_ok, "POSIX sh syntax check failed on `{script_rel}`");
        }
    }
    Ok(())
}

#[tokio::test]
async fn zero_config_binary_startup_with_container_env_overrides_and_healthcheck() -> TestResult {
    let dir = common::TempTestDir::new("zero-cfg-env")?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_simple_origin(origin_listener, shutdown_rx);

    let proxy_port = reserve_ephemeral_port().await?;
    let bin = env!("CARGO_BIN_EXE_silkgate");
    let token = "sg_container_env_token_99_secure";
    let hex_secret = "42".repeat(32);

    // 1. Negative guard: weak (< 24 char) `SILKGATE_ADMIN_TOKEN` MUST fail fast at startup!
    let weak_token_startup = Command::new(bin)
        .current_dir(&dir)
        .env("SILKGATE_BIND", format!("127.0.0.1:{proxy_port}"))
        .env("SILKGATE_TARGET", format!("http://{origin_addr}"))
        .env("SILKGATE_ADMIN_TOKEN", "too_short")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    assert!(!weak_token_startup.success());

    // 2. Positive zero-config startup (no `silkgate.toml` in `dir`, no `--config` argument!) driven purely by env vars:
    let mut guard = ChildGuard(
        Command::new(bin)
            .current_dir(&dir)
            .env("SILKGATE_WORKERS", "2")
            .env("SILKGATE_BIND", format!("127.0.0.1:{proxy_port}"))
            .env("SILKGATE_TARGET", format!("http://{origin_addr}"))
            .env("SILKGATE_ADMIN_TOKEN", token)
            .env("SILKGATE_MASTER_SECRET", &hex_secret)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );

    let mut healthy = false;
    for _ in 0..40 {
        let probe = Command::new(bin)
            .current_dir(&dir)
            .arg("healthcheck")
            .env("SILKGATE_BIND", format!("127.0.0.1:{proxy_port}"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if probe.success() {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert!(healthy, "zero-config silkgate binary failed healthcheck");

    let cred_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("data/admin.cred"))?)?;
    let entry_path = cred_json
        .get("entry_path")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing entry_path in data/admin.cred")?;

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // RFC 9309 `/robots.txt` forwards directly through the zero-config gateway to `SILKGATE_TARGET`:
    let robots_res = client
        .request(
            Request::builder()
                .uri(format!("http://127.0.0.1:{proxy_port}/robots.txt"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(robots_res.status(), StatusCode::OK);
    let robots_text =
        String::from_utf8(robots_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(robots_text, "origin-ok:/robots.txt");

    // Same-port secret sub-path Admin API enforces mandatory auth even on `127.0.0.1`:
    let admin_unauth = client
        .request(
            Request::builder()
                .uri(format!(
                    "http://127.0.0.1:{proxy_port}{entry_path}/api/config"
                ))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(admin_unauth.status(), StatusCode::UNAUTHORIZED);

    let admin_ok = client
        .request(
            Request::builder()
                .uri(format!(
                    "http://127.0.0.1:{proxy_port}{entry_path}/api/config"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(admin_ok.status(), StatusCode::OK);

    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &guard.0.id().to_string()])
            .status();
        let exit = guard.0.wait()?;
        assert!(exit.success());
    }
    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_signal_hot_reloads_valid_toml_and_survives_corrupted_toml_without_dropping_connections()
-> TestResult {
    let dir = common::TempTestDir::new("sighup")?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_simple_origin(origin_listener, shutdown_rx);

    let proxy_port = reserve_ephemeral_port().await?;
    let cfg_path = dir.join("silkgate.toml");
    let key_path = dir.join("master.key");

    let write_toml = |exempt_hot_route: bool| -> TestResult {
        let extra_route = if exempt_hot_route {
            "[[routes]]\npattern = \"/hot-webhook\"\nlevel = \"exempt\"\n\n"
        } else {
            ""
        };
        let toml = format!(
            "[server]\nbind = \"127.0.0.1:{proxy_port}\"\ntarget = \"http://{origin_addr}\"\n\n[security]\nmaster_secret_file = \"{}\"\n\n{extra_route}[[routes]]\npattern = \"/*\"\nlevel = \"silent\"\n",
            key_path.display()
        );
        fs::write(&cfg_path, toml)?;
        Ok(())
    };
    write_toml(false)?;

    let bin = env!("CARGO_BIN_EXE_silkgate");
    let mut guard = ChildGuard(
        Command::new(bin)
            .env("SILKGATE_WORKERS", "2")
            .args(["serve", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );

    for _ in 0..40 {
        let ok = Command::new(bin)
            .args(["healthcheck", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        if ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    // Open a single persistent TCP Keep-Alive connection across all `SIGHUP` reloads:
    let tcp = TcpStream::connect(format!("127.0.0.1:{proxy_port}")).await?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // 1. Before `SIGHUP`: `/hot-webhook` is protected (`403` JSON for non-HTML API request):
    let before_res = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("/hot-webhook")
                .header(header::HOST, "localhost")
                .header(header::ACCEPT, "application/json")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(before_res.status(), StatusCode::FORBIDDEN);
    let _ = before_res.into_body().collect().await?;

    // 2. Edit `silkgate.toml` on disk and send `SIGHUP` (`systemctl reload silkgate`):
    write_toml(true)?;
    let pid_str = guard.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid_str])
            .status()?
            .success()
    );

    let mut reloaded_ok = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let probe_res = sender
            .send_request(
                Request::builder()
                    .method(Method::POST)
                    .uri("/hot-webhook")
                    .header(header::HOST, "localhost")
                    .header(header::ACCEPT, "application/json")
                    .body(Full::new(Bytes::new()))?,
            )
            .await?;
        let status = probe_res.status();
        let body = String::from_utf8(probe_res.into_body().collect().await?.to_bytes().to_vec())?;
        if status == StatusCode::OK && body == "origin-ok:/hot-webhook" {
            reloaded_ok = true;
            break;
        }
    }
    assert!(
        reloaded_ok,
        "SIGHUP did not hot-reload `/hot-webhook` on active Keep-Alive TCP connection"
    );

    // 3. Write corrupted TOML and send `SIGHUP` again -> daemon MUST stay alive with last known-good config!
    fs::write(&cfg_path, "corrupted = [unclosed_toml")?;
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid_str])
            .status()?
            .success()
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    let survive_res = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("/hot-webhook")
                .header(header::HOST, "localhost")
                .header(header::ACCEPT, "application/json")
                .body(Full::new(Bytes::new()))?,
        )
        .await?;
    assert_eq!(survive_res.status(), StatusCode::OK);
    let survive_body =
        String::from_utf8(survive_res.into_body().collect().await?.to_bytes().to_vec())?;
    assert_eq!(survive_body, "origin-ok:/hot-webhook");

    let _ = Command::new("kill").args(["-TERM", &pid_str]).status();
    assert!(guard.0.wait()?.success());
    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn sighup_hot_reloads_renewed_tls_certificates_without_restart() -> TestResult {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = common::TempTestDir::new("sighup-tls")?;

    let origin_listener = TcpListener::bind("127.0.0.1:0").await?;
    let origin_addr = origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    spawn_simple_origin(origin_listener, shutdown_rx);

    let cert_a = rcgen::generate_simple_self_signed(vec![String::from("silkgate.io")])?;
    let cert_b = rcgen::generate_simple_self_signed(vec![String::from("silkgate.io")])?;
    let cert_path = dir.join("fullchain.pem");
    let key_path = dir.join("privkey.pem");
    fs::write(&cert_path, cert_a.cert.pem())?;
    fs::write(&key_path, cert_a.signing_key.serialize_pem())?;

    let https_port = reserve_ephemeral_port().await?;
    let secret_path = dir.join("master.key");
    let cfg_path = dir.join("silkgate.toml");
    fs::write(
        &cfg_path,
        format!(
            "[server]\nbind = \"127.0.0.1:{https_port}\"\ntarget = \"http://{origin_addr}\"\n\
             [tls]\ncert_file = \"{}\"\nkey_file = \"{}\"\n\
             [admin]\nenabled = false\n\
             [security]\nmaster_secret_file = \"{}\"\n\
             [[routes]]\npattern = \"/*\"\nlevel = \"exempt\"\n",
            cert_path.display(),
            key_path.display(),
            secret_path.display()
        ),
    )?;

    let bin = env!("CARGO_BIN_EXE_silkgate");
    let mut guard = ChildGuard(
        Command::new(bin)
            .args(["serve", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );

    for _ in 0..40 {
        let ok = Command::new(bin)
            .args(["healthcheck", "--config", &cfg_path.display().to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success();
        if ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let connect_with_root = |der: Vec<u8>| async move {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(der))?;
        let client_tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_tls));
        let tcp = TcpStream::connect(format!("127.0.0.1:{https_port}")).await?;
        let sni = rustls::pki_types::ServerName::try_from("silkgate.io")?;
        connector
            .connect(sni, tcp)
            .await
            .map(|_| ())
            .map_err(|err| -> Box<dyn Error + Send + Sync> { Box::new(err) })
    };

    // 1. Before renewal: Cert A is active; Cert B is not yet served:
    assert!(connect_with_root(cert_a.cert.der().to_vec()).await.is_ok());
    assert!(connect_with_root(cert_b.cert.der().to_vec()).await.is_err());

    // 2. Overwrite PEM files with renewed Cert B and send `SIGHUP`:
    fs::write(&cert_path, cert_b.cert.pem())?;
    fs::write(&key_path, cert_b.signing_key.serialize_pem())?;
    let pid_str = guard.0.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-HUP", &pid_str])
            .status()?
            .success()
    );

    let mut swapped_to_b = false;
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        if connect_with_root(cert_b.cert.der().to_vec()).await.is_ok() {
            swapped_to_b = true;
            break;
        }
    }
    assert!(
        swapped_to_b,
        "expected SIGHUP to hot-swap active Rustls server certificate"
    );

    let _ = Command::new("kill").args(["-TERM", &pid_str]).status();
    assert!(guard.0.wait()?.success());
    let _ = shutdown_tx.send(true);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
