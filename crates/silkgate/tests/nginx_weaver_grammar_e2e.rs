//! Nginx configuration grammar and AST weaver integration regression suite.
//!
//! Exercises `silkgate nginx weave` across complex multi-file Nginx configurations (`types`,
//! `escape=json` `log_format`, `map`, `geo`, `split_clients`, `upstream`, braced `${var}`
//! interpolations, `FastCGI`, `WebSocket` upgrades, local vs. proxied regex locations, custom
//! `error_page` directives, `# silkgate: off` opt-outs, and malformed-syntax failure handling).

mod common;

use std::error::Error;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use silkgate::cli::run_cli;

type TestResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

async fn run_weave(base: &Path, nginx_conf: &Path, toml_override: Option<&str>) -> ExitCode {
    let state_dir = base.join("state");
    let out_dir = base.join("out/nginx");
    let _ = fs::create_dir_all(&state_dir);
    let config_path = state_dir.join("silkgate.toml");
    if let Some(custom_toml) = toml_override {
        let _ = fs::write(&config_path, custom_toml);
    }
    let args = vec![
        String::from("nginx"),
        String::from("weave"),
        String::from("--config"),
        config_path.to_string_lossy().into_owned(),
        String::from("--nginx-conf"),
        nginx_conf.to_string_lossy().into_owned(),
        String::from("--out-dir"),
        out_dir.to_string_lossy().into_owned(),
        String::from("--quiet"),
    ];
    run_cli(&args).await
}

#[tokio::test]
async fn weaves_complex_nginx_variables_maps_fastcgi_websocket_and_static_locations() -> TestResult
{
    let dir = common::TempTestDir::new("vars-ws-fcgi")?;
    let conf_dir = dir.path().join("etc-nginx");
    let conf_d = conf_dir.join("conf.d");
    let sites = conf_dir.join("sites-enabled");
    fs::create_dir_all(&conf_d)?;
    fs::create_dir_all(&sites)?;

    let root_conf = conf_dir.join("nginx.conf");
    fs::write(
        &root_conf,
        r#"
worker_processes auto;
pid /tmp/custom-nginx.pid;
events { worker_connections 2048; }

http {
    types {
        text/html                             html htm shtml;
        application/javascript                js mjs;
        application/wasm                      wasm;
    }
    default_type application/octet-stream;
    log_format json_escape escape=json '{"ip":"$remote_addr","uri":"$request_uri","ua":"$http_user_agent","q":"\"ok\""}';

    map $http_upgrade $connection_upgrade {
        default upgrade;
        ''      close;
    }
    geo $internal_probe {
        default         0;
        127.0.0.0/8     1;
        10.0.0.0/8      1;
    }
    split_clients "${remote_addr}AAA" $ab_bucket {
        20%     canary;
        *       stable;
    }
    upstream app_cluster {
        least_conn;
        server 127.0.0.1:18081 max_fails=3 fail_timeout=10s;
        server 127.0.0.1:18082 backup;
        keepalive 64;
    }

    include conf.d/*.conf;
    include sites-enabled/*.conf;
}
"#,
    )?;

    // 1. Unquoted `${var}` brace interpolations across `return`, `fastcgi_param`, and WebSocket `proxy_pass`:
    fs::write(
        conf_d.join("01-php-and-ws.conf"),
        r"
server {
    listen 8080;
    server_name app.example.test;
    root /var/www/html;

    set $upstream_host 127.0.0.1;
    set $upstream_port 9000;

    if ($request_method !~ ^(GET|HEAD|POST|PUT|DELETE|OPTIONS)$) {
        return 405;
    }

    location = /legacy {
        return 302 https://${host}/modern?from=${scheme}#top-section;
    }

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location ~ \.php$ {
        fastcgi_split_path_info ^(.+\.php)(/.+)$;
        fastcgi_param SCRIPT_FILENAME ${document_root}${fastcgi_script_name};
        fastcgi_param HTTP_X_TARGET http://${upstream_host}:${upstream_port}${uri};
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
    }

    location /socket.io/ {
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_pass http://${upstream_host}:3000;
    }
}
",
    )?;

    // 2. Local `root`/`alias`/regex static locations vs. proxied regex locations, custom `error_page`, and `# silkgate: off`:
    fs::write(
        sites.join("02-locations-and-static.conf"),
        r#"
server {
    listen 8081;
    server_name static-and-app.example.test;

    # Pure local static prefix (`root`) -> receives nested regex `auth_request off;`
    location /public/ {
        root /srv/www;
        expires 7d;
    }

    # Pure local static prefix (`alias`) -> receives nested regex `auth_request off;`
    location /downloads/ {
        alias /srv/files/;
    }

    # Pure local static regex -> receives direct `auth_request off;`
    location ~* ^.+\.(?:css|js|png|woff2)$ {
        root /srv/assets;
        access_log off;
    }

    # Proxied static regex (`;v=1.js` servlet matrix risk) -> MUST NOT receive `auth_request off;`
    location ~* \.(?:svg|ico)$ {
        proxy_pass http://app_cluster;
    }

    # Custom error_page without 401 -> MUST preserve `error_page 401 = @__silkgate_unauthorized;`
    location "^/orders/[0-9]{1,6}$" {
        limit_except GET POST {
            deny all;
        }
        error_page 502 503 504 =503 @backend_down;
        proxy_pass http://app_cluster;
    }

    # Explicit location opt-out comment
    location = /metrics {
        # silkgate: off
        proxy_pass http://127.0.0.1:9100;
    }

    location @backend_down {
        return 503 '{"status":"maintenance"}';
    }
}

server {
    # silkgate: off
    listen 9099;
    location /health {
        return 200 "ok";
    }
}
"#,
    )?;

    let code = run_weave(dir.path(), &root_conf, None).await;
    assert_eq!(code, ExitCode::SUCCESS);

    let out_dir = dir.path().join("out/nginx");
    let woven_main = fs::read_to_string(out_dir.join("nginx.conf"))?;
    assert!(woven_main.contains("http-guard.conf"));

    let includes_dir = out_dir.join("includes");
    let mut woven_children = String::new();
    for entry in fs::read_dir(&includes_dir)? {
        let path = entry?.path();
        woven_children.push_str(&fs::read_to_string(path)?);
        woven_children.push('\n');
    }

    // Verify `${var}` expressions survived byte-identically without breaking AST blocks:
    assert!(woven_children.contains("https://${host}/modern?from=${scheme}#top-section"));
    assert!(woven_children.contains("${document_root}${fastcgi_script_name}"));
    assert!(woven_children.contains("http://${upstream_host}:${upstream_port}${uri}"));

    // Verify `try_files` PHP front-controller did NOT receive static fast-bypass:
    let try_files_block = common::extract_enclosing_brace_block(&woven_children, "try_files $uri")
        .ok_or("missing enclosing location block for try_files")?;
    assert!(!try_files_block.contains("auth_request off;"));

    // Verify pure local static regex got `auth_request off;`, while proxied `\.(?:svg|ico)$` did NOT:
    let pure_regex_block = common::extract_balanced_brace_block(
        &woven_children,
        "location ~* ^.+\\.(?:css|js|png|woff2)$",
    )
    .ok_or("missing pure static regex location block")?;
    assert!(pure_regex_block.contains("auth_request off;"));

    let proxied_regex_block =
        common::extract_balanced_brace_block(&woven_children, "location ~* \\.(?:svg|ico)$")
            .ok_or("missing proxied regex location block")?;
    assert!(
        !proxied_regex_block.contains("auth_request off;"),
        "proxied regex location must NEVER receive auth_request off: {proxied_regex_block}"
    );

    // Verify custom `error_page 502 503 504` location retained `error_page 401 = @__silkgate_unauthorized;`:
    let orders_block =
        common::extract_balanced_brace_block(&woven_children, "location \"^/orders/[0-9]{1,6}$\"")
            .ok_or("missing orders location block")?;
    assert!(orders_block.contains("error_page 401 = @__silkgate_unauthorized;"));

    // Verify `# silkgate: off` server (port 9099) did NOT receive `server-guard.conf`:
    let opt_out_server_block =
        common::extract_enclosing_brace_block(&woven_children, "listen 9099;")
            .ok_or("missing port 9099 server block")?;
    assert!(!opt_out_server_block.contains("server-guard.conf"));

    Ok(())
}

#[tokio::test]
async fn rejects_malformed_unclosed_variable_and_include_cycles_cleanly() -> TestResult {
    // 1. Unclosed `${broken` variable interpolation fails cleanly without panicking:
    let bad_var_dir = common::TempTestDir::new("unclosed-var")?;
    let bad_var_conf = bad_var_dir.path().join("nginx.conf");
    fs::write(
        &bad_var_conf,
        "events {}\nhttp {\n  server {\n    listen 80;\n    proxy_pass http://${unclosed_var:8080;\n  }\n}\n",
    )?;
    assert_eq!(
        run_weave(bad_var_dir.path(), &bad_var_conf, None).await,
        ExitCode::FAILURE
    );

    // 2. Self-referential `include` cycle fails cleanly within bounded depth:
    let cycle_dir = common::TempTestDir::new("include-cycle")?;
    let cycle_conf = cycle_dir.path().join("nginx.conf");
    fs::write(
        &cycle_conf,
        format!("events {{}}\ninclude \"{}\";\n", cycle_conf.display()),
    )?;
    assert_eq!(
        run_weave(cycle_dir.path(), &cycle_conf, None).await,
        ExitCode::FAILURE
    );
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn silkgate_nginx_multi_vhost_weave_and_unix_socket_enforce_per_domain_routes() -> TestResult
{
    use std::sync::Arc;

    use bytes::Bytes;
    use http::{HeaderMap, Method, Request, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use silkgate::admin::credentials::AdminCredentialManager;
    use silkgate::config::{ConfigStore, MasterSecret};
    use silkgate::core::metrics::GatewayMetrics;
    use silkgate::proxy::fcrdns::FcrDnsVerifier;
    use silkgate::proxy::handlers::ProxyRuntime;
    use silkgate::proxy::listener::{bind_unix_socket_with_mode, serve_bound_unix_listener};
    use tokio::net::UnixStream;
    use tokio::sync::watch;

    async fn send_unix_request(
        sock_path: &Path,
        method: Method,
        uri: &str,
        headers: &[(&str, &str)],
        body: Bytes,
    ) -> TestResult<(StatusCode, HeaderMap, String)> {
        let stream = UnixStream::connect(sock_path).await?;
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder().method(method).uri(uri);
        for &(name, value) in headers {
            builder = builder.header(name, value);
        }
        let response = sender.send_request(builder.body(Full::new(body))?).await?;
        let status = response.status();
        let resp_headers = response.headers().clone();
        let payload = response.into_body().collect().await?.to_bytes();
        Ok((
            status,
            resp_headers,
            String::from_utf8_lossy(&payload).into_owned(),
        ))
    }

    let dir = common::TempTestDir::new("nginx-multi-vhost")?;
    let conf_dir = dir.path().join("etc-nginx");
    let conf_d = conf_dir.join("conf.d");
    fs::create_dir_all(&conf_d)?;

    let root_conf = conf_dir.join("nginx.conf");
    fs::write(
        &root_conf,
        "events { worker_connections 512; }\nhttp {\n    include conf.d/*.conf;\n}\n",
    )?;
    fs::write(
        conf_d.join("10-blog.conf"),
        "server {\n    listen 80;\n    server_name blog.example.test;\n    location / { proxy_pass http://127.0.0.1:3001; }\n}\n",
    )?;
    fs::write(
        conf_d.join("20-chat.conf"),
        "server {\n    listen 80;\n    server_name chat.example.test;\n    location / { proxy_pass http://127.0.0.1:8001; }\n}\n",
    )?;

    // 1. Bootstrap default `silkgate-nginx` config + weave multi-domain Nginx virtual hosts:
    assert_eq!(
        run_weave(dir.path(), &root_conf, None).await,
        ExitCode::SUCCESS
    );
    let out_dir = dir.path().join("out/nginx");
    let http_guard = fs::read_to_string(out_dir.join("http-guard.conf"))?;
    let server_guard = fs::read_to_string(out_dir.join("server-guard.conf"))?;
    assert!(http_guard.contains("map $http_host $__sg_authority"));
    assert!(server_guard.contains("proxy_set_header X-Original-Host $host;"));
    assert!(server_guard.contains("proxy_set_header X-Forwarded-Host $__sg_authority;"));
    assert!(server_guard.contains("proxy_set_header Host $__sg_authority;"));

    for expected_file in ["0000-10-blog.conf", "0001-20-chat.conf"] {
        let woven_vhost = fs::read_to_string(out_dir.join("includes").join(expected_file))?;
        assert!(
            woven_vhost.contains("server-guard.conf"),
            "missing server-guard.conf in {expected_file}"
        );
    }

    // 2. Boot the SilkGate Unix-socket listener exactly as `silkgate nginx supervise` does:
    let config_path = dir.path().join("state/silkgate.toml");
    let store = Arc::new(ConfigStore::from_file(config_path)?);
    let initial_cfg = store.load();
    let cred_file = initial_cfg.admin_credentials_file();
    let reset_report = AdminCredentialManager::reset_on_disk(&cred_file, false)?;
    let password = reset_report
        .one_time_password
        .as_deref()
        .ok_or("missing reset password")?
        .to_owned();
    let (admin_creds, _) = AdminCredentialManager::load_or_create(&cred_file)?;
    let admin_slug = admin_creds.entry_path();
    drop(initial_cfg);

    let sock_path = dir.path().join("out/silkgate.sock");
    let runtime = Arc::new(
        ProxyRuntime::new(
            Arc::clone(&store),
            MasterSecret::from_bytes([0x5A; 32]),
            Arc::new(FcrDnsVerifier::new_system_or_fallback()),
            Arc::new(GatewayMetrics::new()),
        )
        .with_admin_credentials(admin_creds),
    );
    let unix_listener = bind_unix_socket_with_mode(&sock_path, 0o600)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sock_path_bg = sock_path.clone();
    let listener_task = tokio::spawn(async move {
        let _ = serve_bound_unix_listener(unix_listener, &sock_path_bg, runtime, shutdown_rx).await;
    });

    // 3. Authenticate to the Web Console on `chat.example.test` and hot-update per-domain routes over Unix socket:
    let login_payload = format!(r#"{{"username":"sgadmin","password":"{password}"}}"#);
    let (login_status, login_hdrs, login_body) = send_unix_request(
        &sock_path,
        Method::POST,
        &format!("{admin_slug}/api/auth/login"),
        &[
            ("host", "chat.example.test"),
            ("x-forwarded-host", "chat.example.test"),
            ("x-forwarded-proto", "https"),
            ("origin", "https://chat.example.test"),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        Bytes::from(login_payload),
    )
    .await?;
    assert_eq!(
        login_status,
        StatusCode::OK,
        "admin login over Unix socket failed: {login_body}"
    );
    let set_cookie = login_hdrs
        .get(http::header::SET_COOKIE)
        .and_then(|val| val.to_str().ok())
        .ok_or("missing admin Set-Cookie")?;
    let admin_cookie = set_cookie
        .split(';')
        .next()
        .ok_or("empty admin Set-Cookie")?
        .to_owned();

    let patch_body = Bytes::from_static(
        br#"{
            "protection_mode": "enforce",
            "routes": [
                {"host": "blog.example.test", "pattern": "/public/*", "level": "exempt"},
                {"host": "chat.example.test", "pattern": "/api/*", "level": "checkbox"},
                {"pattern": "/*", "level": "silent"}
            ]
        }"#,
    );
    let (put_status, _, put_json) = send_unix_request(
        &sock_path,
        Method::PUT,
        &format!("{admin_slug}/api/config"),
        &[
            ("host", "chat.example.test"),
            ("x-forwarded-host", "chat.example.test"),
            ("x-forwarded-proto", "https"),
            ("origin", "https://chat.example.test"),
            ("cookie", &admin_cookie),
            ("x-silkgate-admin", "1"),
            ("content-type", "application/json"),
        ],
        patch_body,
    )
    .await?;
    assert_eq!(
        put_status,
        StatusCode::OK,
        "PUT /api/config failed: {put_json}"
    );

    // 4. Verify Nginx `auth_request` subrequests isolate `blog.example.test` vs `chat.example.test`:
    let (blog_public_status, _, _) = send_unix_request(
        &sock_path,
        Method::GET,
        "/__silkgate/auth",
        &[
            ("host", "blog.example.test"),
            ("x-forwarded-host", "blog.example.test"),
            ("x-original-host", "blog.example.test"),
            ("x-original-uri", "/public/article"),
            ("x-original-method", "GET"),
            ("x-real-ip", "198.51.100.44"),
            ("x-forwarded-for", "198.51.100.44"),
            ("x-forwarded-proto", "https"),
            ("accept", "text/html"),
            ("user-agent", "Mozilla/5.0"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(blog_public_status, StatusCode::OK);

    let (chat_public_status, chat_public_hdrs, _) = send_unix_request(
        &sock_path,
        Method::GET,
        "/__silkgate/auth",
        &[
            ("host", "chat.example.test"),
            ("x-forwarded-host", "chat.example.test"),
            ("x-original-host", "chat.example.test"),
            ("x-original-uri", "/public/article"),
            ("x-original-method", "GET"),
            ("x-real-ip", "198.51.100.44"),
            ("x-forwarded-for", "198.51.100.44"),
            ("x-forwarded-proto", "https"),
            ("accept", "text/html"),
            ("user-agent", "Mozilla/5.0"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(chat_public_status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        chat_public_hdrs
            .get("x-silkgate-challenge-url")
            .and_then(|v| v.to_str().ok()),
        Some("/__silkgate/challenge?return_to=/public/article")
    );

    // 5. Verify `/__silkgate/challenge` honors `chat.example.test`'s `checkbox` tier vs `blog.example.test`'s `silent`:
    let (_, _, chat_chal_html) = send_unix_request(
        &sock_path,
        Method::GET,
        "/__silkgate/challenge?return_to=/api/completions",
        &[
            ("host", "chat.example.test"),
            ("x-forwarded-host", "chat.example.test"),
            ("x-real-ip", "198.51.100.45"),
            ("x-forwarded-for", "198.51.100.45"),
            ("x-forwarded-proto", "https"),
            ("user-agent", "Mozilla/5.0"),
        ],
        Bytes::new(),
    )
    .await?;
    let (_, _, blog_chal_html) = send_unix_request(
        &sock_path,
        Method::GET,
        "/__silkgate/challenge?return_to=/api/completions",
        &[
            ("host", "blog.example.test"),
            ("x-forwarded-host", "blog.example.test"),
            ("x-real-ip", "198.51.100.45"),
            ("x-forwarded-for", "198.51.100.45"),
            ("x-forwarded-proto", "https"),
            ("user-agent", "Mozilla/5.0"),
        ],
        Bytes::new(),
    )
    .await?;
    assert!(
        chat_chal_html.contains("\"level\":2"),
        "expected checkbox level 2 on chat.example.test, got: {chat_chal_html}"
    );
    assert!(
        blog_chal_html.contains("\"level\":1"),
        "expected silent level 1 on blog.example.test, got: {blog_chal_html}"
    );

    // 6. Verify Live Inspector (`GET /api/intercepts`) captures the exact Nginx `server_name` domain:
    let (events_status, _, events_json) = send_unix_request(
        &sock_path,
        Method::GET,
        &format!("{admin_slug}/api/intercepts"),
        &[
            ("host", "chat.example.test"),
            ("x-forwarded-host", "chat.example.test"),
            ("cookie", &admin_cookie),
            ("x-silkgate-admin", "1"),
        ],
        Bytes::new(),
    )
    .await?;
    assert_eq!(events_status, StatusCode::OK);
    assert!(
        events_json.contains("\"host\":\"chat.example.test\""),
        "expected chat.example.test host tag in Live Inspector events: {events_json}"
    );

    let _ = shutdown_tx.send(true);
    let _ = listener_task.await;
    Ok(())
}
