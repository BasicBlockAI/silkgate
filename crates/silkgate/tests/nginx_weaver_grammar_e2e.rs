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
