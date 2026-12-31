//! Unit and process-supervision tests for the `silkgate-nginx` drop-in AST weaver and supervisor.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use super::guard_templates::can_fast_bypass_static_assets;
use super::lexer::{has_silkgate_off_comment, parse_nginx_config};
use super::weave::{NginxWeaveError, WeaveOptions, weave_nginx_tree, write_server_guard_conf};
use super::{ensure_nginx_dropin_config, run_nginx_cli};
use crate::config::{ProtectionMode, RouteGateLevel, RouteRule, SilkGateConfig};

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    std::env::temp_dir().join(format!("sg-nginx-{label}-{}-{nanos}", std::process::id()))
}

fn args_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|&item| item.to_owned()).collect()
}

#[test]
fn lexer_handles_quotes_escapes_braces_in_regex_and_block_scoped_comments() {
    let raw = r#"
# root comment
events { worker_connections 1024; }
http {
    server {
        listen 80;
        location ~ "^/items/[0-9]{1,4}/detail$" {
            # silkgate: off
            add_header X-Tag "a;b{c}#not_comment\"ok";
            return 200 'single\'quote;ok';
        }
    }
}
"#;
    let parsed = parse_nginx_config(raw);
    assert!(parsed.is_ok(), "unexpected parse error: {parsed:?}");
    let Ok(ast) = parsed else {
        return;
    };
    assert_eq!(ast.statements.len(), 2);
    assert!(!has_silkgate_off_comment(raw, &ast.direct_comments));

    // Malformed syntax cases return structured line numbers:
    for invalid in [
        "http { server { listen 80 }",
        "http { server { listen 80;",
        "{ listen 80; }",
        "listen \"unclosed;",
        "listen 'unclosed\\",
        "listen trailing\\",
        "server { } }",
        "listen 80",
    ] {
        assert!(
            parse_nginx_config(invalid).is_err(),
            "expected syntax error on: {invalid}"
        );
    }
}

#[test]
fn weaver_injects_http_servers_skips_stream_honors_opt_out_and_fixes_location_error_page() {
    let dir = unique_temp_dir("weave-tree");
    let etc_nginx = dir.join("etc/nginx");
    let conf_d = etc_nginx.join("conf.d");
    let out_dir = dir.join("run/silkgate/nginx");
    let _ = fs::create_dir_all(&conf_d);

    let _ = fs::write(etc_nginx.join("mime.types"), "types { text/html html; }\n");
    let nginx_conf = etc_nginx.join("nginx.conf");
    let _ = fs::write(
        &nginx_conf,
        "\
user nginx;
pid /run/custom-nginx.pid;
events { worker_connections 1024; }
stream {
    server {
        listen 9000;
        proxy_pass 127.0.0.1:9001;
    }
}
http {
    include mime.types;
    include conf.d/*.conf;
    include empty.d/*.conf;
}
",
    );

    let _ = fs::write(
        conf_d.join("01-app.conf"),
        r"
server {
    listen 80;
    server_name app.example.com;

    location ~* \.(js|css|wasm)$ {
        root /usr/share/nginx/html;
    }

    location ~* \.(png|svg)$ {
        proxy_pass http://127.0.0.1:8080;
    }

    location / {
        root /usr/share/nginx/html;
        error_page 404 /index.html;
    }

    location /webhook/ {
        # silkgate: off
        proxy_pass http://127.0.0.1:4000;
    }
}
",
    );

    let _ = fs::write(
        conf_d.join("02-internal.conf"),
        "\
server {
    # silkgate: off
    listen 8081;
    location / { return 200 'internal'; }
}
",
    );

    let opts = WeaveOptions {
        nginx_conf_path: nginx_conf,
        output_dir: out_dir.clone(),
        unix_socket_path: dir.join("run/silkgate/silkgate.sock"),
        admin_entry_path: Some(String::from("/r7k3m9p2x4q8w1n56v")),
        auto_inject: true,
        enable_static_fast_bypass: true,
        enable_sdk_html_injection: false,
    };

    let summary_res = weave_nginx_tree(&opts);
    assert!(summary_res.is_ok(), "weave failed: {summary_res:?}");
    let Ok(summary) = summary_res else {
        return;
    };
    assert_eq!(summary.injected_servers, 1);
    assert_eq!(summary.skipped_servers, 1);
    assert_eq!(summary.pid_file, PathBuf::from("/run/custom-nginx.pid"));

    let root_woven = fs::read_to_string(&summary.woven_nginx_conf).unwrap_or_default();
    assert!(root_woven.contains("http-guard.conf"));
    assert!(root_woven.contains(&etc_nginx.join("mime.types").display().to_string()));
    // L4 `stream { server {} }` must NEVER receive HTTP `server-guard.conf`:
    let stream_section = root_woven.split("http {").next().unwrap_or("");
    assert!(!stream_section.contains("server-guard.conf"));

    let server_guard = fs::read_to_string(&summary.server_guard_conf).unwrap_or_default();
    assert!(server_guard.contains("location = /r7k3m9p2x4q8w1n56v {"));
    assert!(server_guard.contains("location ^~ /r7k3m9p2x4q8w1n56v/ {"));
    assert!(server_guard.contains("location ^~ /__silkgate/ {"));
    assert!(server_guard.contains("X-Silkgate-TLS-Ciphers $ssl_ciphers;"));

    let app_woven =
        fs::read_to_string(out_dir.join("includes/0000-01-app.conf")).unwrap_or_default();
    assert!(app_woven.contains("server-guard.conf"));
    assert!(app_woven.contains("error_page 401 = @__silkgate_unauthorized;"));
    assert_eq!(
        app_woven.matches("auth_request off;").count(),
        3,
        "expected static regex, pure-static root nested bypass, and # silkgate: off webhook to disable auth_request"
    );

    let internal_woven =
        fs::read_to_string(out_dir.join("includes/0001-02-internal.conf")).unwrap_or_default();
    assert!(!internal_woven.contains("server-guard.conf"));

    // Idempotency check: weaving an already-woven tree must NOT double-inject!
    let reweave_opts = WeaveOptions {
        nginx_conf_path: summary.woven_nginx_conf.clone(),
        output_dir: dir.join("run/silkgate/reweave"),
        ..opts
    };
    let reweave = weave_nginx_tree(&reweave_opts);
    assert!(reweave.is_ok(), "reweave failed: {reweave:?}");
    if let Ok(re_sum) = reweave {
        assert_eq!(re_sum.injected_servers, 0);
    }

    // Rotating admin path & toggling `sdk.js` HTML `sub_filter` updates `server-guard.conf` and rejects malformed slugs:
    assert!(write_server_guard_conf(&out_dir, Some("/n2m8k4x9p1q7w3r65z"), true).is_ok());
    let rotated_guard = fs::read_to_string(&summary.server_guard_conf).unwrap_or_default();
    assert!(rotated_guard.contains("location ^~ /n2m8k4x9p1q7w3r65z/ {"));
    assert!(rotated_guard.contains("sub_filter \"</head>\" $__sg_final_head_tag;"));
    assert!(!rotated_guard.contains("/r7k3m9p2x4q8w1n56v"));
    assert!(write_server_guard_conf(&out_dir, Some("/n2m8k4x9p1q7w3r65z"), false).is_ok());
    let disabled_sub = fs::read_to_string(&summary.server_guard_conf).unwrap_or_default();
    assert!(!disabled_sub.contains("sub_filter \"</head>\""));
    assert!(write_server_guard_conf(&out_dir, Some("/__silkgate/hijack"), false).is_err());
    assert!(write_server_guard_conf(&out_dir, Some("no-leading-slash"), false).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn weaver_detects_include_cycles_and_bootstraps_observe_mode_config_by_default() {
    let dir = unique_temp_dir("cycle-and-bootstrap");
    let _ = fs::create_dir_all(&dir);

    let a_conf = dir.join("a.conf");
    let b_conf = dir.join("b.conf");
    let _ = fs::write(
        &a_conf,
        format!("http {{ include '{}'; }}\n", b_conf.display()),
    );
    let _ = fs::write(&b_conf, format!("include '{}';\n", a_conf.display()));

    let cycle_res = weave_nginx_tree(&WeaveOptions {
        nginx_conf_path: a_conf,
        output_dir: dir.join("out"),
        unix_socket_path: dir.join("sg.sock"),
        admin_entry_path: None,
        auto_inject: true,
        enable_static_fast_bypass: false,
        enable_sdk_html_injection: false,
    });
    assert!(matches!(
        cycle_res,
        Err(NginxWeaveError::IncludeCycle { .. })
    ));

    let mut default_cfg = SilkGateConfig::default_local();
    assert!(can_fast_bypass_static_assets(&default_cfg));
    default_cfg.security.exempt_static_assets = false;
    assert!(!can_fast_bypass_static_assets(&default_cfg));
    default_cfg.security.exempt_static_assets = true;
    default_cfg
        .routes
        .insert(0, RouteRule::new("/api/pay", RouteGateLevel::Silent));
    assert!(can_fast_bypass_static_assets(&default_cfg));
    default_cfg
        .routes
        .insert(0, RouteRule::new("/private/*", RouteGateLevel::Checkbox));
    assert!(!can_fast_bypass_static_assets(&default_cfg));

    let state_dir = dir.join("state");
    let sock_dir = dir.join("sock");
    let toml_path = state_dir.join("silkgate.toml");
    assert!(ensure_nginx_dropin_config(&toml_path, &sock_dir).is_ok());
    let loaded = SilkGateConfig::from_file(&toml_path);
    assert!(loaded.is_ok(), "bootstrap config invalid: {loaded:?}");
    if let Ok(cfg) = loaded {
        assert_eq!(cfg.security.protection_mode, ProtectionMode::Observe);
        assert_eq!(cfg.server.unix_socket, Some(sock_dir.join("silkgate.sock")));
        assert!(cfg.admin.enabled);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn cli_weave_supervise_and_healthcheck_manage_lifecycle_and_fail_fast_on_exit() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_temp_dir("supervise");
    let etc_dir = dir.join("etc");
    let state_dir = dir.join("state");
    let run_dir = dir.join("run");
    let out_dir = run_dir.join("nginx");
    let _ = fs::create_dir_all(&etc_dir);
    let _ = fs::create_dir_all(&state_dir);
    let _ = fs::create_dir_all(&run_dir);

    let pid_file = run_dir.join("mock-nginx.pid");
    let nginx_conf = etc_dir.join("nginx.conf");
    let _ = fs::write(
        &nginx_conf,
        format!(
            "pid {};\nevents {{}}\nhttp {{ server {{ listen 18088; location / {{ return 200 'ok'; }} }} }}\n",
            pid_file.display()
        ),
    );

    // Pick a free ephemeral loopback port so parallel test runs never collide on `:18080`:
    let free_proxy_port = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .and_then(|sock| sock.local_addr())
        .map_or(48180, |addr| addr.port());

    let cfg_path = state_dir.join("silkgate.toml");
    assert!(ensure_nginx_dropin_config(&cfg_path, &run_dir).is_ok());
    let patched_toml = fs::read_to_string(&cfg_path)
        .unwrap_or_default()
        .replace("127.0.0.1:18080", &format!("127.0.0.1:{free_proxy_port}"));
    let _ = fs::write(&cfg_path, patched_toml);

    assert_eq!(
        run_nginx_cli(&args_vec(&["--help"])).await,
        ExitCode::SUCCESS
    );
    assert_eq!(
        run_nginx_cli(&args_vec(&["unknown"])).await,
        ExitCode::FAILURE
    );

    let cfg_str = cfg_path.display().to_string();
    let nginx_conf_str = nginx_conf.display().to_string();
    let out_str = out_dir.display().to_string();

    assert_eq!(
        run_nginx_cli(&args_vec(&[
            "weave",
            "--config",
            &cfg_str,
            "--nginx-conf",
            &nginx_conf_str,
            "--out-dir",
            &out_str,
        ]))
        .await,
        ExitCode::SUCCESS
    );

    // Create a mock `nginx` executable that validates `-t`, writes PID `$$`, and exits cleanly after 250ms:
    let mock_nginx = dir.join("mock-nginx.sh");
    let script = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"-t\" ]; then exit 0; fi\n  if [ \"$arg\" = \"quit\" ] || [ \"$arg\" = \"reload\" ]; then exit 0; fi\ndone\necho $$ > '{}'\nsleep 0.3\nexit 1\n",
        pid_file.display()
    );
    let _ = fs::write(&mock_nginx, script);
    let _ = fs::set_permissions(&mock_nginx, fs::Permissions::from_mode(0o755));
    let mock_bin_str = mock_nginx.display().to_string();

    // While mock-nginx sleeps for 300ms, run `healthcheck` after 120ms, then verify fail-fast exit when mock-nginx exits `1`:
    let hc_cfg = cfg_str.clone();
    let hc_out = out_str.clone();
    let hc_task = tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        run_nginx_cli(&args_vec(&[
            "healthcheck",
            "--config",
            &hc_cfg,
            "--out-dir",
            &hc_out,
        ]))
        .await
    });

    let sup_code = run_nginx_cli(&args_vec(&[
        "supervise",
        "--config",
        &cfg_str,
        "--nginx-conf",
        &nginx_conf_str,
        "--out-dir",
        &out_str,
        "--nginx-bin",
        &mock_bin_str,
        "--",
        "nginx",
        "-g",
        "daemon off;",
    ]))
    .await;

    assert_eq!(sup_code, ExitCode::FAILURE);
    if let Ok(hc_code) = hc_task.await {
        assert_eq!(hc_code, ExitCode::SUCCESS);
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn location_with_include_is_never_auto_exempted_and_custom_dash_c_is_preserved()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use super::{load_persisted_supervisor_paths, resolve_nginx_runtime_options};

    // M6: Catch-all `/*` with `session_rpm` or `require_dynamic_sig` MUST disable Nginx static fast-bypass:
    let mut cfg_with_catchall_rpm = SilkGateConfig::default_local();
    assert!(can_fast_bypass_static_assets(&cfg_with_catchall_rpm));
    cfg_with_catchall_rpm.routes = vec![RouteRule {
        host: None,
        pattern: String::from("/*"),
        level: RouteGateLevel::Silent,
        session_rpm: Some(60),
        require_dynamic_sig: false,
    }];
    assert!(!can_fast_bypass_static_assets(&cfg_with_catchall_rpm));

    let mut cfg_with_catchall_sig = SilkGateConfig::default_local();
    cfg_with_catchall_sig.routes = vec![RouteRule {
        host: None,
        pattern: String::from("/*"),
        level: RouteGateLevel::Silent,
        session_rpm: None,
        require_dynamic_sig: true,
    }];
    assert!(!can_fast_bypass_static_assets(&cfg_with_catchall_sig));

    // M12: Custom `-c /b.conf` and `--out-dir /b_out` passed at `supervise` startup win over ambient
    // container `ENV` (`SILKGATE_NGINX_CONF=/a.conf`), AND subsequent shim invocations (`weave --print-conf`)
    // honor the persisted `/b.conf` & `/b_out` instead of reverting to ambient container `ENV`:
    let ambient_env = |key: &str| match key {
        "SILKGATE_CONFIG" => Some(String::from("/env/a-silkgate.toml")),
        "SILKGATE_NGINX_CONF" => Some(String::from("/env/a.conf")),
        "SILKGATE_NGINX_OUT_DIR" => Some(String::from("/env/a_out")),
        _ => None,
    };
    let supervise_opts = resolve_nginx_runtime_options(
        &args_vec(&[
            "--config",
            "/cli/b-silkgate.toml",
            "--out-dir",
            "/cli/b_out",
            "--",
            "nginx",
            "-c",
            "/cli/b.conf",
            "-g",
            "daemon off;",
        ]),
        None,
        ambient_env,
    );
    assert_eq!(
        supervise_opts.config_path,
        PathBuf::from("/cli/b-silkgate.toml")
    );
    assert_eq!(supervise_opts.nginx_conf_path, PathBuf::from("/cli/b.conf"));
    assert_eq!(supervise_opts.output_dir, PathBuf::from("/cli/b_out"));

    let dir = unique_temp_dir("include-no-bypass");
    fs::create_dir_all(&dir)?;
    let persisted_record = super::PersistedSupervisorPaths {
        config_path: supervise_opts.config_path,
        nginx_conf_path: supervise_opts.nginx_conf_path,
        output_dir: supervise_opts.output_dir,
    };
    fs::write(
        dir.join("supervisor-paths.json"),
        serde_json::to_vec(&persisted_record)?,
    )?;
    let reloaded_paths =
        load_persisted_supervisor_paths(&dir).ok_or("missing persisted supervisor-paths.json")?;
    let shim_weave_opts = resolve_nginx_runtime_options(
        &args_vec(&["--print-conf"]),
        Some(&reloaded_paths),
        ambient_env,
    );
    assert_eq!(
        shim_weave_opts.config_path,
        PathBuf::from("/cli/b-silkgate.toml")
    );
    assert_eq!(
        shim_weave_opts.nginx_conf_path,
        PathBuf::from("/cli/b.conf")
    );
    assert_eq!(shim_weave_opts.output_dir, PathBuf::from("/cli/b_out"));

    // H2: `location` blocks containing `include` directives must NOT receive automatic `auth_request off;`
    //     because the included snippet may contain `proxy_pass` or `fastcgi_pass`:
    let etc_dir = dir.join("etc");
    let out_dir = dir.join("out");
    fs::create_dir_all(&etc_dir)?;
    let proxy_snippet = etc_dir.join("dynamic_proxy.conf");
    fs::write(&proxy_snippet, "proxy_pass http://127.0.0.1:9000;\n")?;

    let root_conf = etc_dir.join("nginx.conf");
    fs::write(
        &root_conf,
        format!(
            "\
events {{}}
http {{
    server {{
        listen 8080;
        location ~* \\.(?:css|js)$ {{
            include {};
        }}
        location /static/ {{
            root /var/www;
            include {};
        }}
    }}
}}
",
            proxy_snippet.display(),
            proxy_snippet.display()
        ),
    )?;

    let report = weave_nginx_tree(&WeaveOptions {
        nginx_conf_path: root_conf,
        output_dir: out_dir,
        unix_socket_path: dir.join("silkgate.sock"),
        admin_entry_path: Some(String::from("/adm_test_slug")),
        auto_inject: true,
        enable_static_fast_bypass: true,
        enable_sdk_html_injection: true,
    })?;
    let woven = fs::read_to_string(&report.woven_nginx_conf)?;
    assert!(
        !woven.contains("auth_request off;"),
        "locations with `include` must never receive automatic `auth_request off;`, got:\n{woven}"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn weaver_preserves_http_proxy_headers_and_sanitizes_location_proxy_params_and_fastcgi()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let dir = unique_temp_dir("origin-header-hygiene");
    let etc_dir = dir.join("etc/nginx");
    let out_dir = dir.join("run/silkgate/nginx");
    fs::create_dir_all(&etc_dir)?;

    fs::write(
        etc_dir.join("proxy_params"),
        "proxy_set_header Host $http_host;\nproxy_set_header X-Real-IP $remote_addr;\n",
    )?;
    fs::write(
        etc_dir.join("fastcgi_params"),
        "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n",
    )?;

    let nginx_conf = etc_dir.join("nginx.conf");
    fs::write(
        &nginx_conf,
        "\
events {}
http {
    proxy_set_header X-Http-Global $host;

    server {
        listen 8080;

        location /simple/ {
            proxy_pass http://127.0.0.1:3001;
        }

        location /with-params/ {
            include proxy_params;
            proxy_pass http://127.0.0.1:3002;
        }

        location /with-inline/ {
            proxy_set_header X-Custom \"1\";
            if ($request_method = POST) {
                proxy_set_header X-Post \"1\";
                proxy_pass http://127.0.0.1:3003;
            }
            proxy_pass http://127.0.0.1:3003;
        }

        location ~ \\.php$ {
            include fastcgi_params;
            fastcgi_pass 127.0.0.1:9000;
        }

        location /spa/ {
            try_files $uri @backend;
        }

        location @backend {
            proxy_set_header Host $http_host;
            proxy_pass http://127.0.0.1:3004;
        }
    }
}
",
    )?;

    let opts = WeaveOptions {
        nginx_conf_path: nginx_conf,
        output_dir: out_dir.clone(),
        unix_socket_path: dir.join("run/silkgate/silkgate.sock"),
        admin_entry_path: Some(String::from("/adm_origin_hygiene")),
        auto_inject: true,
        enable_static_fast_bypass: true,
        enable_sdk_html_injection: false,
    };
    let summary = weave_nginx_tree(&opts)?;

    let origin_guard = fs::read_to_string(out_dir.join("origin-proxy-guard.conf"))?;
    assert!(origin_guard.contains("proxy_set_header X-Silkgate-Bypass \"\";"));
    assert!(origin_guard.contains("proxy_set_header X-Silkgate-Sig \"\";"));
    assert!(
        origin_guard.contains("proxy_set_header X-Silkgate-Traffic-Class $__sg_traffic_class;")
    );
    assert!(origin_guard.contains("proxy_set_header X-Silkgate-Country $__sg_country;"));

    let server_guard = fs::read_to_string(&summary.server_guard_conf)?;
    assert!(
        server_guard.contains(
            "auth_request_set $__sg_traffic_class $upstream_http_x_silkgate_traffic_class;"
        )
    );
    assert!(server_guard.contains("origin-proxy-guard.conf"));

    let woven = fs::read_to_string(&summary.woven_nginx_conf)?;
    // 1. `http {}`-level `X-Http-Global` must be replayed into `server {}` so `server-guard.conf` never shadows it:
    assert_eq!(
        woven
            .matches("proxy_set_header X-Http-Global $host;")
            .count(),
        2,
        "expected http-level proxy_set_header to be preserved inside injected server:\n{woven}"
    );
    // 2. `/simple/` has no `proxy_set_header` (inherits `server {}`), whereas `/with-params/`, `/with-inline/`,
    //    the `if` block inside `/with-inline/`, AND `@backend` each define `proxy_set_header` and MUST include `origin-proxy-guard.conf`:
    assert_eq!(
        woven.matches("origin-proxy-guard.conf").count(),
        4,
        "expected origin-proxy-guard.conf in /with-params/, /with-inline/, nested if, and @backend:\n{woven}"
    );
    // 3. `fastcgi_pass` location receives `HTTP_X_SILKGATE_BYPASS` & identity params AFTER `include fastcgi_params;`:
    assert!(woven.contains("fastcgi_param HTTP_X_SILKGATE_BYPASS \"\";"));
    assert!(woven.contains("fastcgi_param HTTP_X_SILKGATE_TRAFFIC_CLASS $__sg_traffic_class;"));

    // 4. Re-weaving the already-woven output must remain 100% idempotent (zero duplicate includes or params):
    let reweave_dir = dir.join("run/silkgate/reweave");
    let rewoven_summary = weave_nginx_tree(&WeaveOptions {
        nginx_conf_path: summary.woven_nginx_conf,
        output_dir: reweave_dir,
        ..opts
    })?;
    let rewoven = fs::read_to_string(&rewoven_summary.woven_nginx_conf)?;
    assert_eq!(rewoven.matches("origin-proxy-guard.conf").count(), 4);
    assert_eq!(
        rewoven
            .matches("fastcgi_param HTTP_X_SILKGATE_BYPASS \"\";")
            .count(),
        1
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn static_fast_bypass_disables_when_country_deny_policy_is_active() {
    use super::guard_templates::can_fast_bypass_static_assets;
    use crate::core::country::{CountryCode, NonTargetCountryAction};

    let cn = CountryCode::parse("CN").unwrap_or_else(|_| unreachable!());
    let de = CountryCode::parse("DE").unwrap_or_else(|_| unreachable!());

    let mut cfg = SilkGateConfig::default_local();
    assert!(can_fast_bypass_static_assets(&cfg));

    // Escalation-only country rules still allow pure-static Nginx fast-bypass:
    cfg.geoip.target_countries = vec![cn];
    cfg.geoip.non_target_action = NonTargetCountryAction::Escalate;
    cfg.geoip.escalate_countries = vec![de];
    assert!(can_fast_bypass_static_assets(&cfg));

    // Regional `non_target_action = "deny"` disables static fast-bypass so blocked countries receive 403 on static assets too:
    cfg.geoip.escalate_countries.clear();
    cfg.geoip.non_target_action = NonTargetCountryAction::Deny;
    assert!(!can_fast_bypass_static_assets(&cfg));

    // Explicit `deny_countries` also disables static fast-bypass:
    cfg.geoip.non_target_action = NonTargetCountryAction::None;
    cfg.geoip.target_countries.clear();
    cfg.geoip.deny_countries = vec![de];
    assert!(!can_fast_bypass_static_assets(&cfg));
}
