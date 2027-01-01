//! Ready-to-paste `ForwardAuth` and reverse-proxy snippets (`silkgate init --nginx | --caddy | --traefik`).

use std::process::ExitCode;

use clap::{ArgGroup, Args};

use crate::proxy::NGINX_TLS_PASSTHROUGH_SNIPPET;

#[derive(Debug, Clone, Copy, Args)]
#[command(group(ArgGroup::new("target_proxy").required(true)))]
pub(super) struct InitArgs {
    /// Emit Nginx `auth_request` and reverse-proxy snippet.
    #[arg(long = "nginx", group = "target_proxy")]
    pub(super) nginx: bool,
    /// Emit Caddy v2 `forward_auth` snippet.
    #[arg(long = "caddy", group = "target_proxy")]
    pub(super) caddy: bool,
    /// Emit Traefik v3 `ForwardAuth` dynamic middleware snippet.
    #[arg(long = "traefik", group = "target_proxy")]
    pub(super) traefik: bool,
}

const NGINX_FORWARDAUTH_AUTH_HEAD: &str = "\
# --- Option A: Sidecar ForwardAuth (`Nginx auth_request`) ---
# Place `upstream` in `http {}` (e.g. top of `/etc/nginx/conf.d/site.conf`):
upstream silkgate_backend {
    server 127.0.0.1:8080;
    keepalive 16;
}

# Place the `location` blocks below inside your `server {}` block:
location = /__silkgate/auth {
    internal;
    proxy_http_version      1.1;
    proxy_set_header        Connection \"\";
    proxy_pass              http://silkgate_backend/__silkgate/auth;
    proxy_pass_request_body off;
    proxy_set_header        Content-Length \"\";
    proxy_set_header        X-Original-URI $request_uri;
    proxy_set_header        X-Original-Method $request_method;
    proxy_set_header        X-Original-Host $host;
";

const NGINX_FORWARDAUTH_CHALLENGE_HEAD: &str = "\
}

location ^~ /__silkgate/ {
    proxy_http_version 1.1;
    proxy_set_header   Connection \"\";
    proxy_pass         http://silkgate_backend;
";

const NGINX_FORWARDAUTH_TAIL: &str = "\
}

location / {
    auth_request /__silkgate/auth;
    auth_request_set $sg_set_cookie $upstream_http_set_cookie;
    auth_request_set $sg_content_signal $upstream_http_content_signal;
    auth_request_set $sg_challenge_url $upstream_http_x_silkgate_challenge_url;
    auth_request_set $sg_retry_after $upstream_http_x_silkgate_retry_after;
    auth_request_set $sg_sig_error $upstream_http_x_silkgate_sig_error;
    auth_request_set $sg_clean_acrh $upstream_http_x_silkgate_clean_acrh;
    auth_request_set $sg_cors_origin $upstream_http_access_control_allow_origin;
    auth_request_set $sg_cors_creds $upstream_http_access_control_allow_credentials;
    auth_request_set $sg_cors_expose $upstream_http_access_control_expose_headers;
    auth_request_set $sg_cors_vary $upstream_http_vary;
    auth_request_set $sg_traffic_class $upstream_http_x_silkgate_traffic_class;
    auth_request_set $sg_session $upstream_http_x_silkgate_session;
    auth_request_set $sg_country $upstream_http_x_silkgate_country;
    auth_request_set $sg_asn $upstream_http_x_silkgate_asn;
    auth_request_set $sg_datacenter $upstream_http_x_silkgate_datacenter;
    add_header Set-Cookie $sg_set_cookie;
    add_header Content-Signal $sg_content_signal;
    error_page 401 = @silkgate_unauthorized;
    proxy_set_header X-Silkgate-Bypass \"\";
    proxy_set_header X-Silkgate-Sig \"\";
    proxy_set_header Access-Control-Request-Headers $sg_clean_acrh;
    proxy_set_header X-Silkgate-Traffic-Class $sg_traffic_class;
    proxy_set_header X-Silkgate-Session $sg_session;
    proxy_set_header X-Silkgate-Country $sg_country;
    proxy_set_header X-Silkgate-ASN $sg_asn;
    proxy_set_header X-Silkgate-Datacenter $sg_datacenter;
    proxy_pass http://127.0.0.1:3000;
}

location @silkgate_unauthorized {
    absolute_redirect off;
    if ($sg_retry_after != \"\") {
        add_header Cache-Control \"no-store\" always;
        add_header Retry-After $sg_retry_after always;
        add_header Access-Control-Allow-Origin $sg_cors_origin always;
        add_header Access-Control-Allow-Credentials $sg_cors_creds always;
        add_header Access-Control-Expose-Headers $sg_cors_expose always;
        add_header Vary $sg_cors_vary always;
        return 429 '{\"error\":\"silkgate_session_rate_limited\"}';
    }
    if ($sg_challenge_url != \"\") {
        return 302 $sg_challenge_url;
    }
    default_type application/json;
    add_header Cache-Control \"no-store\" always;
    add_header X-Silkgate-Mitigated \"challenge\" always;
    add_header X-Silkgate-Sig-Error $sg_sig_error always;
    add_header Access-Control-Allow-Origin $sg_cors_origin always;
    add_header Access-Control-Allow-Credentials $sg_cors_creds always;
    add_header Access-Control-Expose-Headers $sg_cors_expose always;
    add_header Vary $sg_cors_vary always;
    return 403 '{\"error\":\"silkgate_verification_required\"}';
}

# --- Option B: Direct Reverse-Proxy Chain Behind Nginx ---
# location / {
#     proxy_pass http://127.0.0.1:8080;
#     (include the same X-Silkgate-TLS-* headers above)
# }";

const CADDY_FORWARDAUTH_SNIPPET: &str = "\
# SilkGate Caddy v2 Integration Snippet (`forward_auth` sidecar)
# Note: configure Caddy `servers { trusted_proxies ... }` if behind an outer CDN/LB.
# Caddy `copy_headers` copies auth headers into the upstream request (not the browser response),
# so initial passes minted on `/__silkgate/verify` work normally while mid-session silent renewal
# requires full reverse-proxy chaining (`reverse_proxy 127.0.0.1:8080`).
example.com {
    handle /__silkgate/* {
        reverse_proxy 127.0.0.1:8080
    }

    handle {
        request_header -X-Silkgate-Traffic-Class
        request_header -X-Silkgate-Session
        request_header -X-Silkgate-Country
        request_header -X-Silkgate-ASN
        request_header -X-Silkgate-Datacenter
        forward_auth 127.0.0.1:8080 {
            uri /__silkgate/auth?dialect=caddy
            header_up -X-Original-Uri
            header_up -X-Original-Method
            header_up -X-Original-Host
            header_up -Forwarded
            copy_headers X-Silkgate-Traffic-Class X-Silkgate-Session X-Silkgate-Country X-Silkgate-ASN X-Silkgate-Datacenter
        }
        reverse_proxy 127.0.0.1:3000 {
            header_up -X-Silkgate-Bypass
            header_up -X-Silkgate-Sig
        }
    }
}";

const TRAEFIK_FORWARDAUTH_SNIPPET: &str = "\
# SilkGate Traefik v3 Dynamic Configuration Snippet (`ForwardAuth` middleware)
# IMPORTANT: configure `forwardedHeaders.trustedIPs` on your Traefik EntryPoint so
# untrusted external clients cannot spoof `X-Forwarded-*` headers!
# (On Traefik v2.x, omit `addAuthCookiesToResponse`; initial `/__silkgate/verify` pass cookies still work.)
http:
  middlewares:
    silkgate-sanitize-client:
      headers:
        customRequestHeaders:
          Forwarded: \"\"
    silkgate-auth:
      forwardAuth:
        address: \"http://127.0.0.1:8080/__silkgate/auth?dialect=traefik\"
        trustForwardHeader: true
        addAuthCookiesToResponse:
          - \"__sg_pass\"
        authResponseHeaders:
          - \"X-Silkgate-Traffic-Class\"
          - \"X-Silkgate-Session\"
          - \"X-Silkgate-Country\"
          - \"X-Silkgate-ASN\"
          - \"X-Silkgate-Datacenter\"
    silkgate-strip-internal:
      headers:
        customRequestHeaders:
          X-Silkgate-Bypass: \"\"
          X-Silkgate-Sig: \"\"
  routers:
    silkgate-control:
      rule: \"Host(`example.com`) && PathPrefix(`/__silkgate/`)\"
      priority: 100
      service: silkgate-svc
    app-protected:
      rule: \"Host(`example.com`)\"
      middlewares:
        - silkgate-sanitize-client
        - silkgate-auth
        - silkgate-strip-internal
      service: origin-svc";

/// Renders the requested `ForwardAuth` integration snippet (`--nginx`, `--caddy`, or `--traefik`).
#[must_use]
pub(super) fn render_init_snippet(flag: &str) -> Option<String> {
    match flag {
        "--nginx" => Some(format!(
            "{NGINX_FORWARDAUTH_AUTH_HEAD}{NGINX_TLS_PASSTHROUGH_SNIPPET}\n{NGINX_FORWARDAUTH_CHALLENGE_HEAD}{NGINX_TLS_PASSTHROUGH_SNIPPET}\n{NGINX_FORWARDAUTH_TAIL}"
        )),
        "--caddy" => Some(CADDY_FORWARDAUTH_SNIPPET.to_owned()),
        "--traefik" => Some(TRAEFIK_FORWARDAUTH_SNIPPET.to_owned()),
        _ => None,
    }
}

/// Prints a reverse-proxy / `ForwardAuth` configuration snippet for `--nginx`, `--caddy`, or `--traefik`.
pub(super) fn run_init(args: InitArgs) -> ExitCode {
    let flag = if args.nginx {
        "--nginx"
    } else if args.caddy {
        "--caddy"
    } else {
        "--traefik"
    };
    if let Some(snippet) = render_init_snippet(flag) {
        println!("{snippet}");
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
