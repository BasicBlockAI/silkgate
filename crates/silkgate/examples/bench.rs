//! Reproducible single-core hot-path and 4-thread end-to-end HTTP proxy benchmark suite.
//!
//! Run with:
//! ```bash
//! cargo run --release -p silkgate --example bench
//! cargo run --release -p silkgate --example bench -- --with-nginx-docker
//! ```

use std::convert::Infallible;
use std::env;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ipnet::{IpNet, Ipv4Net};
use silkgate::config::{ConfigStore, MasterSecret, RouteGateLevel, RouteRule, SilkGateConfig};
use silkgate::core::api_shield::{DynamicApiShield, VerifyApiSigInput};
use silkgate::core::bot_feeds::SortedIpSet;
use silkgate::core::cookie::{
    CookieVerdict, CookieVerifyParams, ProtocolProfileHash, VerifiedCookieCache, mint_pass_cookie,
    verify_pass_cookie,
};
use silkgate::core::metrics::GatewayMetrics;
use silkgate::proxy::fcrdns::FcrDnsVerifier;
use silkgate::proxy::fingerprint::extract_protocol_fingerprint;
use silkgate::proxy::handlers::ProxyRuntime;
use silkgate::proxy::listener::serve_tcp_listener;
use silkgate_proto::api_sig::{
    ApiSigClaims, ApiSigKeySchedule, compute_request_target_hash, seal_api_request_sig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

type BenchResult<T = ()> = Result<T, Box<dyn Error + Send + Sync>>;

const CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36";
const CHROME_ACCEPT_ENC: &str = "gzip, deflate, br, zstd";

fn main() -> BenchResult {
    println!("========================================================================");
    println!(
        "  SilkGate v{} — Reproducible Benchmark Suite",
        env!("CARGO_PKG_VERSION")
    );
    println!("========================================================================\n");

    run_single_core_hotpath_benches()?;
    println!();

    let with_nginx_docker = env::args().any(|arg| arg == "--with-nginx-docker");
    let origin_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("sg-bench-origin")
        .enable_all()
        .build()?;
    let gateway_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("sg-bench-gw")
        .enable_all()
        .build()?;
    let harness_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_name("sg-bench-load")
        .enable_all()
        .build()?;
    harness_rt.block_on(run_end_to_end_http_benches(
        &origin_rt,
        &gateway_rt,
        with_nginx_docker,
    ))?;
    Ok(())
}

fn run_single_core_hotpath_benches() -> BenchResult {
    println!("[1/2] Single-Core Cryptographic & Policy Hot Path");
    println!("------------------------------------------------------------------------");

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_765_500_000, |dur| dur.as_secs());
    let master = MasterSecret::from_bytes([0x5A; 32]);
    let proto_hash = ProtocolProfileHash::compute(&[b"h2", b"X25519MLKEM768", b"Chrome/135"], None);
    let cookie = mint_pass_cookie(&master, now_unix, 14_400, 0xCAFE_BABE_1234_5678, proto_hash);
    let verify_params = CookieVerifyParams {
        now_unix: now_unix + 60,
        ttl_secs: 14_400,
        spa_grace_secs: 300,
        proto_hash,
    };

    // 1. Cached pass cookie verification (`VerifiedCookieCache` hit):
    let cache = VerifiedCookieCache::new();
    let warm = verify_pass_cookie(&master, &cookie, verify_params, Some(&cache));
    if !matches!(warm, CookieVerdict::Valid { .. }) {
        return Err("warmup cookie verification failed".into());
    }
    let cached_iters: u64 = 2_000_000;
    let t0 = Instant::now();
    for _ in 0..cached_iters {
        let verdict = verify_pass_cookie(
            black_box(&master),
            black_box(&cookie),
            black_box(verify_params),
            Some(black_box(&cache)),
        );
        black_box(verdict);
    }
    print_micro_row(
        "Pass cookie verify (cached hit)",
        cached_iters,
        t0.elapsed(),
    );

    // 2. Uncached full HKDF-SHA384 + AES-256-GCM decrypt & protocol binding:
    let uncached_iters: u64 = 500_000;
    let t1 = Instant::now();
    for _ in 0..uncached_iters {
        let verdict = verify_pass_cookie(
            black_box(&master),
            black_box(&cookie),
            black_box(verify_params),
            None,
        );
        black_box(verdict);
    }
    print_micro_row(
        "Pass cookie verify (full HKDF + AES-256-GCM)",
        uncached_iters,
        t1.elapsed(),
    );

    // 3. Dynamic `X-Silkgate-Sig` Encrypt-then-MAC + 2,048-slot `ReplayWindow` verification:
    let shield = DynamicApiShield::new();
    let session_id = 0xCAFE_BABE_1234_5678_u64;
    let material =
        DynamicApiShield::mint_sdk_init_material(&master, session_id, proto_hash, now_unix);
    let schedule = ApiSigKeySchedule {
        key_k0: u64::from_str_radix(&material.k0_hex, 16)?,
        key_k1: u64::from_str_radix(&material.k1_hex, 16)?,
        opcode_map_le: u64::from_str_radix(&material.map_hex, 16)?,
        program_lo_le: u64::from_str_radix(&material.prog_lo_hex, 16)?,
        program_hi_le: u64::from_str_radix(&material.prog_hi_hex, 16)?,
    };
    let target_hash = compute_request_target_hash("POST", "/api/v1/search", Some("q=silkgate"));
    let sig_count = 200_000_u32;
    let ts_u32 = u32::try_from(now_unix).unwrap_or(u32::MAX);
    let mut presealed = Vec::with_capacity(usize::try_from(sig_count).unwrap_or(0));
    for seq in 1..=sig_count {
        let raw = seal_api_request_sig(
            schedule,
            ApiSigClaims {
                epoch_lsb: material.epoch_lsb,
                webdriver_flagged: false,
                human_idle_secs: 2,
                timestamp_unix: ts_u32,
                tab_id: 0x1020_3040,
                seq,
            },
            target_hash,
        );
        presealed.push(encode_hex(&raw));
    }
    let t2 = Instant::now();
    for sig_hex in &presealed {
        let res = shield.verify_request(black_box(VerifyApiSigInput {
            master_secret: &master,
            session_id,
            proto_hash,
            now_unix,
            method: "POST",
            host: None,
            path: "/api/v1/search",
            query: Some("q=silkgate"),
            raw_sig_header: Some(sig_hex),
        }));
        if res.is_err() {
            return Err("unexpected X-Silkgate-Sig verification error".into());
        }
    }
    print_micro_row(
        "X-Silkgate-Sig verify + 2,048-pkt ReplayWindow",
        u64::from(sig_count),
        t2.elapsed(),
    );

    // 4. Coalesced `O(log N)` IP interval lookup across 8,192 /24 networks:
    let mut nets = Vec::with_capacity(8_192);
    for idx in 0..8_192_u32 {
        let b1 = u8::try_from((idx >> 7) & 0x7F).unwrap_or(1) + 11;
        let b2 = u8::try_from((idx & 0x7F) * 2).unwrap_or(0);
        if let Ok(net) = Ipv4Net::new(Ipv4Addr::new(b1, b2, 0, 0), 24) {
            nets.push(IpNet::V4(net));
        }
    }
    let ip_set = SortedIpSet::from_nets(nets);
    let probe_ip = IpAddr::V4(Ipv4Addr::new(45, 128, 0, 42));
    let cidr_iters: u64 = 5_000_000;
    let t3 = Instant::now();
    for _ in 0..cidr_iters {
        black_box(ip_set.contains(black_box(probe_ip)));
    }
    print_micro_row(
        "CIDR lookup (SortedIpSet, 8,192 /24 prefixes)",
        cidr_iters,
        t3.elapsed(),
    );

    // 5. Canonicalized URL route matching across 6 rules:
    let mut cfg = SilkGateConfig::default_local();
    cfg.routes = vec![
        RouteRule::new("/api/webhook/*", RouteGateLevel::Exempt),
        RouteRule::new("/healthz", RouteGateLevel::Exempt),
        RouteRule::new("/api/auth/*", RouteGateLevel::Checkbox),
        RouteRule::new("/api/*", RouteGateLevel::Silent),
        RouteRule::new("/admin/*", RouteGateLevel::Checkbox),
        RouteRule::new("/*", RouteGateLevel::Silent),
    ];
    let route_iters: u64 = 2_000_000;
    let t4 = Instant::now();
    for _ in 0..route_iters {
        black_box(cfg.match_route(black_box("/api/v1/messages")));
    }
    print_micro_row(
        "Route policy match (6 ordered rules)",
        route_iters,
        t4.elapsed(),
    );
    Ok(())
}

async fn run_end_to_end_http_benches(
    origin_rt: &tokio::runtime::Runtime,
    gateway_rt: &tokio::runtime::Runtime,
    with_nginx_docker: bool,
) -> BenchResult {
    println!("[2/2] End-to-End HTTP Stack (4 Gateway Workers, 64 Keep-Alive Conns)");
    println!("------------------------------------------------------------------------");

    let std_origin_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    std_origin_listener.set_nonblocking(true)?;
    let origin_addr = std_origin_listener.local_addr()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let mut origin_shutdown = shutdown_rx.clone();
    origin_rt.spawn(async move {
        let Ok(origin_listener) = TcpListener::from_std(std_origin_listener) else {
            return;
        };
        loop {
            tokio::select! {
                _ = origin_shutdown.changed() => break,
                Ok((stream, _)) = origin_listener.accept() => {
                    let _ = stream.set_nodelay(true);
                    tokio::spawn(async move {
                        let svc = service_fn(|_req: Request<Incoming>| async {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from_static(br#"{"ok":true}"#)))
                                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
                            )
                        });
                        let _ = http1::Builder::new()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let mut cfg = SilkGateConfig::default_local();
    cfg.server.target = format!("http://{origin_addr}");
    cfg.admin.enabled = false;
    let store = Arc::new(ConfigStore::in_memory(cfg)?);
    let master = MasterSecret::from_bytes([0x42; 32]);
    let runtime = Arc::new(ProxyRuntime::new(
        store,
        master,
        Arc::new(FcrDnsVerifier::new_system_or_fallback()),
        Arc::new(GatewayMetrics::new()),
    ));

    let std_proxy_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    std_proxy_listener.set_nonblocking(true)?;
    let proxy_addr = std_proxy_listener.local_addr()?;
    gateway_rt.spawn(async move {
        if let Ok(proxy_listener) = TcpListener::from_std(std_proxy_listener) {
            let _ = serve_tcp_listener(proxy_listener, None, runtime, shutdown_rx).await;
        }
    });

    let mut hdrs = HeaderMap::new();
    hdrs.insert(header::USER_AGENT, HeaderValue::from_static(CHROME_UA));
    hdrs.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static(CHROME_ACCEPT_ENC),
    );
    let fp = extract_protocol_fingerprint(None, true, &hdrs, None);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur| dur.as_secs());
    let token = mint_pass_cookie(
        &MasterSecret::from_bytes([0x42; 32]),
        now_unix,
        14_400,
        0x9988_7766_5544_3322,
        fp.proto_hash,
    );

    let origin_req =
        format!("GET /api/ping HTTP/1.1\r\nHost: {origin_addr}\r\nConnection: keep-alive\r\n\r\n");
    let forward_auth_req = format!(
        "GET /__silkgate/auth HTTP/1.1\r\nHost: {proxy_addr}\r\nX-Original-URI: /api/ping\r\nX-Original-Method: GET\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ACCEPT_ENC}\r\nCookie: __sg_pass={token}\r\nConnection: keep-alive\r\n\r\n"
    );
    let proxy_req = format!(
        "GET /api/ping HTTP/1.1\r\nHost: {proxy_addr}\r\nUser-Agent: {CHROME_UA}\r\nAccept-Encoding: {CHROME_ACCEPT_ENC}\r\nCookie: __sg_pass={token}\r\nConnection: keep-alive\r\n\r\n"
    );

    let direct_stats = run_keepalive_load(origin_addr, &origin_req, 64, 1_000).await?;
    let auth_stats = run_keepalive_load(proxy_addr, &forward_auth_req, 64, 1_000).await?;
    let proxy_stats = run_keepalive_load(proxy_addr, &proxy_req, 64, 1_000).await?;
    let nginx_stats = if with_nginx_docker {
        Some(run_nginx_docker_baseline(origin_addr).await?)
    } else {
        None
    };

    print_http_row(
        "Direct HTTP Origin (no proxy baseline)",
        &direct_stats,
        None,
    );
    print_http_row(
        "SilkGate ForwardAuth (`/__silkgate/auth`)",
        &auth_stats,
        None,
    );
    if let Some(ref ng_stats) = nginx_stats {
        print_http_row("Bare Nginx 1.27 (`proxy_pass`, 0 checks)", ng_stats, None);
    }
    print_http_row(
        "SilkGate Reverse Proxy (pass + headers)",
        &proxy_stats,
        nginx_stats.as_ref().map(|ng| ng.rps),
    );

    if let Some(rss_kib) = read_linux_vm_rss_kib() {
        #[expect(
            clippy::cast_precision_loss,
            reason = "human-readable MiB display for benchmark summary"
        )]
        let rss_mib = (rss_kib as f64) / 1024.0;
        println!("------------------------------------------------------------------------");
        println!("Active process VmRSS (origin + gateway + load harness): {rss_mib:.1} MiB");
    }

    let _ = shutdown_tx.send(true);
    Ok(())
}

struct HttpBenchStats {
    rps: f64,
    p50_us: u64,
    p99_us: u64,
}

async fn run_keepalive_load(
    addr: SocketAddr,
    raw_request: &str,
    concurrency: usize,
    requests_per_conn: usize,
) -> BenchResult<HttpBenchStats> {
    // Warmup connections:
    {
        let mut warm = TcpStream::connect(addr).await?;
        let _ = warm.set_nodelay(true);
        let mut buf = [0_u8; 2048];
        for _ in 0..32 {
            warm.write_all(raw_request.as_bytes()).await?;
            read_single_http_response(&mut warm, &mut buf).await?;
        }
    }

    let req_bytes = Arc::new(raw_request.as_bytes().to_vec());
    let mut handles = Vec::with_capacity(concurrency);
    let started = Instant::now();
    for _ in 0..concurrency {
        let payload = Arc::clone(&req_bytes);
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            let mut buf = [0_u8; 2048];
            let mut samples = Vec::with_capacity(requests_per_conn);
            for _ in 0..requests_per_conn {
                let t_req = Instant::now();
                stream.write_all(&payload).await?;
                read_single_http_response(&mut stream, &mut buf).await?;
                samples.push(u64::try_from(t_req.elapsed().as_micros()).unwrap_or(u64::MAX));
            }
            Ok::<Vec<u64>, std::io::Error>(samples)
        }));
    }

    let mut all_latencies = Vec::with_capacity(concurrency.saturating_mul(requests_per_conn));
    for handle in handles {
        let worker_samples = handle.await??;
        all_latencies.extend(worker_samples);
    }
    let elapsed = started.elapsed();
    all_latencies.sort_unstable();

    let total_reqs = all_latencies.len();
    #[expect(clippy::cast_precision_loss, reason = "throughput summary formatting")]
    let rps = (total_reqs as f64) / elapsed.as_secs_f64().max(1e-9);
    let p50_us = percentile(&all_latencies, 50);
    let p99_us = percentile(&all_latencies, 99);
    Ok(HttpBenchStats {
        rps,
        p50_us,
        p99_us,
    })
}

async fn read_single_http_response(
    stream: &mut TcpStream,
    scratch: &mut [u8; 2048],
) -> std::io::Result<()> {
    let mut buffered = Vec::with_capacity(256);
    loop {
        if let Some(hdr_end) = buffered
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|idx| idx + 4)
        {
            let content_len = parse_content_length(buffered.get(..hdr_end).unwrap_or(&[]));
            let total_needed = hdr_end.saturating_add(content_len);
            while buffered.len() < total_needed {
                let n = stream.read(scratch).await?;
                if n == 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                }
                if let Some(chunk) = scratch.get(..n) {
                    buffered.extend_from_slice(chunk);
                }
            }
            let first_line_ok = buffered.starts_with(b"HTTP/1.1 200");
            if !first_line_ok {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "non-200 HTTP response during benchmark",
                ));
            }
            return Ok(());
        }
        let n = stream.read(scratch).await?;
        if n == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
        }
        if let Some(chunk) = scratch.get(..n) {
            buffered.extend_from_slice(chunk);
        }
    }
}

fn parse_content_length(headers: &[u8]) -> usize {
    let Ok(text) = std::str::from_utf8(headers) else {
        return 0;
    };
    for line in text.lines() {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
            && let Ok(parsed) = val.trim().parse::<usize>()
        {
            return parsed;
        }
    }
    0
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = sorted.len().saturating_mul(pct).saturating_div(100);
    sorted
        .get(idx.min(sorted.len().saturating_sub(1)))
        .copied()
        .unwrap_or(0)
}

fn print_micro_row(label: &str, iterations: u64, elapsed: Duration) {
    #[expect(
        clippy::cast_precision_loss,
        reason = "nanosecond and throughput formatting"
    )]
    let ns_per_op = (elapsed.as_secs_f64() * 1_000_000_000.0) / (iterations as f64);
    #[expect(clippy::cast_precision_loss, reason = "million ops/sec formatting")]
    let mops = (iterations as f64) / elapsed.as_secs_f64().max(1e-9) / 1_000_000.0;
    println!("{label:<47} {ns_per_op:>7.1} ns/op  ({mops:>6.2} M/s)");
}

fn print_http_row(label: &str, stats: &HttpBenchStats, nginx_rps: Option<f64>) {
    let ratio_note = nginx_rps.map_or_else(String::new, |ng| {
        format!("  ({:.0}% of bare Nginx)", (stats.rps / ng) * 100.0)
    });
    println!(
        "{label:<43} {:>9.0} req/s  p50={:>4} us  p99={:>5} us{ratio_note}",
        stats.rps, stats.p50_us, stats.p99_us
    );
}

struct DockerNginxGuard {
    container_name: String,
    conf_dir: std::path::PathBuf,
}

impl Drop for DockerNginxGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.conf_dir);
    }
}

async fn run_nginx_docker_baseline(origin_addr: SocketAddr) -> BenchResult<HttpBenchStats> {
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let nginx_port = probe.local_addr()?.port();
    drop(probe);

    let pid = std::process::id();
    let conf_dir = env::temp_dir().join(format!("sg-bench-nginx-{pid}"));
    let _ = fs::remove_dir_all(&conf_dir);
    fs::create_dir_all(&conf_dir)?;
    let conf_path = conf_dir.join("nginx.conf");
    let nginx_conf = format!(
        "\
worker_processes 4;
events {{
    worker_connections 4096;
}}
http {{
    access_log off;
    sendfile on;
    tcp_nodelay on;
    keepalive_timeout 65;
    keepalive_requests 100000;

    upstream bench_origin {{
        server {origin_addr};
        keepalive 64;
    }}

    server {{
        listen 127.0.0.1:{nginx_port};
        location / {{
            proxy_http_version 1.1;
            proxy_set_header Connection \"\";
            proxy_set_header Host $host;
            proxy_pass http://bench_origin;
        }}
    }}
}}
"
    );
    fs::write(&conf_path, nginx_conf)?;

    let container_name = format!("sg-bench-nginx-{pid}");
    let _guard = DockerNginxGuard {
        container_name: container_name.clone(),
        conf_dir,
    };

    let mount_arg = format!("{}:/etc/nginx/nginx.conf:ro", conf_path.display());
    let status = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &container_name,
            "--network",
            "host",
            "--cpuset-cpus=0-3",
            "-v",
            &mount_arg,
            "nginx:1.27-alpine",
        ])
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        return Err("failed to launch nginx:1.27-alpine benchmark container".into());
    }

    let nginx_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), nginx_port);
    for _ in 0..50 {
        if TcpStream::connect(nginx_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let nginx_req =
        format!("GET /api/ping HTTP/1.1\r\nHost: {nginx_addr}\r\nConnection: keep-alive\r\n\r\n");
    run_keepalive_load(nginx_addr, &nginx_req, 64, 1_000).await
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn read_linux_vm_rss_kib() -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let token = rest.split_whitespace().next()?;
            return token.parse::<u64>().ok();
        }
    }
    None
}
