//! Reproducible loopback TLS 1.3 micro-baseline comparing direct backend vs `ossyra-net-spike`
//! for HTTP/1.1 and HTTP/2 (ADR-0001 Spike S5).
//!
//! Run with:
//! `cargo run --release --locked -p ossyra-net-spike --example loopback_bench`

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::client::conn::{http1 as h1_client, http2 as h2_client};
use hyper::server::conn::http1 as h1_server;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use ossyra_net_spike::{ListenerMode, ProxyConfig, SpikeProxy, TlsCertStore, UpstreamTarget};
use ossyra_test_harness::TestTlsPki;
use rustls::ServerConfig;
use rustls::pki_types::ServerName;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

struct BenchConfig {
    workers: usize,
    concurrency: usize,
    duration: Duration,
    warmup: Duration,
    payload_bytes: usize,
}

struct BenchResult {
    name: &'static str,
    requests: u64,
    errors: u64,
    elapsed_secs: f64,
    rps: f64,
    throughput_mib_s: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    steady_rss_mib: f64,
    peak_rss_mib: f64,
}

fn current_rss_mib() -> f64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0.0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:")
            && let Some(kb_str) = rest.split_whitespace().next()
            && let Ok(kb) = kb_str.parse::<f64>()
        {
            return kb / 1024.0;
        }
    }
    0.0
}

fn percentile(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() - 1) as f64 * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
}

async fn run_h1_tls_bench(
    name: &'static str,
    target: SocketAddr,
    cfg: &BenchConfig,
) -> BenchResult {
    let pki = TestTlsPki::shared();
    let client_cfg = pki.client_config(&[b"http/1.1"]).expect("h1 tls cfg");
    let stop = Arc::new(AtomicBool::new(false));
    let recording = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(cfg.concurrency);
    for _ in 0..cfg.concurrency {
        let client_cfg = Arc::clone(&client_cfg);
        let stop = Arc::clone(&stop);
        let recording = Arc::clone(&recording);
        let ok_count = Arc::clone(&ok_count);
        let err_count = Arc::clone(&err_count);
        let total_bytes = Arc::clone(&total_bytes);
        handles.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(4096);
            let tcp = TcpStream::connect(target).await.expect("tcp connect");
            let _ = tcp.set_nodelay(true);
            let tls = TlsConnector::from(client_cfg)
                .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
                .await
                .expect("tls connect");
            let (mut sender, conn) = h1_client::handshake(TokioIo::new(tls))
                .await
                .expect("h1 handshake");
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });

            while !stop.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let req = Request::builder()
                    .method(Method::GET)
                    .uri("/bench")
                    .header("host", "localhost")
                    .body(Empty::<Bytes>::new())
                    .expect("req");
                match sender.send_request(req).await {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        if let Ok(collected) = resp.into_body().collect().await {
                            let bytes = collected.to_bytes().len() as u64;
                            if recording.load(Ordering::Relaxed) {
                                ok_count.fetch_add(1, Ordering::Relaxed);
                                total_bytes.fetch_add(bytes, Ordering::Relaxed);
                                latencies_us.push(t0.elapsed().as_micros() as u64);
                            }
                        } else if recording.load(Ordering::Relaxed) {
                            err_count.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {
                        if recording.load(Ordering::Relaxed) {
                            err_count.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                }
            }
            drop(sender);
            let _ = conn_task.await;
            latencies_us
        }));
    }

    tokio::time::sleep(cfg.warmup).await;
    let steady_rss_mib = current_rss_mib();
    let start = Instant::now();
    recording.store(true, Ordering::Release);

    let mut peak_rss_mib = steady_rss_mib;
    let sample_step = Duration::from_millis(200);
    while start.elapsed() < cfg.duration {
        tokio::time::sleep(sample_step).await;
        peak_rss_mib = peak_rss_mib.max(current_rss_mib());
    }

    stop.store(true, Ordering::Release);
    let elapsed_secs = start.elapsed().as_secs_f64();

    let mut all_latencies = Vec::new();
    for h in handles {
        all_latencies.extend(h.await.expect("worker join"));
    }
    all_latencies.sort_unstable();

    let requests = ok_count.load(Ordering::Relaxed);
    let errors = err_count.load(Ordering::Relaxed);
    let bytes = total_bytes.load(Ordering::Relaxed);
    BenchResult {
        name,
        requests,
        errors,
        elapsed_secs,
        rps: requests as f64 / elapsed_secs,
        throughput_mib_s: (bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs,
        p50_ms: percentile(&all_latencies, 0.50),
        p95_ms: percentile(&all_latencies, 0.95),
        p99_ms: percentile(&all_latencies, 0.99),
        steady_rss_mib,
        peak_rss_mib,
    }
}

async fn run_h2_tls_bench(
    name: &'static str,
    target: SocketAddr,
    cfg: &BenchConfig,
) -> BenchResult {
    let pki = TestTlsPki::shared();
    let client_cfg = pki.client_config(&[b"h2"]).expect("h2 tls cfg");
    let tcp = TcpStream::connect(target).await.expect("tcp connect");
    let _ = tcp.set_nodelay(true);
    let tls = TlsConnector::from(client_cfg)
        .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
        .await
        .expect("tls connect");
    let (sender, conn) = h2_client::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .expect("h2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let stop = Arc::new(AtomicBool::new(false));
    let recording = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));
    let total_bytes = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::with_capacity(cfg.concurrency);
    for _ in 0..cfg.concurrency {
        let mut sender = sender.clone();
        let stop = Arc::clone(&stop);
        let recording = Arc::clone(&recording);
        let ok_count = Arc::clone(&ok_count);
        let err_count = Arc::clone(&err_count);
        let total_bytes = Arc::clone(&total_bytes);
        handles.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(4096);
            while !stop.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let req = Request::builder()
                    .version(Version::HTTP_2)
                    .method(Method::GET)
                    .uri("https://localhost/bench")
                    .body(Empty::<Bytes>::new())
                    .expect("req");
                match sender.send_request(req).await {
                    Ok(resp) if resp.status() == StatusCode::OK => {
                        if let Ok(collected) = resp.into_body().collect().await {
                            let bytes = collected.to_bytes().len() as u64;
                            if recording.load(Ordering::Relaxed) {
                                ok_count.fetch_add(1, Ordering::Relaxed);
                                total_bytes.fetch_add(bytes, Ordering::Relaxed);
                                latencies_us.push(t0.elapsed().as_micros() as u64);
                            }
                        } else if recording.load(Ordering::Relaxed) {
                            err_count.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {
                        if recording.load(Ordering::Relaxed) {
                            err_count.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    }
                }
            }
            latencies_us
        }));
    }

    tokio::time::sleep(cfg.warmup).await;
    let steady_rss_mib = current_rss_mib();
    let start = Instant::now();
    recording.store(true, Ordering::Release);

    let mut peak_rss_mib = steady_rss_mib;
    let sample_step = Duration::from_millis(200);
    while start.elapsed() < cfg.duration {
        tokio::time::sleep(sample_step).await;
        peak_rss_mib = peak_rss_mib.max(current_rss_mib());
    }

    stop.store(true, Ordering::Release);
    let elapsed_secs = start.elapsed().as_secs_f64();

    let mut all_latencies = Vec::new();
    for h in handles {
        all_latencies.extend(h.await.expect("worker join"));
    }
    all_latencies.sort_unstable();
    drop(sender);
    let _ = conn_task.await;

    let requests = ok_count.load(Ordering::Relaxed);
    let errors = err_count.load(Ordering::Relaxed);
    let bytes = total_bytes.load(Ordering::Relaxed);
    BenchResult {
        name,
        requests,
        errors,
        elapsed_secs,
        rps: requests as f64 / elapsed_secs,
        throughput_mib_s: (bytes as f64 / (1024.0 * 1024.0)) / elapsed_secs,
        p50_ms: percentile(&all_latencies, 0.50),
        p95_ms: percentile(&all_latencies, 0.95),
        p99_ms: percentile(&all_latencies, 0.99),
        steady_rss_mib,
        peak_rss_mib,
    }
}

fn parse_env_usize(key: &str, default: usize) -> usize {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn spawn_bench_backend(
    payload: Bytes,
    tls_cfg: Option<Arc<ServerConfig>>,
) -> (SocketAddr, CancellationToken) {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("bind bench backend");
    let addr = listener.local_addr().expect("addr");
    let cancel = CancellationToken::new();
    let loop_cancel = cancel.clone();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = loop_cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else {
                        break;
                    };
                    let _ = stream.set_nodelay(true);
                    let body = payload.clone();
                    let tls = tls_cfg.clone();
                    let c = loop_cancel.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |_req: Request<Incoming>| {
                            let b = body.clone();
                            async move {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(b))
                                        .expect("resp"),
                                )
                            }
                        });
                        if let Some(cfg) = tls {
                            let Ok(tls_stream) = TlsAcceptor::from(cfg).accept(stream).await else {
                                return;
                            };
                            let builder = auto::Builder::new(TokioExecutor::new());
                            let conn = builder.serve_connection(TokioIo::new(tls_stream), svc);
                            tokio::select! {
                                _ = conn => {}
                                () = c.cancelled() => {}
                            }
                        } else {
                            let conn = h1_server::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc);
                            tokio::select! {
                                _ = conn => {}
                                () = c.cancelled() => {}
                            }
                        }
                    });
                }
            }
        }
    });

    (addr, cancel)
}

fn main() {
    let cfg = BenchConfig {
        workers: parse_env_usize("BENCH_WORKERS", 4),
        concurrency: parse_env_usize("BENCH_CONCURRENCY", 32),
        duration: Duration::from_secs(parse_env_usize("BENCH_DURATION_SECS", 3) as u64),
        warmup: Duration::from_millis(500),
        payload_bytes: parse_env_usize("BENCH_PAYLOAD_BYTES", 1024),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(cfg.workers)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    rt.block_on(async move {
        let pki = TestTlsPki::shared();
        let payload = Bytes::from(vec![b'x'; cfg.payload_bytes]);

        // Zero-capture loopback backends so RSS reflects runtime/proxy memory only.
        let direct_tls_cfg = pki
            .leaf_a
            .server_config(&[b"h2", b"http/1.1"])
            .expect("direct tls cfg");
        let (direct_addr, direct_cancel) =
            spawn_bench_backend(payload.clone(), Some(direct_tls_cfg)).await;
        let (h1_addr, h1_cancel) = spawn_bench_backend(payload, None).await;

        let store = Arc::new(
            TlsCertStore::from_der(pki.leaf_a.chain.clone(), pki.leaf_a.private_key_der())
                .expect("cert store"),
        );
        let proxy_tls_cfg = store
            .server_config(&[b"h2", b"http/1.1"])
            .expect("proxy tls cfg");
        let proxy = SpikeProxy::start(ProxyConfig::new(
            ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(proxy_tls_cfg))),
            UpstreamTarget::Http1(h1_addr),
        ))
        .await
        .expect("start spike proxy");

        println!(
            "Ossyra Phase 0 Loopback Micro-Baseline (workers={}, concurrency={}, duration={}s, payload={}B)",
            cfg.workers,
            cfg.concurrency,
            cfg.duration.as_secs(),
            cfg.payload_bytes
        );
        println!(
            "| Scenario | Requests | Errors | Elapsed (s) | RPS | Throughput (MiB/s) | p50 (ms) | p95 (ms) | p99 (ms) | Steady RSS (MiB) | Peak RSS (MiB) |"
        );
        println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

        let results = [
            run_h1_tls_bench("Direct TLS 1.3 (HTTP/1.1)", direct_addr, &cfg).await,
            run_h1_tls_bench("ossyra-net-spike TLS 1.3 (H1->H1)", proxy.addr(), &cfg).await,
            run_h2_tls_bench("Direct TLS 1.3 (HTTP/2)", direct_addr, &cfg).await,
            run_h2_tls_bench("ossyra-net-spike TLS 1.3 (H2->H1)", proxy.addr(), &cfg).await,
        ];

        for r in results {
            println!(
                "| {} | {} | {} | {:.2} | {:.0} | {:.2} | {:.3} | {:.3} | {:.3} | {:.2} | {:.2} |",
                r.name,
                r.requests,
                r.errors,
                r.elapsed_secs,
                r.rps,
                r.throughput_mib_s,
                r.p50_ms,
                r.p95_ms,
                r.p99_ms,
                r.steady_rss_mib,
                r.peak_rss_mib
            );
        }

        proxy.shutdown().await;
        h1_cancel.cancel();
        direct_cancel.cancel();
    });
}
