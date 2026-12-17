//! ADR-0001 Spike S4 contract tests: upstream faults, layered timeouts, mid-body abort,
//! and graceful shutdown draining.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use ossyra_net_spike::{ListenerMode, ProxyConfig, ShutdownOutcome, SpikeProxy, UpstreamTarget};
use ossyra_test_harness::{
    AsyncGate, Fault, Protocol, RawHttpClient, StreamMode, TestTlsPki, TestUpstream,
    TestUpstreamConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const READ_TIMEOUT: Duration = Duration::from_secs(2);

#[tokio::test]
async fn s4_tcp_refused_and_pre_header_rst_map_to_502() {
    for (label, fault) in [
        ("TCP connection refused", Fault::RefusedPort),
        ("pre-header TCP RST", Fault::TcpRst),
    ] {
        let upstream = TestUpstream::start(TestUpstreamConfig {
            fault,
            ..Default::default()
        })
        .await
        .expect("start upstream");

        let proxy = SpikeProxy::start(ProxyConfig::new(
            ListenerMode::PlaintextHttp1,
            UpstreamTarget::Http1(upstream.addr()),
        ))
        .await
        .expect("start proxy");

        let req = b"GET /fault HTTP/1.1\r\nHost: fault.ossyra.test\r\nConnection: close\r\n\r\n";
        let resp = RawHttpClient::send_tcp(proxy.addr(), req, READ_TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));

        assert_eq!(
            resp.status_code,
            Some(502),
            "case '{label}' must map to 502 Bad Gateway, got {:?}",
            resp.status_code
        );
        assert!(resp.body.is_empty());

        proxy.shutdown().await;
        upstream.shutdown().await;
    }
}

#[tokio::test]
async fn s4_response_header_stall_and_tls_handshake_stall_map_to_504() {
    // 1. Plaintext upstream accepts TCP and stalls before sending response headers -> 504.
    let stalled_h1 = TestUpstream::start(TestUpstreamConfig {
        fault: Fault::StallAfterAccept,
        ..Default::default()
    })
    .await
    .expect("start stalled h1 upstream");

    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(stalled_h1.addr()),
    );
    cfg.upstream_response_header_timeout = Duration::from_millis(120);
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    let req = b"GET /stall HTTP/1.1\r\nHost: stall.ossyra.test\r\nConnection: close\r\n\r\n";
    let resp = RawHttpClient::send_tcp(proxy.addr(), req, READ_TIMEOUT)
        .await
        .expect("stalled h1 exchange");
    assert_eq!(
        resp.status_code,
        Some(504),
        "response-header stall must map to 504 Gateway Timeout, got {:?}",
        resp.status_code
    );
    proxy.shutdown().await;
    stalled_h1.shutdown().await;

    // 2. HTTPS upstream accepts TCP and stalls during TLS handshake -> 504.
    let stalled_tls = TestUpstream::start(TestUpstreamConfig {
        fault: Fault::StallAfterAccept,
        ..Default::default()
    })
    .await
    .expect("start stalled tls upstream");

    let pki = TestTlsPki::shared();
    let client_tls = pki
        .client_config(&[b"h2", b"http/1.1"])
        .expect("client tls cfg");
    let mut tls_cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::HttpsAlpn {
            addr: stalled_tls.addr(),
            server_name: "api.ossyra.test".to_owned(),
            client_config: client_tls,
        },
    );
    tls_cfg.connect_timeout = Duration::from_millis(120);
    tls_cfg.upstream_tls_handshake_timeout = Duration::from_millis(120);
    let tls_proxy = SpikeProxy::start(tls_cfg).await.expect("start tls proxy");

    let resp_tls = RawHttpClient::send_tcp(tls_proxy.addr(), req, READ_TIMEOUT)
        .await
        .expect("stalled tls exchange");
    assert_eq!(
        resp_tls.status_code,
        Some(504),
        "upstream TLS handshake stall must map to 504 Gateway Timeout, got {:?}",
        resp_tls.status_code
    );
    tls_proxy.shutdown().await;
    stalled_tls.shutdown().await;
}

#[tokio::test]
async fn s4_mid_body_premature_eof_and_body_idle_stall_abort_downstream_never_silent_truncation() {
    // 1. Upstream sends `HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial` then EOF.
    let eof_upstream = TestUpstream::start(TestUpstreamConfig {
        fault: Fault::PrematureEof,
        ..Default::default()
    })
    .await
    .expect("start eof upstream");

    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(eof_upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let req = b"GET /truncated HTTP/1.1\r\nHost: eof.ossyra.test\r\nConnection: close\r\n\r\n";
    let mut stream = TcpStream::connect(proxy.addr()).await.expect("connect");
    stream.write_all(req).await.expect("write");
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(READ_TIMEOUT, stream.read_to_end(&mut raw)).await;

    let text = String::from_utf8_lossy(&raw);
    // Downstream MUST NOT see a complete 100-byte body or clean `0\r\n\r\n` chunk terminator!
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        let body = &raw[pos + 4..];
        assert!(
            body.len() < 100 && !body.ends_with(b"0\r\n\r\n"),
            "premature upstream EOF must abort downstream without silent completion: {text:?}"
        );
    }
    proxy.shutdown().await;
    eof_upstream.shutdown().await;

    // 2. Upstream emits chunk 1 then stalls past `body_idle_timeout` -> stream aborts cleanly.
    let gate = AsyncGate::new();
    let idle_upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Chunked {
            chunks: vec![
                Bytes::from_static(b"first-chunk"),
                Bytes::from_static(b"never-sent"),
            ],
            gate: gate.clone(),
        },
        ..Default::default()
    })
    .await
    .expect("start idle upstream");

    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(idle_upstream.addr()),
    );
    cfg.body_idle_timeout = Duration::from_millis(120);
    let idle_proxy = SpikeProxy::start(cfg).await.expect("start idle proxy");

    let mut s = TcpStream::connect(idle_proxy.addr())
        .await
        .expect("connect");
    s.write_all(req).await.expect("write");
    let mut out = Vec::new();
    let read_res = tokio::time::timeout(Duration::from_millis(900), s.read_to_end(&mut out)).await;
    assert!(
        read_res.is_ok(),
        "body_idle_timeout must abort stalled stream promptly instead of hanging"
    );
    assert!(
        !out.ends_with(b"0\r\n\r\n"),
        "aborted chunked stream must NOT end with clean 0\\r\\n\\r\\n terminator: {:?}",
        String::from_utf8_lossy(&out)
    );

    gate.release();
    idle_proxy.shutdown().await;
    idle_upstream.shutdown().await;
}

#[tokio::test]
async fn s4_graceful_shutdown_drains_inflight_and_enforces_deadline() {
    // Test 1: In-flight request completes within drain timeout -> DrainedCleanly + 200 OK.
    let gate1 = AsyncGate::new();
    let upstream1 = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Chunked {
            chunks: vec![Bytes::from_static(b"part1-"), Bytes::from_static(b"part2")],
            gate: gate1.clone(),
        },
        ..Default::default()
    })
    .await
    .expect("start upstream1");

    let proxy1 = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream1.addr()),
    ))
    .await
    .expect("start proxy1");
    let addr1 = proxy1.addr();

    let mut client1 = TcpStream::connect(addr1).await.expect("connect1");
    client1
        .write_all(
            b"GET /drain-ok HTTP/1.1\r\nHost: drain.ossyra.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write1");

    // Wait until chunk 1 arrives so the request is actively in-flight.
    let mut buf1 = Vec::new();
    let mut tmp = [0u8; 256];
    while !buf1.windows(6).any(|w| w == b"part1-") {
        let n = tokio::time::timeout(READ_TIMEOUT, client1.read(&mut tmp))
            .await
            .expect("chunk1 timeout")
            .expect("chunk1 read");
        assert!(n > 0);
        buf1.extend_from_slice(&tmp[..n]);
    }

    let shutdown_task =
        tokio::spawn(async move { proxy1.shutdown_graceful(Duration::from_secs(2)).await });

    // Release chunk 2 shortly after initiating graceful shutdown.
    gate1.release();
    tokio::time::timeout(READ_TIMEOUT, client1.read_to_end(&mut buf1))
        .await
        .expect("client1 finish timeout")
        .expect("client1 finish");
    assert!(String::from_utf8_lossy(&buf1).contains("HTTP/1.1 200 OK"));
    assert!(buf1.windows(5).any(|w| w == b"part2"));

    let outcome1 = shutdown_task.await.expect("shutdown join");
    assert_eq!(outcome1, ShutdownOutcome::DrainedCleanly);
    upstream1.shutdown().await;

    // Test 2: In-flight request held past drain deadline -> DrainDeadlineExceeded promptly.
    let gate2 = AsyncGate::new();
    let upstream2 = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Chunked {
            chunks: vec![Bytes::from_static(b"held-"), Bytes::from_static(b"never")],
            gate: gate2.clone(),
        },
        ..Default::default()
    })
    .await
    .expect("start upstream2");

    let proxy2 = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream2.addr()),
    ))
    .await
    .expect("start proxy2");

    let mut client2 = TcpStream::connect(proxy2.addr()).await.expect("connect2");
    client2
        .write_all(
            b"GET /drain-timeout HTTP/1.1\r\nHost: drain.ossyra.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write2");

    let mut buf2 = Vec::new();
    while !buf2.windows(5).any(|w| w == b"held-") {
        let n = tokio::time::timeout(READ_TIMEOUT, client2.read(&mut tmp))
            .await
            .expect("held chunk1 timeout")
            .expect("held chunk1 read");
        assert!(n > 0);
        buf2.extend_from_slice(&tmp[..n]);
    }

    let start = tokio::time::Instant::now();
    let outcome2 = proxy2.shutdown_graceful(Duration::from_millis(120)).await;
    assert_eq!(outcome2, ShutdownOutcome::DrainDeadlineExceeded);
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "shutdown deadline must trigger promptly"
    );

    gate2.release();
    upstream2.shutdown().await;
}

#[tokio::test]
async fn s4_connect_timeout_maps_to_504() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use ossyra_net_spike::{BoxBody, DnsResolver, SsrfPolicy, TransportError, UpstreamTransport};

    // 1. Real `HyperUpstreamTransport` connector timeout (stalled DNS/connect past timeout) -> 504.
    struct StallingDnsResolver;
    impl DnsResolver for StallingDnsResolver {
        fn resolve(
            &self,
            _host: &str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, std::io::Error>> + Send + '_>>
        {
            Box::pin(async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
            })
        }
    }

    let pki = TestTlsPki::shared();
    let client_tls = pki
        .client_config(&[b"h2", b"http/1.1"])
        .expect("client tls cfg");
    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::HttpsDnsPinned {
            host: "slow-connect.internal".to_owned(),
            port: 443,
            tls_server_name: "svc.ossyra.test".to_owned(),
            client_config: client_tls,
            resolver: Arc::new(StallingDnsResolver),
            ssrf_policy: Arc::new(SsrfPolicy::default()),
        },
    );
    cfg.connect_timeout = Duration::from_millis(80);
    // Keep TLS handshake timeout much larger so this genuinely proves `connect_timeout` fires.
    cfg.upstream_tls_handshake_timeout = Duration::from_secs(5);
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    let req = b"GET /connect-to HTTP/1.1\r\nHost: to.ossyra.test\r\nConnection: close\r\n\r\n";
    let resp = RawHttpClient::send_tcp(proxy.addr(), req, READ_TIMEOUT)
        .await
        .expect("connect timeout exchange");
    assert_eq!(resp.status_code, Some(504));
    assert!(resp.body.is_empty());
    proxy.shutdown().await;

    // 2. Explicit `TransportError::Timeout("upstream connect timeout")` -> 504 mapping.
    struct ConnectTimeoutTransport;
    impl UpstreamTransport for ConnectTimeoutTransport {
        fn send(
            &self,
            _req: http::Request<BoxBody>,
        ) -> Pin<
            Box<dyn Future<Output = Result<http::Response<BoxBody>, TransportError>> + Send + '_>,
        > {
            Box::pin(async { Err(TransportError::Timeout("upstream connect timeout")) })
        }
    }

    let proxy2 = SpikeProxy::start_with_transport(
        ProxyConfig::new(
            ListenerMode::PlaintextHttp1,
            UpstreamTarget::Http1(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)),
        ),
        Arc::new(ConnectTimeoutTransport),
    )
    .await
    .expect("start proxy2");

    let resp2 = RawHttpClient::send_tcp(proxy2.addr(), req, READ_TIMEOUT)
        .await
        .expect("connect timeout transport exchange");
    assert_eq!(resp2.status_code, Some(504));
    assert!(resp2.body.is_empty());
    proxy2.shutdown().await;
}

#[tokio::test]
async fn s4_slow_post_stalled_client_body_fails_closed_on_body_idle_timeout() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    );
    cfg.body_idle_timeout = Duration::from_millis(120);
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    // Send POST declaring 100 bytes but only write 5 bytes and stall.
    let mut client = TcpStream::connect(proxy.addr()).await.expect("connect");
    client
        .write_all(
            b"POST /slow-post HTTP/1.1\r\nHost: slow.ossyra.test\r\nContent-Length: 100\r\n\r\nhello",
        )
        .await
        .expect("write partial post");

    let mut out = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut out)).await;
    assert!(
        res.is_ok(),
        "stalled Slow-POST upload must fail closed promptly via body_idle_timeout"
    );
    let text = String::from_utf8_lossy(&out);
    assert!(
        !text.contains("HTTP/1.1 200"),
        "stalled Slow-POST must never succeed with 200 OK, got: {text:?}"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}
