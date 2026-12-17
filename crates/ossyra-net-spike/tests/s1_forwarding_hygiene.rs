//! ADR-0001 Spike S1 contract tests: HTTP/1.1 & HTTP/2 forwarding and RFC hygiene.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2 as h2_client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ossyra_net_spike::{HeaderLimits, ListenerMode, ProxyConfig, SpikeProxy, UpstreamTarget};
use ossyra_test_harness::{
    Protocol, RawHttpClient, StreamMode, TestTlsPki, TestUpstream, TestUpstreamConfig,
};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const READ_TIMEOUT: Duration = Duration::from_secs(2);

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

async fn send_h2_tls_request(
    addr: SocketAddr,
    sni: &str,
    req: Request<Full<Bytes>>,
) -> (StatusCode, http::HeaderMap, Bytes, Option<http::HeaderMap>) {
    let pki = TestTlsPki::shared();
    let client_cfg = pki
        .client_config(&[b"h2"])
        .expect("valid client tls config");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let server_name = ServerName::try_from(sni.to_owned()).expect("valid sni");
    let tls = TlsConnector::from(client_cfg)
        .connect(server_name, tcp)
        .await
        .expect("tls handshake");
    assert_eq!(
        tls.get_ref().1.alpn_protocol(),
        Some(&b"h2"[..]),
        "ALPN must negotiate h2"
    );

    let io = TokioIo::new(tls);
    let (mut sender, conn) = h2_client::handshake(TokioExecutor::new(), io)
        .await
        .expect("h2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.expect("h2 send_request");
    let status = resp.status();
    let headers = resp.headers().clone();
    let collected = resp.into_body().collect().await.expect("collect h2 body");
    let trailers = collected.trailers().cloned();
    let body = collected.to_bytes();

    drop(sender);
    let _ = conn_task.await;
    (status, headers, body, trailers)
}

#[tokio::test]
async fn s1_h1_to_h1_forwarding_preserves_status_headers_and_body_sha256() {
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Echo,
        response_status: StatusCode::CREATED,
        response_headers: vec![(
            HeaderName::from_static("x-upstream-id"),
            HeaderValue::from_static("u1-h1"),
        )],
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

    let payload = b"ossyra-s1-h1-to-h1-body-payload";
    let raw_req = format!(
        "POST /v1/echo?x=1 HTTP/1.1\r\n\
         Host: app.ossyra.test\r\n\
         X-Client-Trace: trace-123\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    let mut wire = raw_req.into_bytes();
    wire.extend_from_slice(payload);

    let resp = RawHttpClient::send_tcp(proxy.addr(), &wire, READ_TIMEOUT)
        .await
        .expect("raw client exchange");

    assert_eq!(resp.status_code, Some(201));
    assert_eq!(resp.header_values("x-upstream-id"), vec!["u1-h1"]);
    assert_eq!(sha256_bytes(&resp.body), sha256_bytes(payload));

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].method, Method::POST);
    assert_eq!(captured[0].uri, "/v1/echo?x=1");
    assert_eq!(captured[0].body_sha256, sha256_bytes(payload));
    assert_eq!(
        captured[0].header_values("x-client-trace"),
        vec!["trace-123"]
    );
    assert_eq!(captured[0].header_values("x-forwarded-proto"), vec!["http"]);
    assert_eq!(
        captured[0].header_values("x-forwarded-host"),
        vec!["app.ossyra.test"]
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_h2_tls_to_h1_forwarding_preserves_status_headers_and_body_sha256() {
    let pki = TestTlsPki::shared();
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Echo,
        response_status: StatusCode::ACCEPTED,
        response_headers: vec![(
            HeaderName::from_static("x-backend-mode"),
            HeaderValue::from_static("h1"),
        )],
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let tls_cfg = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("server tls config");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(tls_cfg))),
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let payload = Bytes::from_static(b"ossyra-s1-h2-to-h1-payload");
    let req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::PUT)
        .uri("https://localhost/items/42")
        .header("x-request-tag", "h2-to-h1")
        .body(Full::new(payload.clone()))
        .expect("valid h2 request");

    let (status, headers, body, _trailers) =
        send_h2_tls_request(proxy.addr(), "localhost", req).await;

    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        headers.get("x-backend-mode").and_then(|v| v.to_str().ok()),
        Some("h1")
    );
    assert_eq!(sha256_bytes(&body), sha256_bytes(&payload));

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].version, Version::HTTP_11);
    assert_eq!(captured[0].body_sha256, sha256_bytes(&payload));
    assert_eq!(
        captured[0].header_values("x-forwarded-proto"),
        vec!["https"]
    );
    assert_eq!(
        captured[0].header_values("x-forwarded-host"),
        vec!["localhost"]
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_h2_tls_to_h2_tls_forwarding_preserves_status_headers_trailers_and_body_sha256() {
    let pki = TestTlsPki::shared();
    let upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2"])
        .expect("upstream h2 tls config");
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(upstream_tls),
        stream_mode: StreamMode::Echo,
        response_status: StatusCode::OK,
        response_headers: vec![(
            HeaderName::from_static("x-backend-mode"),
            HeaderValue::from_static("h2"),
        )],
        response_trailers: vec![(
            HeaderName::from_static("x-checksum-trailer"),
            HeaderValue::from_static("verified-h2"),
        )],
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let proxy_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("proxy tls config");
    let upstream_client_tls = pki
        .client_config(&[b"h2"])
        .expect("upstream client tls config");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(proxy_tls))),
        UpstreamTarget::HttpsAlpn {
            addr: upstream.addr(),
            server_name: "localhost".to_owned(),
            client_config: upstream_client_tls,
        },
    ))
    .await
    .expect("start proxy");

    let payload = Bytes::from_static(b"ossyra-s1-h2-to-h2-body-with-trailers");
    let req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri("https://localhost/h2/trailers")
        .header("x-end-to-end", "h2-ok")
        .body(Full::new(payload.clone()))
        .expect("valid h2 request");

    let (status, headers, body, trailers) =
        send_h2_tls_request(proxy.addr(), "localhost", req).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("x-backend-mode").and_then(|v| v.to_str().ok()),
        Some("h2")
    );
    assert_eq!(sha256_bytes(&body), sha256_bytes(&payload));
    let trailers = trailers.expect("H2->H2 response must preserve trailers");
    assert_eq!(
        trailers
            .get("x-checksum-trailer")
            .and_then(|v| v.to_str().ok()),
        Some("verified-h2")
    );

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].version, Version::HTTP_2);
    assert_eq!(captured[0].body_sha256, sha256_bytes(&payload));

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_plaintext_listener_rejects_h2c_prior_knowledge_zero_upstream() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let h2c_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let resp = RawHttpClient::send_tcp(proxy.addr(), h2c_preface, READ_TIMEOUT)
        .await
        .expect("raw h2c exchange");

    assert!(
        resp.status_code == Some(400) || resp.status_code == Some(405) || resp.raw.is_empty(),
        "plaintext listener must reject h2c preface, got status={:?} raw={:?}",
        resp.status_code,
        String::from_utf8_lossy(&resp.raw)
    );
    assert!(
        resp.closed_by_peer,
        "connection must close on h2c rejection"
    );
    assert!(
        upstream.captured_requests().is_empty(),
        "0 requests must reach upstream"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_rejects_smuggling_and_malformed_h1_payloads_with_zero_upstream_requests() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let cases: &[(&str, &[u8], u16)] = &[
        (
            "conflicting CL + TE",
            b"POST /smuggle HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            "duplicate identical CL",
            b"POST /smuggle HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
            400,
        ),
        (
            "duplicate differing CL",
            b"POST /smuggle HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            400,
        ),
        (
            "obfuscated TE xchunked",
            b"POST /smuggle HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            "obfuscated TE duplicate chunked",
            b"POST /smuggle HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, chunked\r\n\r\n0\r\n\r\n",
            400,
        ),
        (
            "obs-fold header continuation",
            b"GET /fold HTTP/1.1\r\nHost: a.test\r\nX-Fold: a\r\n b\r\n\r\n",
            400,
        ),
        (
            "bare LF line ending",
            b"GET /bare-lf HTTP/1.1\nHost: a.test\n\n",
            400,
        ),
        (
            "missing Host header",
            b"GET /no-host HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
            400,
        ),
        (
            "duplicate Host header",
            b"GET /dup-host HTTP/1.1\r\nHost: a.test\r\nHost: b.test\r\n\r\n",
            400,
        ),
        (
            "absolute-form HTTP/1.1 URI",
            b"GET http://a.test/abs HTTP/1.1\r\nHost: a.test\r\n\r\n",
            400,
        ),
        (
            "unsolicited CONNECT method",
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            405,
        ),
        (
            "unsolicited Upgrade header",
            b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            400,
        ),
    ];

    for (label, payload, expected_status) in cases {
        let resp = RawHttpClient::send_tcp(proxy.addr(), payload, READ_TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));
        assert_eq!(
            resp.status_code,
            Some(*expected_status),
            "case '{label}' expected {expected_status}, got {:?} (raw: {:?})",
            resp.status_code,
            String::from_utf8_lossy(&resp.raw)
        );
        assert!(
            resp.closed_by_peer,
            "case '{label}' must close HTTP/1.1 connection on rejection"
        );
    }

    assert!(
        upstream.captured_requests().is_empty(),
        "0 smuggling/malformed requests must reach upstream"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_rejects_h2_authority_host_mismatch_zero_upstream() {
    let pki = TestTlsPki::shared();
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("proxy tls config");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(proxy_tls))),
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://localhost/mismatch")
        .header("host", "evil.ossyra.test")
        .body(Full::new(Bytes::new()))
        .expect("valid h2 request");

    let (status, _headers, _body, _trailers) =
        send_h2_tls_request(proxy.addr(), "localhost", req).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        upstream.captured_requests().is_empty(),
        "H2 :authority != Host must not reach upstream"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_rejects_oversized_headers_with_431_zero_upstream() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    );
    cfg.header_limits = HeaderLimits {
        max_header_count: 8,
        max_single_header_bytes: 128,
        max_total_header_bytes: 512,
    };
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    let big_value = "a".repeat(256);
    let payload = format!("GET /oversized HTTP/1.1\r\nHost: a.test\r\nX-Big: {big_value}\r\n\r\n");
    let resp = RawHttpClient::send_tcp(proxy.addr(), payload.as_bytes(), READ_TIMEOUT)
        .await
        .expect("raw oversized exchange");

    assert_eq!(resp.status_code, Some(431));
    assert!(resp.closed_by_peer, "431 must close H1 connection");
    assert!(
        upstream.captured_requests().is_empty(),
        "oversized header request must not reach upstream"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_strips_hop_by_hop_both_directions_and_protects_forwarding_headers() {
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Echo,
        response_status: StatusCode::OK,
        response_headers: vec![
            (
                HeaderName::from_static("connection"),
                HeaderValue::from_static("keep-alive, x-upstream-secret-hop"),
            ),
            (
                HeaderName::from_static("keep-alive"),
                HeaderValue::from_static("timeout=30"),
            ),
            (
                HeaderName::from_static("x-upstream-secret-hop"),
                HeaderValue::from_static("must-be-stripped"),
            ),
            (
                HeaderName::from_static("proxy-authenticate"),
                HeaderValue::from_static("Basic realm=\"internal\""),
            ),
            (
                HeaderName::from_static("x-upstream-e2e"),
                HeaderValue::from_static("preserved"),
            ),
        ],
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

    let raw_req = concat!(
        "GET /hygiene HTTP/1.1\r\n",
        "Host: safe.ossyra.test\r\n",
        "Connection: keep-alive, x-client-hop, x-forwarded-for, x-forwarded-proto, x-forwarded-host, authorization\r\n",
        "Keep-Alive: timeout=5\r\n",
        "X-Client-Hop: remove-me\r\n",
        "Proxy-Authorization: Basic secret\r\n",
        "TE: trailers\r\n",
        "Authorization: Bearer token-xyz\r\n",
        "X-End-To-End: client-keep\r\n",
        "\r\n"
    );

    let resp = RawHttpClient::send_tcp(proxy.addr(), raw_req.as_bytes(), READ_TIMEOUT)
        .await
        .expect("raw hygiene exchange");

    assert_eq!(resp.status_code, Some(200));
    assert_eq!(resp.header_values("x-upstream-e2e"), vec!["preserved"]);
    assert!(resp.header_values("keep-alive").is_empty());
    assert!(resp.header_values("x-upstream-secret-hop").is_empty());
    assert!(resp.header_values("proxy-authenticate").is_empty());

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    let req = &captured[0];
    assert!(req.header_values("x-client-hop").is_empty());
    assert!(req.header_values("keep-alive").is_empty());
    assert!(req.header_values("proxy-authorization").is_empty());
    assert!(req.header_values("te").is_empty());
    assert_eq!(req.header_values("authorization"), vec!["Bearer token-xyz"]);
    assert_eq!(req.header_values("x-end-to-end"), vec!["client-keep"]);
    assert_eq!(req.header_values("x-forwarded-proto"), vec!["http"]);
    assert_eq!(
        req.header_values("x-forwarded-host"),
        vec!["safe.ossyra.test"]
    );
    assert!(!req.header_values("x-forwarded-for").is_empty());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_keep_alive_and_chunked_succeed_and_smuggled_second_request_is_rejected() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    // (a) Two valid keep-alive requests including a chunked request body on one TCP connection.
    let valid_two = concat!(
        "POST /one HTTP/1.1\r\nHost: ka.ossyra.test\r\nContent-Length: 3\r\n\r\nabc",
        "POST /two HTTP/1.1\r\nHost: ka.ossyra.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    );
    let mut stream = TcpStream::connect(proxy.addr()).await.expect("connect");
    stream.write_all(valid_two.as_bytes()).await.expect("write");
    let mut raw = Vec::new();
    tokio::time::timeout(READ_TIMEOUT, stream.read_to_end(&mut raw))
        .await
        .expect("timeout")
        .expect("read");
    let text = String::from_utf8_lossy(&raw);
    assert_eq!(
        text.matches("HTTP/1.1 200 OK").count(),
        2,
        "expected two 200 OK responses over keep-alive, got: {text:?}"
    );
    assert_eq!(upstream.captured_requests().len(), 2);

    // (b) Valid Request #1 followed by smuggled Request #2 on same keep-alive connection.
    let smuggled_req2_cases: &[(&str, &[u8])] = &[
        (
            "req2 CL+TE",
            b"POST /smug HTTP/1.1\r\nHost: ka.ossyra.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "req2 duplicate identical CL",
            b"POST /smug HTTP/1.1\r\nHost: ka.ossyra.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
        ),
        (
            "req2 bare LF",
            b"GET /smug HTTP/1.1\r\nHost: ka.ossyra.test\n\n",
        ),
    ];

    let mut expected_upstream_count = 2usize;
    for (label, req2_wire) in smuggled_req2_cases {
        let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
        s.write_all(b"GET /ok HTTP/1.1\r\nHost: ka.ossyra.test\r\n\r\n")
            .await
            .expect("write req1");
        let mut resp1 = Vec::new();
        let mut tmp = [0u8; 256];
        loop {
            if resp1.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            let n1 = tokio::time::timeout(READ_TIMEOUT, s.read(&mut tmp))
                .await
                .expect("req1 timeout")
                .expect("req1 read");
            assert!(n1 > 0, "unexpected EOF reading Request #1 response");
            resp1.extend_from_slice(&tmp[..n1]);
        }
        assert!(
            String::from_utf8_lossy(&resp1).contains("HTTP/1.1 200 OK"),
            "case '{label}' expected 200 OK on Request #1"
        );

        s.write_all(req2_wire).await.expect("write req2");
        let mut out = Vec::new();
        tokio::time::timeout(READ_TIMEOUT, s.read_to_end(&mut out))
            .await
            .unwrap_or_else(|_| panic!("case '{label}' hung instead of closing"))
            .expect("read");
        let out_str = String::from_utf8_lossy(&out);
        assert!(
            out_str.contains("HTTP/1.1 400"),
            "case '{label}' expected 400 on Request #2, got: {out_str:?}"
        );
        expected_upstream_count += 1;
        assert_eq!(
            upstream.captured_requests().len(),
            expected_upstream_count,
            "case '{label}' must not forward Request #2 upstream"
        );
    }

    // (c) Pipelined valid Request #1 + smuggled Request #2 in one TCP write is also rejected.
    let mut pipe = TcpStream::connect(proxy.addr()).await.expect("connect");
    pipe.write_all(
        b"GET /ok-pipe HTTP/1.1\r\nHost: ka.ossyra.test\r\n\r\n\
          POST /smug-pipe HTTP/1.1\r\nHost: ka.ossyra.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    )
    .await
    .expect("write pipelined");
    let mut pipe_out = Vec::new();
    tokio::time::timeout(READ_TIMEOUT, pipe.read_to_end(&mut pipe_out))
        .await
        .expect("pipelined timeout")
        .expect("pipelined read");
    assert!(
        String::from_utf8_lossy(&pipe_out).contains("HTTP/1.1 400"),
        "pipelined smuggled Request #2 must return 400, got: {:?}",
        String::from_utf8_lossy(&pipe_out)
    );
    assert!(
        upstream
            .captured_requests()
            .iter()
            .all(|r| r.uri != "/smug-pipe"),
        "pipelined smuggled Request #2 must never reach upstream"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_rejects_leading_crlf_smuggled_request_one_zero_upstream() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let payload = b"\r\n\r\nGET / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
    let resp = RawHttpClient::send_tcp(proxy.addr(), payload, READ_TIMEOUT)
        .await
        .expect("raw exchange");
    assert_eq!(resp.status_code, Some(400));
    assert!(resp.closed_by_peer);
    assert!(upstream.captured_requests().is_empty());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_tls_alpn_h2_rejects_raw_http1_bytes_zero_upstream() {
    let pki = TestTlsPki::shared();
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("proxy tls config");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(proxy_tls))),
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let h2_client_cfg = pki.client_config(&[b"h2"]).expect("client tls config");
    let raw_h1 = b"GET /smug-over-h2 HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let resp = RawHttpClient::send_tls(
        proxy.addr(),
        "localhost",
        h2_client_cfg,
        raw_h1,
        READ_TIMEOUT,
    )
    .await
    .expect("raw tls exchange");

    assert!(
        resp.status_code != Some(200),
        "ALPN h2 must NOT fall back to HTTP/1.1, got: {:?}",
        String::from_utf8_lossy(&resp.raw)
    );
    assert!(
        resp.closed_by_peer,
        "ALPN h2 must close on invalid H2 preface"
    );
    assert!(
        upstream.captured_requests().is_empty(),
        "0 requests must reach upstream when ALPN h2 receives HTTP/1.1 bytes"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_rejects_bare_lf_line2_fast_lone_cr_nul_invalid_tchar_and_padded_431() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    );
    cfg.header_limits = HeaderLimits {
        max_header_count: 8,
        max_single_header_bytes: 64,
        max_total_header_bytes: 256,
    };
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    let padded_hdr = format!(
        "GET /pad HTTP/1.1\r\nHost: a.test\r\nX-Pad: {}v\r\n\r\n",
        " ".repeat(80)
    );
    let cases: Vec<(&str, Vec<u8>, u16)> = vec![
        (
            "bare LF on line 2",
            b"GET / HTTP/1.1\r\nHost: a.test\n\n".to_vec(),
            400,
        ),
        (
            "lone CR",
            b"GET / HTTP/1.1\r\nHost: a.test\rX-Bad: 1\r\n\r\n".to_vec(),
            400,
        ),
        (
            "NUL byte",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Nul: a\0b\r\n\r\n".to_vec(),
            400,
        ),
        (
            "invalid tchar name",
            b"GET / HTTP/1.1\r\nHost: a.test\r\nBad(Name): 1\r\n\r\n".to_vec(),
            400,
        ),
        (
            "whitespace-padded oversized header",
            padded_hdr.into_bytes(),
            431,
        ),
        (
            "asterisk-form on GET",
            b"GET * HTTP/1.1\r\nHost: a.test\r\n\r\n".to_vec(),
            400,
        ),
        (
            "HTTP/1.0 Transfer-Encoding",
            b"POST /old HTTP/1.0\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_vec(),
            400,
        ),
    ];

    for (label, payload, expected) in cases {
        let resp = RawHttpClient::send_tcp(proxy.addr(), &payload, Duration::from_millis(500))
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));
        assert_eq!(
            resp.status_code,
            Some(expected),
            "case '{label}' expected {expected}, got {:?} (raw: {:?})",
            resp.status_code,
            String::from_utf8_lossy(&resp.raw)
        );
        assert!(resp.closed_by_peer, "case '{label}' must close connection");
    }

    assert!(upstream.captured_requests().is_empty());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_strips_untrusted_forwarded_headers_zero_trust() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let raw_req = concat!(
        "GET /zt HTTP/1.1\r\n",
        "Host: zt.ossyra.test\r\n",
        "X-Forwarded-For: 1.2.3.4\r\n",
        "Forwarded: for=1.2.3.4\r\n",
        "X-Real-IP: 1.2.3.4\r\n",
        "Connection: close\r\n\r\n"
    );
    let resp = RawHttpClient::send_tcp(proxy.addr(), raw_req.as_bytes(), READ_TIMEOUT)
        .await
        .expect("raw exchange");
    assert_eq!(resp.status_code, Some(200));

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].header_values("x-forwarded-for"),
        vec!["127.0.0.1"]
    );
    assert!(captured[0].header_values("forwarded").is_empty());
    assert!(captured[0].header_values("x-real-ip").is_empty());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_h2_tls_to_h2_tls_uses_pinned_socket_addr_with_wildcard_san_offline() {
    let pki = TestTlsPki::shared();
    let upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2"])
        .expect("upstream h2 tls config");
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(upstream_tls),
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let proxy_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("proxy tls config");
    let upstream_client_tls = pki
        .client_config(&[b"h2"])
        .expect("upstream client tls config");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(proxy_tls))),
        UpstreamTarget::HttpsAlpn {
            addr: upstream.addr(),
            // Wildcard SAN (*.ossyra.test) — NOT resolvable in OS DNS!
            server_name: "backend.ossyra.test".to_owned(),
            client_config: upstream_client_tls,
        },
    ))
    .await
    .expect("start proxy");

    let payload = Bytes::from_static(b"pinned-socket-addr-wildcard-san");
    let req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::POST)
        .uri("https://backend.ossyra.test/pinned")
        .body(Full::new(payload.clone()))
        .expect("valid h2 request");

    let (status, _headers, body, _trailers) =
        send_h2_tls_request(proxy.addr(), "backend.ossyra.test", req).await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(sha256_bytes(&body), sha256_bytes(&payload));
    assert_eq!(upstream.captured_requests().len(), 1);

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_h1_post_multiline_and_binary_body_in_same_segment_succeeds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let binary_multiline: &[u8] = b"line1\nline2\r\x00\x01\x7fend\n";
    let expected_sha = sha256_bytes(binary_multiline);

    // 1. Standalone Content-Length POST in a single TCP write.
    let mut cl_wire = format!(
        "POST /bin-cl HTTP/1.1\r\nHost: bin.ossyra.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        binary_multiline.len()
    )
    .into_bytes();
    cl_wire.extend_from_slice(binary_multiline);
    let cl_resp = RawHttpClient::send_tcp(proxy.addr(), &cl_wire, READ_TIMEOUT)
        .await
        .expect("cl post");
    assert_eq!(cl_resp.status_code, Some(200));
    assert_eq!(sha256_bytes(&cl_resp.body), expected_sha);

    // 2. Standalone Transfer-Encoding: chunked POST in a single TCP write.
    let mut chunk_wire = b"POST /bin-chunk HTTP/1.1\r\nHost: bin.ossyra.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
    chunk_wire.extend_from_slice(format!("{:x}\r\n", binary_multiline.len()).as_bytes());
    chunk_wire.extend_from_slice(binary_multiline);
    chunk_wire.extend_from_slice(b"\r\n0\r\n\r\n");
    let chunk_resp = RawHttpClient::send_tcp(proxy.addr(), &chunk_wire, READ_TIMEOUT)
        .await
        .expect("chunked post");
    assert_eq!(chunk_resp.status_code, Some(200));
    assert_eq!(sha256_bytes(&chunk_resp.body), expected_sha);

    // 3. Pipelined Request #1 + Request #2 (binary/multiline POST) in a single TCP write.
    let mut pipe_wire = b"GET /first HTTP/1.1\r\nHost: bin.ossyra.test\r\n\r\n".to_vec();
    pipe_wire.extend_from_slice(
        format!(
            "POST /pipe-bin HTTP/1.1\r\nHost: bin.ossyra.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            binary_multiline.len()
        )
        .as_bytes(),
    );
    pipe_wire.extend_from_slice(binary_multiline);

    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    s.write_all(&pipe_wire).await.expect("write pipelined");
    let mut out = Vec::new();
    tokio::time::timeout(READ_TIMEOUT, s.read_to_end(&mut out))
        .await
        .expect("timeout")
        .expect("read");
    let out_str = String::from_utf8_lossy(&out);
    assert_eq!(
        out_str.matches("HTTP/1.1 200 OK").count(),
        2,
        "expected two 200 OK responses for pipelined binary POST, got: {out_str:?}"
    );

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 4);
    assert_eq!(captured[0].body_sha256, expected_sha);
    assert_eq!(captured[1].body_sha256, expected_sha);
    assert_eq!(captured[3].body_sha256, expected_sha);

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_rejects_malformed_chunk_extensions_and_forbidden_or_bare_lf_trailers() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    // (a) Chunk extensions containing bare LF or NUL -> 400, 0 upstream hits.
    let bad_ext_cases: &[(&str, &[u8])] = &[
        (
            "chunk ext with bare LF",
            b"POST /ext-lf HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\nfoo\r\nhello\r\n0\r\n\r\n",
        ),
        (
            "chunk ext with NUL",
            b"POST /ext-nul HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\0foo\r\nhello\r\n0\r\n\r\n",
        ),
        (
            "chunk ext with lone CR",
            b"POST /ext-cr HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5;ext\rfoo\r\nhello\r\n0\r\n\r\n",
        ),
    ];

    for (label, wire) in bad_ext_cases {
        let resp = RawHttpClient::send_tcp(proxy.addr(), wire, Duration::from_millis(500))
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));
        assert_eq!(
            resp.status_code,
            Some(400),
            "case '{label}' expected 400, got {:?} (raw: {:?})",
            resp.status_code,
            String::from_utf8_lossy(&resp.raw)
        );
        assert!(resp.closed_by_peer, "case '{label}' must close connection");
    }

    // (b) Bare-LF trailer pipelined with Request #2 -> 400 + close, 0 smuggled upstream hits.
    let bare_lf_trailer = b"POST /tr-lf HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-T: a\n\nGET /smug HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let resp = RawHttpClient::send_tcp(proxy.addr(), bare_lf_trailer, Duration::from_millis(500))
        .await
        .expect("bare lf trailer exchange");
    assert_eq!(
        resp.status_code,
        Some(400),
        "bare-LF trailer must return 400, got: {:?}",
        String::from_utf8_lossy(&resp.raw)
    );
    assert!(resp.closed_by_peer);

    // (c) Forbidden trailer names (`X-Forwarded-For`, `Content-Length`) -> 400 + close.
    for (label, wire) in [
        (
            "trailer X-Forwarded-For",
            &b"POST /tr-xff HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n"[..],
        ),
        (
            "trailer Content-Length",
            &b"POST /tr-cl HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 5\r\n\r\n"[..],
        ),
    ] {
        let r = RawHttpClient::send_tcp(proxy.addr(), wire, Duration::from_millis(500))
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));
        assert_eq!(
            r.status_code,
            Some(400),
            "case '{label}' expected 400, got {:?} (raw: {:?})",
            r.status_code,
            String::from_utf8_lossy(&r.raw)
        );
        assert!(r.closed_by_peer, "case '{label}' must close connection");
    }

    assert!(
        upstream
            .captured_requests()
            .iter()
            .all(|r| r.uri != "/smug"),
        "smuggled Request #2 after bare-LF trailer must never reach upstream"
    );

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_idle_0_byte_h1_connection_times_out_with_408() {
    use tokio::io::AsyncReadExt;

    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let mut cfg = ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    );
    cfg.h1_head_read_timeout = Duration::from_millis(100);
    let proxy = SpikeProxy::start(cfg).await.expect("start proxy");

    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_millis(800), s.read_to_end(&mut out))
        .await
        .expect("0-byte idle connection must time out instead of hanging")
        .expect("read");

    let out_str = String::from_utf8_lossy(&out);
    assert!(
        out_str.contains("HTTP/1.1 408"),
        "expected 408 Request Timeout on 0-byte idle connection, got: {out_str:?}"
    );
    assert!(upstream.captured_requests().is_empty());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s1_valid_non_empty_h1_chunked_trailer_followed_by_keep_alive_request_succeeds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let wire = concat!(
        "POST /chunk-trailer HTTP/1.1\r\nHost: ka.ossyra.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        "4\r\ndata\r\n0\r\nX-Digest: ok\r\n\r\n",
        "GET /after-trailer HTTP/1.1\r\nHost: ka.ossyra.test\r\nConnection: close\r\n\r\n",
    );
    let mut s = TcpStream::connect(proxy.addr()).await.expect("connect");
    s.write_all(wire.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    tokio::time::timeout(READ_TIMEOUT, s.read_to_end(&mut out))
        .await
        .expect("timeout")
        .expect("read");
    let text = String::from_utf8_lossy(&out);
    assert_eq!(
        text.matches("HTTP/1.1 200 OK").count(),
        2,
        "valid non-empty chunked trailer + keep-alive Req #2 must succeed, got: {text:?}"
    );
    assert_eq!(upstream.captured_requests().len(), 2);

    proxy.shutdown().await;
    upstream.shutdown().await;
}
