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
