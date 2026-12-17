//! ADR-0001 Spike S2 contract tests: TLS termination, SNI-vs-Host 421, live ArcSwap cert rotation,
//! and fail-closed HTTPS upstream certificate verification.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2 as h2_client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ossyra_net_spike::{
    ListenerMode, ProxyConfig, SpikeProxy, TlsCertStore, UpstreamTarget, rotate_server_config,
};
use ossyra_test_harness::{
    Protocol, RawHttpClient, StreamMode, TestTlsPki, TestUpstream, TestUpstreamConfig,
};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const READ_TIMEOUT: Duration = Duration::from_secs(2);

async fn send_h2_tls_request(
    addr: SocketAddr,
    sni: &str,
    req: Request<Full<Bytes>>,
) -> (StatusCode, Bytes) {
    let pki = TestTlsPki::shared();
    let client_cfg = pki.client_config(&[b"h2"]).expect("client tls config");
    let tcp = TcpStream::connect(addr).await.expect("tcp connect");
    let server_name = ServerName::try_from(sni.to_owned()).expect("valid sni");
    let tls = TlsConnector::from(client_cfg)
        .connect(server_name, tcp)
        .await
        .expect("tls handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let io = TokioIo::new(tls);
    let (mut sender, conn) = h2_client::handshake(TokioExecutor::new(), io)
        .await
        .expect("h2 handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let resp = sender.send_request(req).await.expect("h2 send");
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    drop(sender);
    let _ = conn_task.await;
    (status, body)
}

#[tokio::test]
async fn s2_sni_host_mismatch_returns_421_on_h1_and_h2_with_zero_upstream() {
    let pki = TestTlsPki::shared();
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let store = Arc::new(
        TlsCertStore::from_der(pki.leaf_a.chain.clone(), pki.leaf_a.private_key_der())
            .expect("cert store"),
    );
    let server_cfg = store
        .server_config(&[b"h2", b"http/1.1"])
        .expect("server config");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::new(ArcSwap::from(server_cfg))),
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    // 1. HTTP/1.1 over TLS: SNI=localhost, Host=app.ossyra.test -> 421.
    let h1_client_cfg = pki
        .client_config(&[b"http/1.1"])
        .expect("h1 client tls config");
    let h1_mismatch =
        b"GET /mismatched HTTP/1.1\r\nHost: app.ossyra.test\r\nConnection: close\r\n\r\n";
    let resp = RawHttpClient::send_tls(
        proxy.addr(),
        "localhost",
        h1_client_cfg.clone(),
        h1_mismatch,
        READ_TIMEOUT,
    )
    .await
    .expect("h1 tls mismatch");
    assert_eq!(resp.status_code, Some(421));

    // 2. HTTP/1.1 over TLS: SNI=localhost, Host=LOCALHOST.:443 (canonical match) -> 200.
    let h1_match = b"GET /matched HTTP/1.1\r\nHost: LOCALHOST.:443\r\nConnection: close\r\n\r\n";
    let resp_ok = RawHttpClient::send_tls(
        proxy.addr(),
        "localhost",
        h1_client_cfg,
        h1_match,
        READ_TIMEOUT,
    )
    .await
    .expect("h1 tls match");
    assert_eq!(resp_ok.status_code, Some(200));

    // 3. Malformed bracket/port Host headers over TLS -> 400 (or 421), 0 upstream requests.
    for (label, bad_host) in [
        ("bracketed suffix", "[localhost].evil.com"),
        ("bracketed non-numeric port", "[localhost]:abc"),
        ("bracketed hostname", "[localhost]"),
        ("overflow port", "localhost:99999"),
    ] {
        let req =
            format!("GET /bad-host HTTP/1.1\r\nHost: {bad_host}\r\nConnection: close\r\n\r\n");
        let r = RawHttpClient::send_tls(
            proxy.addr(),
            "localhost",
            pki.client_config(&[b"http/1.1"]).expect("h1 client"),
            req.as_bytes(),
            READ_TIMEOUT,
        )
        .await
        .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));
        assert!(
            matches!(r.status_code, Some(400) | Some(421)),
            "case '{label}' ({bad_host}) must return 400 or 421, got {:?}",
            r.status_code
        );
    }

    // 4. HTTP/2 over TLS: SNI=localhost, :authority=other.ossyra.test -> 421.
    let h2_req = Request::builder()
        .version(Version::HTTP_2)
        .method(Method::GET)
        .uri("https://other.ossyra.test/mismatched")
        .body(Full::new(Bytes::new()))
        .expect("valid h2 req");
    let (h2_status, _body) = send_h2_tls_request(proxy.addr(), "localhost", h2_req).await;
    assert_eq!(h2_status, StatusCode::MISDIRECTED_REQUEST);

    // Only the single canonical matching request should have reached upstream.
    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].uri, "/matched");

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s2_live_cert_rotation_preserves_inflight_conn_and_serves_new_cert_immediately() {
    let pki = TestTlsPki::shared();
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::Http1Only,
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let store = Arc::new(
        TlsCertStore::from_der(pki.leaf_a.chain.clone(), pki.leaf_a.private_key_der())
            .expect("cert store A"),
    );
    let server_cfg = store
        .server_config(&[b"h2", b"http/1.1"])
        .expect("server config");
    let listener_cfg = Arc::new(ArcSwap::from(server_cfg));
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::clone(&listener_cfg)),
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    let h1_client_cfg = pki.client_config(&[b"http/1.1"]).expect("client tls cfg");
    let connector = TlsConnector::from(h1_client_cfg);

    // Open connection #1 before rotation and verify leaf A DER.
    let tcp1 = TcpStream::connect(proxy.addr()).await.expect("tcp1");
    let mut tls1 = connector
        .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp1)
        .await
        .expect("tls1");
    let peer_cert_1 = tls1.get_ref().1.peer_certificates().expect("peer certs 1")[0]
        .as_ref()
        .to_vec();
    assert_eq!(peer_cert_1, pki.leaf_a.chain[0].as_ref());

    // Send Request #1 on connection #1.
    tls1.write_all(b"GET /before-rotate HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("write req1");
    let mut buf1 = Vec::new();
    let mut tmp = [0u8; 256];
    while !buf1.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(READ_TIMEOUT, tls1.read(&mut tmp))
            .await
            .expect("read1 timeout")
            .expect("read1");
        assert!(n > 0);
        buf1.extend_from_slice(&tmp[..n]);
    }
    assert!(String::from_utf8_lossy(&buf1).contains("HTTP/1.1 200 OK"));

    // Rotate live certificate from leaf A -> leaf B AND swap ServerConfig (invalidating
    // pre-rotation TLS session tickets) while connection #1 remains open!
    rotate_server_config(
        &listener_cfg,
        &store,
        &[b"h2", b"http/1.1"],
        pki.leaf_b.chain.clone(),
        pki.leaf_b.private_key_der(),
    )
    .expect("rotate to leaf B");

    // Existing open connection #1 MUST complete Request #2 cleanly without interruption.
    tls1.write_all(
        b"GET /after-rotate-same-conn HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await
    .expect("write req2");
    let mut buf2 = Vec::new();
    tokio::time::timeout(READ_TIMEOUT, tls1.read_to_end(&mut buf2))
        .await
        .expect("read2 timeout")
        .expect("read2");
    assert!(String::from_utf8_lossy(&buf2).contains("HTTP/1.1 200 OK"));

    // New TLS handshake reusing the SAME client connector (with default session resumption
    // enabled!) MUST immediately present rotated leaf B DER (session ticket invalidated).
    let tcp2 = TcpStream::connect(proxy.addr()).await.expect("tcp2");
    let tls2 = connector
        .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp2)
        .await
        .expect("tls2");
    let peer_cert_2 = tls2.get_ref().1.peer_certificates().expect("peer certs 2")[0]
        .as_ref()
        .to_vec();
    assert_eq!(peer_cert_2, pki.leaf_b.chain[0].as_ref());
    assert_ne!(peer_cert_1, peer_cert_2);

    assert_eq!(upstream.captured_requests().len(), 2);

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s2_rotate_der_rejects_empty_corrupt_and_mismatched_key_preserving_healthy_cert() {
    let pki = TestTlsPki::shared();
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");
    let store = Arc::new(
        TlsCertStore::from_der(pki.leaf_a.chain.clone(), pki.leaf_a.private_key_der())
            .expect("initial healthy cert"),
    );
    let server_cfg = store
        .server_config(&[b"h2", b"http/1.1"])
        .expect("server config");
    let listener_cfg = Arc::new(ArcSwap::from(server_cfg));
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::TlsAlpn(Arc::clone(&listener_cfg)),
        UpstreamTarget::Http1(upstream.addr()),
    ))
    .await
    .expect("start proxy");

    // (a) Empty certificate chain -> rejected.
    assert!(
        store
            .rotate_der(Vec::new(), pki.leaf_b.private_key_der())
            .is_err(),
        "empty cert chain must be rejected"
    );

    // (b) Corrupted DER bytes -> rejected.
    assert!(
        store
            .rotate_der(
                vec![rustls::pki_types::CertificateDer::from(vec![
                    0xde, 0xad, 0xbe, 0xef
                ])],
                pki.leaf_b.private_key_der(),
            )
            .is_err(),
        "corrupted DER cert must be rejected"
    );

    // (c) Mismatched cert/key (leaf_b cert + leaf_a private key) -> rejected.
    assert!(
        store
            .rotate_der(pki.leaf_b.chain.clone(), pki.leaf_a.private_key_der())
            .is_err(),
        "mismatched cert and private key must be rejected"
    );

    // Subsequent TLS handshakes MUST still succeed with the original healthy leaf_a cert.
    let connector = TlsConnector::from(pki.client_config(&[b"http/1.1"]).expect("client cfg"));
    let tcp = TcpStream::connect(proxy.addr()).await.expect("tcp");
    let tls = connector
        .connect(ServerName::try_from("localhost".to_owned()).unwrap(), tcp)
        .await
        .expect("handshake with preserved healthy cert must succeed");
    let peer_cert = tls.get_ref().1.peer_certificates().expect("peer certs")[0]
        .as_ref()
        .to_vec();
    assert_eq!(peer_cert, pki.leaf_a.chain[0].as_ref());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s2_https_upstream_fails_closed_on_expired_wrong_san_and_untrusted_ca() {
    let pki = TestTlsPki::shared();

    let negative_cases = [
        ("expired cert", &pki.expired),
        ("wrong-SAN cert", &pki.wrong_san),
        ("untrusted-CA cert", &pki.untrusted),
    ];

    for (label, cert_bundle) in negative_cases {
        let upstream_tls = cert_bundle
            .server_config(&[b"h2", b"http/1.1"])
            .expect("upstream tls cfg");
        let upstream = TestUpstream::start(TestUpstreamConfig {
            protocol: Protocol::TlsAlpn(upstream_tls),
            stream_mode: StreamMode::Echo,
            ..Default::default()
        })
        .await
        .expect("start upstream");

        let client_tls = pki
            .client_config(&[b"h2", b"http/1.1"])
            .expect("client tls cfg");
        let proxy = SpikeProxy::start(ProxyConfig::new(
            ListenerMode::PlaintextHttp1,
            UpstreamTarget::HttpsAlpn {
                addr: upstream.addr(),
                server_name: "api.ossyra.test".to_owned(),
                client_config: client_tls,
            },
        ))
        .await
        .expect("start proxy");

        let req = b"GET /check HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n";
        let resp = RawHttpClient::send_tcp(proxy.addr(), req, READ_TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));

        assert_eq!(
            resp.status_code,
            Some(502),
            "case '{label}' must fail closed with 502 Bad Gateway"
        );
        assert!(
            resp.body.is_empty(),
            "case '{label}' must not leak internal TLS errors in response body"
        );
        assert!(
            upstream.captured_requests().is_empty(),
            "case '{label}' must deliver 0 requests to upstream"
        );

        proxy.shutdown().await;
        upstream.shutdown().await;
    }

    // Positive case: valid CA + matching SAN succeeds with 200 OK.
    let valid_upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("valid upstream tls cfg");
    let valid_upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(valid_upstream_tls),
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start valid upstream");
    let client_tls = pki
        .client_config(&[b"h2", b"http/1.1"])
        .expect("client tls cfg");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::HttpsAlpn {
            addr: valid_upstream.addr(),
            server_name: "api.ossyra.test".to_owned(),
            client_config: client_tls,
        },
    ))
    .await
    .expect("start proxy");

    let req = b"GET /valid HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n";
    let resp = RawHttpClient::send_tcp(proxy.addr(), req, READ_TIMEOUT)
        .await
        .expect("valid https upstream");
    assert_eq!(resp.status_code, Some(200));
    assert_eq!(valid_upstream.captured_requests().len(), 1);

    proxy.shutdown().await;
    valid_upstream.shutdown().await;
}
