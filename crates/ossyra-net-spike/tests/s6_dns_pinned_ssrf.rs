//! ADR-0001 Spike S6 contract tests: DNS-pinned validating connector beneath `hyper-rustls`
//! and ratified Decision D-01 SSRF enforcement.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ossyra_net_spike::{
    DnsResolver, IpCidr, ListenerMode, ProxyConfig, SpikeProxy, SsrfPolicy, UpstreamTarget,
};
use ossyra_test_harness::{
    MockDnsResolver, Protocol, RawHttpClient, StreamMode, TestTlsPki, TestUpstream,
    TestUpstreamConfig,
};

const READ_TIMEOUT: Duration = Duration::from_secs(2);

struct HarnessDnsAdapter(MockDnsResolver);

impl DnsResolver for HarnessDnsAdapter {
    fn resolve(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, std::io::Error>> + Send + '_>> {
        let res = self.0.resolve(host);
        Box::pin(async move { res })
    }
}

#[tokio::test]
async fn s6_dns_pinned_https_single_lookup_and_tls_sni_san_verification() {
    let pki = TestTlsPki::shared();
    let upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("upstream tls cfg");
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(upstream_tls),
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let mock_dns = MockDnsResolver::new();
    mock_dns.insert("backend.internal", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    // Explicit bootstrap/test loopback allowlist (never enabled by allow_private_dns_targets alone).
    let mut policy = SsrfPolicy::default();
    policy
        .bootstrap_allowed_loopback_cidrs
        .push(IpCidr::v4(Ipv4Addr::LOCALHOST, 32).expect("cidr"));

    let client_tls = pki
        .client_config(&[b"h2", b"http/1.1"])
        .expect("client tls cfg");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::HttpsDnsPinned {
            host: "backend.internal".to_owned(),
            port: upstream.addr().port(),
            // Matches wildcard SAN `*.ossyra.test`, distinct from both `host` and client `Host`.
            tls_server_name: "svc.ossyra.test".to_owned(),
            client_config: client_tls,
            resolver: Arc::new(HarnessDnsAdapter(mock_dns.clone())),
            ssrf_policy: Arc::new(policy),
        },
    ))
    .await
    .expect("start proxy");

    let wire = b"POST /pinned-dns HTTP/1.1\r\nHost: client-visible.example\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
    let resp = RawHttpClient::send_tcp(proxy.addr(), wire, READ_TIMEOUT)
        .await
        .expect("pinned dns https");

    assert_eq!(resp.status_code, Some(200));
    assert_eq!(resp.body, b"hello");
    assert_eq!(
        mock_dns.recorded_lookups(),
        vec!["backend.internal".to_owned()],
        "must perform exactly one DNS lookup per dial"
    );
    assert_eq!(upstream.captured_requests().len(), 1);

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s6_dns_pinned_blocks_loopback_metadata_link_local_and_multi_record_before_tcp_connect() {
    let pki = TestTlsPki::shared();
    let upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("upstream tls cfg");
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(upstream_tls),
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start upstream");

    // Even with allow_private_dns_targets=true and wide RFC1918 CIDRs, loopback, metadata,
    // link-local, multicast, unspecified, and multi-record poisoned DNS MUST fail closed (502).
    let wide_private = IpCidr::v4(Ipv4Addr::new(10, 0, 0, 0), 8).expect("cidr");
    let blocked_cases: Vec<(&str, Vec<IpAddr>, bool)> = vec![
        (
            "loopback with allow_private_dns_targets=true",
            vec!["127.0.0.1".parse().unwrap()],
            false,
        ),
        (
            "ipv4-mapped loopback ::ffff:127.0.0.1",
            vec!["::ffff:127.0.0.1".parse().unwrap()],
            false,
        ),
        (
            "cloud metadata 169.254.169.254",
            vec!["169.254.169.254".parse().unwrap()],
            true,
        ),
        (
            "other link-local 169.254.1.1",
            vec!["169.254.1.1".parse().unwrap()],
            false,
        ),
        (
            "ipv6 link-local fe80::1",
            vec!["fe80::1".parse().unwrap()],
            false,
        ),
        (
            "multicast 224.0.0.1",
            vec!["224.0.0.1".parse().unwrap()],
            false,
        ),
        (
            "unspecified 0.0.0.0",
            vec!["0.0.0.0".parse().unwrap()],
            false,
        ),
        (
            "multi-record allowed loopback + metadata 169.254.169.254",
            vec![
                "127.0.0.1".parse().unwrap(),
                "169.254.169.254".parse().unwrap(),
            ],
            true,
        ),
        (
            "multi-record allowed + blocked private",
            vec!["127.0.0.1".parse().unwrap(), "192.168.1.5".parse().unwrap()],
            true,
        ),
    ];

    for (label, resolved_ips, allow_test_loopback) in blocked_cases {
        let mock_dns = MockDnsResolver::new();
        mock_dns.insert("evil.internal", resolved_ips);

        let mut policy = SsrfPolicy {
            allow_private_dns_targets: true,
            bootstrap_allowed_private_dns_cidrs: vec![wide_private],
            ..Default::default()
        };
        if allow_test_loopback {
            policy
                .bootstrap_allowed_loopback_cidrs
                .push(IpCidr::v4(Ipv4Addr::LOCALHOST, 32).expect("cidr"));
        }

        let client_tls = pki
            .client_config(&[b"h2", b"http/1.1"])
            .expect("client tls cfg");
        let proxy = SpikeProxy::start(ProxyConfig::new(
            ListenerMode::PlaintextHttp1,
            UpstreamTarget::HttpsDnsPinned {
                host: "evil.internal".to_owned(),
                port: upstream.addr().port(),
                tls_server_name: "svc.ossyra.test".to_owned(),
                client_config: client_tls,
                resolver: Arc::new(HarnessDnsAdapter(mock_dns.clone())),
                ssrf_policy: Arc::new(policy),
            },
        ))
        .await
        .expect("start proxy");

        let wire = b"GET /ssrf HTTP/1.1\r\nHost: public.example\r\nConnection: close\r\n\r\n";
        let resp = RawHttpClient::send_tcp(proxy.addr(), wire, READ_TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));

        assert_eq!(
            resp.status_code,
            Some(502),
            "case '{label}' must fail closed with 502 Bad Gateway"
        );
        assert!(
            resp.body.is_empty(),
            "case '{label}' must not leak resolved IPs or internal errors"
        );
        assert_eq!(
            mock_dns.recorded_lookups().len(),
            1,
            "case '{label}' must perform exactly 1 DNS lookup"
        );

        proxy.shutdown().await;
    }

    assert!(
        upstream.captured_requests().is_empty(),
        "0 requests must ever reach upstream on SSRF-blocked dials"
    );
    upstream.shutdown().await;
}

#[tokio::test]
async fn s6_dns_pinned_rejects_mismatched_tls_server_name_san() {
    let pki = TestTlsPki::shared();
    let upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("upstream tls cfg");
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(upstream_tls),
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let mock_dns = MockDnsResolver::new();
    mock_dns.insert("backend.internal", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

    let mut policy = SsrfPolicy::default();
    policy
        .bootstrap_allowed_loopback_cidrs
        .push(IpCidr::v4(Ipv4Addr::LOCALHOST, 32).expect("cidr"));

    let client_tls = pki
        .client_config(&[b"h2", b"http/1.1"])
        .expect("client tls cfg");
    let proxy = SpikeProxy::start(ProxyConfig::new(
        ListenerMode::PlaintextHttp1,
        UpstreamTarget::HttpsDnsPinned {
            host: "backend.internal".to_owned(),
            port: upstream.addr().port(),
            // Does NOT match leaf_a SAN (`localhost`, `*.ossyra.test`).
            tls_server_name: "wrong.invalid".to_owned(),
            client_config: client_tls,
            resolver: Arc::new(HarnessDnsAdapter(mock_dns)),
            ssrf_policy: Arc::new(policy),
        },
    ))
    .await
    .expect("start proxy");

    let wire = b"GET /bad-san HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let resp = RawHttpClient::send_tcp(proxy.addr(), wire, READ_TIMEOUT)
        .await
        .expect("san mismatch exchange");

    assert_eq!(resp.status_code, Some(502));
    assert!(upstream.captured_requests().is_empty());

    proxy.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn s6_dns_pinned_blocks_self_ssrf_exact_and_wildcard_listener_end_to_end() {
    use std::net::SocketAddr;

    let pki = TestTlsPki::shared();
    let upstream_tls = pki
        .leaf_a
        .server_config(&[b"h2", b"http/1.1"])
        .expect("upstream tls cfg");
    let upstream = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::TlsAlpn(upstream_tls),
        stream_mode: StreamMode::Echo,
        ..Default::default()
    })
    .await
    .expect("start upstream");

    let target_port = upstream.addr().port();

    for (label, self_listener) in [
        ("exact self listener", upstream.addr()),
        (
            "wildcard 0.0.0.0:P self listener",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), target_port),
        ),
    ] {
        let mock_dns = MockDnsResolver::new();
        mock_dns.insert("self.internal", vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);

        // Even with bootstrap loopback allowlist enabled, self-SSRF MUST fail closed (502).
        let mut policy = SsrfPolicy::default();
        policy.self_listeners.push(self_listener);
        policy
            .bootstrap_allowed_loopback_cidrs
            .push(IpCidr::v4(Ipv4Addr::LOCALHOST, 32).expect("cidr"));

        let client_tls = pki
            .client_config(&[b"h2", b"http/1.1"])
            .expect("client tls cfg");
        let proxy = SpikeProxy::start(ProxyConfig::new(
            ListenerMode::PlaintextHttp1,
            UpstreamTarget::HttpsDnsPinned {
                host: "self.internal".to_owned(),
                port: target_port,
                tls_server_name: "svc.ossyra.test".to_owned(),
                client_config: client_tls,
                resolver: Arc::new(HarnessDnsAdapter(mock_dns)),
                ssrf_policy: Arc::new(policy),
            },
        ))
        .await
        .expect("start proxy");

        let wire = b"GET /self-ssrf HTTP/1.1\r\nHost: public.example\r\nConnection: close\r\n\r\n";
        let resp = RawHttpClient::send_tcp(proxy.addr(), wire, READ_TIMEOUT)
            .await
            .unwrap_or_else(|e| panic!("case '{label}' io error: {e}"));

        assert_eq!(
            resp.status_code,
            Some(502),
            "case '{label}' must block self-SSRF with 502"
        );
        assert!(resp.body.is_empty());

        proxy.shutdown().await;
    }

    assert!(
        upstream.captured_requests().is_empty(),
        "0 requests must reach self-SSRF target"
    );
    upstream.shutdown().await;
}
