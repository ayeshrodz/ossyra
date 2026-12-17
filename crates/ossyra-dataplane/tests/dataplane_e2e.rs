use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use ossyra_dataplane::{
    DataPlaneConfig, DataPlaneServer, DataPlaneTlsReloader, DnsResolver, ListenerTlsMode,
    RateLimitDecision, RateLimitRequestContext, RateLimiter, ShutdownOutcome, TlsCertStore,
};
use ossyra_domain::{
    ActorRef, Application, ApplicationId, CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits,
    ForwardedHeaderPolicy, HardEnforcementActionSpec, HeaderPolicy, HealthCheckConfig, HostPattern,
    HttpMethod, ListenerId, ListenerLimits, ListenerRuntimePolicy, ListenerTimeouts,
    LoadBalancingStrategy, NormalizedPath, PathMatcher, PathRewrite, PolicyActionSpec,
    PolicyCondition, PolicyLifecycleState, PolicyRuntimeFailureMode, PolicyScope, PolicyVersion,
    PolicyVersionId, Provenance, RateLimitKey, RateLimitOverflowPolicy, ResourceSensitivity,
    RetryPolicy, RiskClass, Route, RouteId, SecretBytes, SecretError, SecretReader, SecretRef,
    SecretScope, SecurityPolicy, SecurityPolicyId, Sha256Digest, SsrfPolicy, Timestamp,
    TlsReloader, Upstream, UpstreamHost, UpstreamId, UpstreamResponseLimits, UpstreamScheme,
    UpstreamTarget, UpstreamTimeouts,
};
use ossyra_policy::{AppliedRateLimit, SnapshotCompileInput, SnapshotCompiler, SnapshotPublisher};
use ossyra_telemetry::{
    DataPlaneHealthView, RateLimitScope, RedactionRules, TelemetryConfig, TelemetryDropCounters,
    TelemetryMetrics, telemetry_channel_with_counters,
};
use ossyra_test_harness::{
    Fault, Protocol, RawHttpClient, TestTlsPki, TestUpstream, TestUpstreamConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_epoch_millis(secs * 1_000)
}

fn make_http_upstream(name: &str, addr: SocketAddr, timeouts: UpstreamTimeouts) -> Upstream {
    Upstream {
        id: UpstreamId::new(),
        name: name.to_owned(),
        targets: vec![UpstreamTarget {
            host: UpstreamHost::LiteralIp(addr.ip()),
            port: addr.port(),
            scheme: UpstreamScheme::Http,
            tls_server_name: None,
            weight: 1,
        }],
        allow_private_dns_targets: false,
        load_balancing: LoadBalancingStrategy::RoundRobin,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        timeouts,
        response_limits: UpstreamResponseLimits::default(),
        pool_limits: ConnectionPoolLimits::default(),
        tls_client_config: None,
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
    }
}

fn make_app(slug: &str, hosts: &[&str], default_upstream_id: Option<UpstreamId>) -> Application {
    Application {
        id: ApplicationId::new(),
        slug: slug.to_owned(),
        display_name: slug.to_owned(),
        description: None,
        hosts: hosts
            .iter()
            .map(|h| HostPattern::parse(h).unwrap())
            .collect(),
        default_upstream_id,
        metadata: BTreeMap::new(),
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
        created_at: ts(100),
        updated_at: ts(100),
    }
}

fn make_route(
    app_id: ApplicationId,
    upstream_id: UpstreamId,
    matcher: PathMatcher,
    methods: &[HttpMethod],
    rewrite: Option<PathRewrite>,
) -> Route {
    Route {
        id: RouteId::new(),
        application_id: app_id,
        name: "route".to_owned(),
        hosts: Vec::new(),
        path_matcher: matcher,
        methods: methods.iter().cloned().collect(),
        upstream_id,
        path_rewrite: rewrite,
        allow_encoded_slashes: false,
        header_policy: HeaderPolicy::default(),
        timeouts: None,
        retry_policy: RetryPolicy::default(),
        sensitivity: ResourceSensitivity::Standard,
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
        enabled: true,
    }
}

fn make_policy(
    scope: PolicyScope,
    priority: i32,
    action: PolicyActionSpec,
    conditions: Vec<PolicyCondition>,
) -> (SecurityPolicy, PolicyVersion) {
    let policy_id = SecurityPolicyId::new();
    let version_id = PolicyVersionId::new();
    let policy = SecurityPolicy {
        id: policy_id,
        name: "p".to_owned(),
        rationale: "test".to_owned(),
        scope,
        active_version_id: Some(version_id),
        canary_version_id: None,
        last_known_good_version_id: None,
        risk_class: RiskClass::Low,
        runtime_failure_mode: PolicyRuntimeFailureMode::FailClosed,
        created_at: ts(100),
        updated_at: ts(100),
    };
    let version = PolicyVersion {
        id: version_id,
        policy_id,
        version: 1,
        schema_version: 1,
        lifecycle_state: PolicyLifecycleState::Active,
        conditions,
        action_spec: action,
        priority,
        effective_from: None,
        expires_at: None,
        provenance: Provenance::Declared,
        evidence: Vec::new(),
        proposed_by: ActorRef::new("operator", "alice"),
        approval: None,
        simulation_report_id: None,
        content_digest: Sha256Digest::compute("ossyra.policy.v1", b"test"),
        created_at: ts(100),
    };
    (policy, version)
}

struct StaticDns(Vec<IpAddr>);

impl DnsResolver for StaticDns {
    fn resolve(
        &self,
        _host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + '_>> {
        let ips = self.0.clone();
        Box::pin(async move { Ok(ips) })
    }
}

struct MapSecretReader {
    scope: SecretScope,
    values: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl MapSecretReader {
    fn new(scope: SecretScope) -> Self {
        Self {
            scope,
            values: Mutex::new(BTreeMap::new()),
        }
    }

    fn insert(&self, key: &str, bytes: Vec<u8>) {
        self.values.lock().unwrap().insert(key.to_owned(), bytes);
    }
}

impl SecretReader for MapSecretReader {
    fn allowed_scope(&self) -> SecretScope {
        self.scope
    }

    fn read_secret(&self, secret_ref: &SecretRef) -> Result<SecretBytes, SecretError> {
        let map = self.values.lock().unwrap();
        let bytes = map
            .get(secret_ref.as_str())
            .cloned()
            .ok_or_else(|| SecretError::NotFound(secret_ref.to_string()))?;
        Ok(SecretBytes::new(bytes))
    }
}

#[tokio::test]
async fn h1_routing_vhost_isolation_policy_deny_rate_limit_and_telemetry() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");

    let listener_id = ListenerId::new();
    let up = make_http_upstream("backend", upstream.addr(), UpstreamTimeouts::default());
    let app = make_app("api", &["api.ossyra.test"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        PathMatcher::Prefix(NormalizedPath::parse("/api").unwrap()),
        &[HttpMethod::Get],
        Some(PathRewrite {
            replace_prefix: NormalizedPath::parse("/v2").unwrap(),
        }),
    );

    let (deny_pol, deny_ver) = make_policy(
        PolicyScope::Route(route.id),
        100,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "forbidden-header".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::HeaderEquals {
            name: "x-block".to_owned(),
            value: "1".to_owned(),
        }],
    );
    let (rl_pol, rl_ver) = make_policy(
        PolicyScope::Route(route.id),
        50,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
            limit: 1,
            window_secs: 60,
            burst: 1,
            key: RateLimitKey::Route,
            max_tracked_keys: 16,
            overflow_policy: RateLimitOverflowPolicy::BoundedOverflowBucket,
        }),
        vec![],
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            listeners: vec![ListenerRuntimePolicy {
                listener_id,
                tls: None,
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: vec![],
            }],
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            policies: vec![(deny_pol, deny_ver), (rl_pol, rl_ver)],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .expect("compile snapshot");

    let publisher = SnapshotPublisher::new(snapshot, 4);
    let drops = Arc::new(TelemetryDropCounters::new());
    let (emitter, consumer) =
        telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
    let metrics = Arc::new(TelemetryMetrics::new(drops));
    let health = Arc::new(DataPlaneHealthView::new(Arc::clone(&metrics)));

    let handle = DataPlaneServer::start(
        DataPlaneConfig {
            listener_id,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: ListenerTlsMode::PlaintextHttp1,
            limits: ListenerLimits::default(),
            timeouts: ListenerTimeouts::default(),
            ssrf_policy: Arc::new(SsrfPolicy::default()),
            shutdown_drain_timeout: Duration::from_secs(2),
            redaction_rules: RedactionRules::default(),
            dns_resolver: None,
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        Arc::clone(&metrics),
        Arc::clone(&health),
    )
    .await
    .expect("start dataplane");

    // 1. Policy Deny -> 403 (and does NOT consume route rate limit!).
    let r_deny = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/items?token=secret HTTP/1.1\r\nHost: api.ossyra.test\r\nX-Block: 1\r\nAuthorization: Bearer topsecret\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_deny.status_code, Some(403));

    // 2. Allowed request -> 200 with rewritten path /v2/items?token=secret.
    let r_ok = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/items?token=secret HTTP/1.1\r\nHost: api.ossyra.test\r\nAuthorization: Bearer topsecret\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_ok.status_code, Some(200));
    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].uri, "/v2/items?token=secret");

    // 3. Second allowed request exceeds burst=1 -> 429 Too Many Requests.
    let r_rl = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/items HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_rl.status_code, Some(429));

    // 4. Disallowed method -> 405 Method Not Allowed.
    let r_405 = RawHttpClient::send_tcp(
        handle.addr(),
        b"POST /api/items HTTP/1.1\r\nHost: api.ossyra.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_405.status_code, Some(405));

    // 5. Unknown vhost -> 404 Not Found.
    let r_404 = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/items HTTP/1.1\r\nHost: unknown.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_404.status_code, Some(404));

    // Verify redacted telemetry events were emitted non-blockingly.
    let (mut traffic_rx, mut security_rx) = consumer.into_split();
    let traffic_ev = traffic_rx.try_recv().expect("traffic event emitted");
    assert!(
        !traffic_ev.path.contains("secret"),
        "query secret must be redacted in telemetry: {}",
        traffic_ev.path
    );
    let sec_ev = security_rx.try_recv().expect("security event emitted");
    assert_eq!(sec_ev.action, "deny");
    assert_eq!(health.active_snapshot_generation(), 1);

    let outcome = handle.shutdown_graceful(Duration::from_secs(2)).await;
    assert_eq!(outcome, ShutdownOutcome::DrainedCleanly);
    upstream.shutdown().await;
}

#[test]
fn d05_rate_limiter_never_evicts_depleted_buckets_and_applies_overflow_policy() {
    let limiter = RateLimiter::new();
    let now = Instant::now();

    let make_rule = |overflow_policy: RateLimitOverflowPolicy| AppliedRateLimit {
        policy_id: SecurityPolicyId::new(),
        version_id: PolicyVersionId::new(),
        scope: PolicyScope::Global,
        limit: 1,
        window_secs: 60,
        burst: 1,
        key: RateLimitKey::default_client_ip(),
        max_tracked_keys: 2,
        overflow_policy,
    };

    // 1. BoundedOverflowBucket: fill 2 depleted IPv6 /64 buckets, then flood 3rd key ->
    //    must NOT evict key 1 or key 2; key 1 MUST remain depleted (429)!
    let rule_bounded = make_rule(RateLimitOverflowPolicy::BoundedOverflowBucket);
    let ip1: IpAddr = "2001:db8:1::1".parse::<Ipv6Addr>().unwrap().into();
    let ip1_same_64: IpAddr = "2001:db8:1::99".parse::<Ipv6Addr>().unwrap().into();
    let ip2: IpAddr = "2001:db8:2::1".parse::<Ipv6Addr>().unwrap().into();
    let ip3: IpAddr = "2001:db8:3::1".parse::<Ipv6Addr>().unwrap().into();

    let ctx = |ip: IpAddr| RateLimitRequestContext {
        application_id: None,
        route_id: None,
        client_ip: ip,
        trusted_identity: None,
        trusted_tenant: None,
        headers: &[],
    };

    assert_eq!(
        limiter.check(&rule_bounded, &ctx(ip1), now),
        RateLimitDecision::Allow
    );
    // Same /64 as ip1 hits the same depleted bucket -> Reject!
    assert!(matches!(
        limiter.check(&rule_bounded, &ctx(ip1_same_64), now),
        RateLimitDecision::Reject {
            scope: RateLimitScope::ClientIp,
            ..
        }
    ));
    assert_eq!(
        limiter.check(&rule_bounded, &ctx(ip2), now),
        RateLimitDecision::Allow
    );

    // 3rd distinct /64 exceeds max_tracked_keys=2 -> routes to BoundedOverflowBucket (1 allowed, 2nd rejected).
    assert_eq!(
        limiter.check(&rule_bounded, &ctx(ip3), now),
        RateLimitDecision::Allow
    );
    assert!(matches!(
        limiter.check(&rule_bounded, &ctx(ip3), now),
        RateLimitDecision::Reject {
            scope: RateLimitScope::Overflow,
            ..
        }
    ));
    // Crucial D-05 invariant: ip1 was NEVER evicted by ip3 flood!
    assert!(matches!(
        limiter.check(&rule_bounded, &ctx(ip1), now),
        RateLimitDecision::Reject {
            scope: RateLimitScope::ClientIp,
            ..
        }
    ));

    // 2. FailClosed overflow policy immediately rejects overflow keys.
    let rule_closed = make_rule(RateLimitOverflowPolicy::FailClosed);
    assert_eq!(
        limiter.check(&rule_closed, &ctx(ip1), now),
        RateLimitDecision::Allow
    );
    assert_eq!(
        limiter.check(&rule_closed, &ctx(ip2), now),
        RateLimitDecision::Allow
    );
    assert!(matches!(
        limiter.check(&rule_closed, &ctx(ip3), now),
        RateLimitDecision::Reject {
            scope: RateLimitScope::Overflow,
            ..
        }
    ));

    // 3. FailOpenWithAlert allows overflow keys with alert flag.
    let rule_open = make_rule(RateLimitOverflowPolicy::FailOpenWithAlert);
    assert_eq!(
        limiter.check(&rule_open, &ctx(ip1), now),
        RateLimitDecision::Allow
    );
    assert_eq!(
        limiter.check(&rule_open, &ctx(ip2), now),
        RateLimitDecision::Allow
    );
    assert_eq!(
        limiter.check(&rule_open, &ctx(ip3), now),
        RateLimitDecision::AllowWithOverflowAlert
    );
}

#[tokio::test]
async fn tls_sni_mismatch_returns_421_and_two_phase_tls_reloader_rotates_atomically() {
    let pki = TestTlsPki::shared();
    let cert_v1 = &pki.leaf_a;
    let cert_v2 = &pki.leaf_b;

    let store = Arc::new(
        TlsCertStore::from_der(cert_v1.chain.clone(), cert_v1.private_key_der())
            .expect("init store"),
    );
    let server_cfg = Arc::new(ArcSwap::from(
        store.server_config(&[b"http/1.1"]).expect("server cfg"),
    ));

    let secrets = Arc::new(MapSecretReader::new(SecretScope::TlsKey));
    let cert_ref = SecretRef::parse("systemd-cred://tls-cert").unwrap();
    let key_ref = SecretRef::parse("systemd-cred://tls-key").unwrap();
    secrets.insert(cert_ref.as_str(), cert_v2.leaf_pem.as_bytes().to_vec());
    secrets.insert(key_ref.as_str(), cert_v2.key_pem.as_bytes().to_vec());

    let listener_id = ListenerId::new();
    let reloader = DataPlaneTlsReloader::new(Arc::clone(&secrets) as Arc<dyn SecretReader>);
    reloader.register_listener(
        listener_id,
        Arc::clone(&store),
        Arc::clone(&server_cfg),
        vec![b"http/1.1".to_vec()],
    );

    // Invalid mismatched key must fail stage_and_validate without mutating live config.
    let bad_key_ref = SecretRef::parse("systemd-cred://bad-key").unwrap();
    secrets.insert(bad_key_ref.as_str(), cert_v1.key_pem.as_bytes().to_vec());
    assert!(
        reloader
            .stage_and_validate(listener_id, &cert_ref, &bad_key_ref)
            .is_err()
    );

    // Valid two-phase stage_and_validate -> commit swaps to cert_v2.
    let staged = reloader
        .stage_and_validate(listener_id, &cert_ref, &key_ref)
        .expect("stage valid cert_v2");
    reloader.commit(staged);

    // Start TLS listener and verify SNI mismatch returns 421.
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let up = make_http_upstream("backend", upstream.addr(), UpstreamTimeouts::default());
    let app = make_app(
        "api",
        &["api.ossyra.test", "other.ossyra.test"],
        Some(up.id),
    );
    let route = make_route(
        app.id,
        up.id,
        PathMatcher::Prefix(NormalizedPath::parse("/").unwrap()),
        &[HttpMethod::Get],
        None,
    );
    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let publisher = SnapshotPublisher::new(snapshot, 2);
    let drops = Arc::new(TelemetryDropCounters::new());
    let (emitter, _consumer) =
        telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
    let metrics = Arc::new(TelemetryMetrics::new(drops));
    let health = Arc::new(DataPlaneHealthView::new(Arc::clone(&metrics)));

    let handle = DataPlaneServer::start(
        DataPlaneConfig {
            listener_id,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: ListenerTlsMode::TlsAlpn {
                server_config: Arc::clone(&server_cfg),
                require_sni: true,
            },
            limits: ListenerLimits::default(),
            timeouts: ListenerTimeouts::default(),
            ssrf_policy: Arc::new(SsrfPolicy::default()),
            shutdown_drain_timeout: Duration::from_secs(2),
            redaction_rules: RedactionRules::default(),
            dns_resolver: None,
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        metrics,
        health,
    )
    .await
    .unwrap();

    // Connect with SNI api.ossyra.test but send Host: other.ossyra.test -> 421 Misdirected Request.
    let client_cfg = pki.client_config(&[b"http/1.1"]).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let tcp = TcpStream::connect(handle.addr()).await.unwrap();
    let server_name = rustls_pki_types::ServerName::try_from("api.ossyra.test").unwrap();
    let mut tls = connector.connect(server_name, tcp).await.unwrap();
    tls.write_all(b"GET / HTTP/1.1\r\nHost: other.ossyra.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 421 "),
        "expected 421 Misdirected Request, got: {text}"
    );

    handle.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn slow_post_returns_408_and_upstream_stall_returns_504_and_ssrf_returns_502() {
    // 1. Slow-POST -> 408 Request Timeout.
    let fast_up = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();

    // 2. Stalling upstream -> 504 Gateway Timeout.
    let slow_up = TestUpstream::start(TestUpstreamConfig {
        protocol: Protocol::RawTcp,
        fault: Fault::StallAfterAccept,
        ..TestUpstreamConfig::default()
    })
    .await
    .unwrap();

    let listener_id = ListenerId::new();
    let up_fast = make_http_upstream("fast", fast_up.addr(), UpstreamTimeouts::default());
    let up_slow = make_http_upstream(
        "slow",
        slow_up.addr(),
        UpstreamTimeouts {
            response_header_ms: 150,
            ..UpstreamTimeouts::default()
        },
    );
    let up_ssrf = Upstream {
        id: UpstreamId::new(),
        name: "ssrf-dns".to_owned(),
        targets: vec![UpstreamTarget {
            host: UpstreamHost::Hostname("evil.internal".to_owned()),
            port: 80,
            scheme: UpstreamScheme::Http,
            tls_server_name: None,
            weight: 1,
        }],
        allow_private_dns_targets: false,
        load_balancing: LoadBalancingStrategy::RoundRobin,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        timeouts: UpstreamTimeouts::default(),
        response_limits: UpstreamResponseLimits::default(),
        pool_limits: ConnectionPoolLimits::default(),
        tls_client_config: None,
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
    };

    let app = make_app("test", &["test.ossyra.test"], Some(up_fast.id));
    let r_fast = make_route(
        app.id,
        up_fast.id,
        PathMatcher::Exact(NormalizedPath::parse("/upload").unwrap()),
        &[HttpMethod::Post],
        None,
    );
    let r_slow = make_route(
        app.id,
        up_slow.id,
        PathMatcher::Exact(NormalizedPath::parse("/slow").unwrap()),
        &[HttpMethod::Get],
        None,
    );
    let r_ssrf = make_route(
        app.id,
        up_ssrf.id,
        PathMatcher::Exact(NormalizedPath::parse("/ssrf").unwrap()),
        &[HttpMethod::Get],
        None,
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![r_fast, r_slow, r_ssrf],
            upstreams: vec![up_fast, up_slow, up_ssrf],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let publisher = SnapshotPublisher::new(snapshot, 2);
    let drops = Arc::new(TelemetryDropCounters::new());
    let (emitter, _consumer) =
        telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
    let metrics = Arc::new(TelemetryMetrics::new(drops));
    let health = Arc::new(DataPlaneHealthView::new(Arc::clone(&metrics)));

    let handle = DataPlaneServer::start(
        DataPlaneConfig {
            listener_id,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: ListenerTlsMode::PlaintextHttp1,
            limits: ListenerLimits::default(),
            timeouts: ListenerTimeouts {
                body_stall_ms: 150,
                ..ListenerTimeouts::default()
            },
            ssrf_policy: Arc::new(SsrfPolicy::default()),
            shutdown_drain_timeout: Duration::from_secs(2),
            redaction_rules: RedactionRules::default(),
            // DNS resolves evil.internal to cloud metadata 169.254.169.254 -> unconditionally blocked!
            dns_resolver: Some(Arc::new(StaticDns(vec![IpAddr::V4(Ipv4Addr::new(
                169, 254, 169, 254,
            ))]))),
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        metrics,
        health,
    )
    .await
    .unwrap();

    // 1. Slow-POST: advertise Content-Length: 100 but send only 5 bytes and stall -> 408.
    let mut tcp = TcpStream::connect(handle.addr()).await.unwrap();
    tcp.write_all(
        b"POST /upload HTTP/1.1\r\nHost: test.ossyra.test\r\nContent-Length: 100\r\nConnection: close\r\n\r\nhello",
    )
    .await
    .unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), tcp.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.starts_with("HTTP/1.1 408 "),
        "expected 408 Request Timeout for Slow-POST, got: {text}"
    );

    // 2. Upstream response header timeout -> 504 Gateway Timeout.
    let r_504 = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /slow HTTP/1.1\r\nHost: test.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_504.status_code, Some(504));

    // 3. DNS resolving to 169.254.169.254 -> D-01 SSRF block -> 502 Bad Gateway.
    let r_502 = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /ssrf HTTP/1.1\r\nHost: test.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_502.status_code, Some(502));

    handle.shutdown().await;
    fast_up.shutdown().await;
    slow_up.shutdown().await;
}

#[tokio::test]
async fn h2_alpn_routing_succeeds_end_to_end() {
    use http_body_util::{BodyExt, Empty};
    use hyper::client::conn::http2 as h2_client;
    use hyper_util::rt::{TokioExecutor, TokioIo};

    let pki = TestTlsPki::shared();
    let cert_v1 = &pki.leaf_a;
    let store =
        Arc::new(TlsCertStore::from_der(cert_v1.chain.clone(), cert_v1.private_key_der()).unwrap());
    let server_cfg = Arc::new(ArcSwap::from(
        store.server_config(&[b"h2", b"http/1.1"]).unwrap(),
    ));

    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let up = make_http_upstream("h2-backend", upstream.addr(), UpstreamTimeouts::default());
    let app = make_app("h2-app", &["api.ossyra.test"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        PathMatcher::Exact(NormalizedPath::parse("/h2-ping").unwrap()),
        &[HttpMethod::Get],
        None,
    );
    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let publisher = SnapshotPublisher::new(snapshot, 2);
    let drops = Arc::new(TelemetryDropCounters::new());
    let (emitter, _consumer) =
        telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
    let metrics = Arc::new(TelemetryMetrics::new(drops));
    let health = Arc::new(DataPlaneHealthView::new(Arc::clone(&metrics)));

    let handle = DataPlaneServer::start(
        DataPlaneConfig {
            listener_id,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: ListenerTlsMode::TlsAlpn {
                server_config: Arc::clone(&server_cfg),
                require_sni: true,
            },
            limits: ListenerLimits::default(),
            timeouts: ListenerTimeouts::default(),
            ssrf_policy: Arc::new(SsrfPolicy::default()),
            shutdown_drain_timeout: Duration::from_secs(2),
            redaction_rules: RedactionRules::default(),
            dns_resolver: None,
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        metrics,
        health,
    )
    .await
    .unwrap();

    let client_cfg = pki.client_config(&[b"h2"]).unwrap();
    let connector = tokio_rustls::TlsConnector::from(client_cfg);
    let tcp = TcpStream::connect(handle.addr()).await.unwrap();
    let server_name = rustls_pki_types::ServerName::try_from("api.ossyra.test").unwrap();
    let tls = connector.connect(server_name, tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));

    let (mut sender, conn) = h2_client::handshake(TokioExecutor::new(), TokioIo::new(tls))
        .await
        .unwrap();
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = http::Request::builder()
        .method(http::Method::GET)
        .uri("https://api.ossyra.test/h2-ping")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.version(), http::Version::HTTP_2);
    let _ = resp.into_body().collect().await.unwrap();

    conn_task.abort();
    handle.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn xff_listener_ignores_forwarded_header_and_strips_non_authoritative_headers() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let proxy_id = ossyra_domain::TrustedProxyId::new();
    let up = make_http_upstream("backend", upstream.addr(), UpstreamTimeouts::default());
    let app = make_app("api", &["api.ossyra.test"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        PathMatcher::Exact(NormalizedPath::parse("/whoami").unwrap()),
        &[HttpMethod::Get],
        None,
    );
    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            listeners: vec![ListenerRuntimePolicy {
                listener_id,
                tls: None,
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy {
                    header_strategy: ossyra_domain::ForwardedHeaderStrategy::XForwardedFor,
                    max_hops: 2,
                    strip_untrusted_forwarded_headers: true,
                },
                trusted_proxy_ids: vec![proxy_id],
            }],
            trusted_proxies: vec![ossyra_domain::TrustedProxy {
                id: proxy_id,
                name: "loopback-lb".to_owned(),
                cidrs: vec![ossyra_domain::IpCidr::v4(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap()],
                source_path: "ossyra.toml".to_owned(),
            }],
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();

    let publisher = SnapshotPublisher::new(snapshot, 2);
    let drops = Arc::new(TelemetryDropCounters::new());
    let (emitter, _consumer) =
        telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
    let metrics = Arc::new(TelemetryMetrics::new(drops));
    let health = Arc::new(DataPlaneHealthView::new(Arc::clone(&metrics)));

    let handle = DataPlaneServer::start(
        DataPlaneConfig {
            listener_id,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: ListenerTlsMode::PlaintextHttp1,
            limits: ListenerLimits::default(),
            timeouts: ListenerTimeouts::default(),
            ssrf_policy: Arc::new(SsrfPolicy::default()),
            shutdown_drain_timeout: Duration::from_secs(2),
            redaction_rules: RedactionRules::default(),
            dns_resolver: None,
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        metrics,
        health,
    )
    .await
    .unwrap();

    // Send X-Forwarded-For: 203.0.113.9 alongside spoofed Forwarded: 1.2.3.4 and X-Real-IP: 9.9.9.9.
    // XForwardedFor listener MUST extract 203.0.113.9 (ignoring Forwarded: 1.2.3.4) and strip
    // non-authoritative Forwarded & X-Real-IP before forwarding upstream!
    let resp = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /whoami HTTP/1.1\r\nHost: api.ossyra.test\r\nX-Forwarded-For: 203.0.113.9\r\nForwarded: 1.2.3.4\r\nX-Real-IP: 9.9.9.9\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(resp.status_code, Some(200));

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    let xff = captured[0]
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.as_str());
    assert_eq!(
        xff,
        Some("203.0.113.9"),
        "Forwarded: 1.2.3.4 must NEVER spoof client_ip on an XForwardedFor listener"
    );
    assert!(
        !captured[0].headers.iter().any(
            |(k, _)| k.eq_ignore_ascii_case("forwarded") || k.eq_ignore_ascii_case("x-real-ip")
        ),
        "non-authoritative Forwarded and X-Real-IP headers must be stripped before upstream"
    );

    handle.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn stage2_global_rate_limit_enforced_even_on_404_and_405() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let up = make_http_upstream("backend", upstream.addr(), UpstreamTimeouts::default());
    let app = make_app("api", &["api.ossyra.test"], Some(up.id));
    let route = make_route(
        app.id,
        up.id,
        PathMatcher::Exact(NormalizedPath::parse("/only-get").unwrap()),
        &[HttpMethod::Get],
        None,
    );
    let (global_rl_pol, global_rl_ver) = make_policy(
        PolicyScope::Global,
        10,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
            limit: 1,
            window_secs: 60,
            burst: 1,
            key: RateLimitKey::Global,
            max_tracked_keys: 16,
            overflow_policy: RateLimitOverflowPolicy::BoundedOverflowBucket,
        }),
        vec![],
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            policies: vec![(global_rl_pol, global_rl_ver)],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let publisher = SnapshotPublisher::new(snapshot, 2);
    let drops = Arc::new(TelemetryDropCounters::new());
    let (emitter, _consumer) =
        telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
    let metrics = Arc::new(TelemetryMetrics::new(drops));
    let health = Arc::new(DataPlaneHealthView::new(Arc::clone(&metrics)));

    let handle = DataPlaneServer::start(
        DataPlaneConfig {
            listener_id,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: ListenerTlsMode::PlaintextHttp1,
            limits: ListenerLimits::default(),
            timeouts: ListenerTimeouts::default(),
            ssrf_policy: Arc::new(SsrfPolicy::default()),
            shutdown_drain_timeout: Duration::from_secs(2),
            redaction_rules: RedactionRules::default(),
            dns_resolver: None,
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        metrics,
        health,
    )
    .await
    .unwrap();

    // 1st request to missing path consumes the 1-token Global rate limit and returns 404.
    let r1 = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /does-not-exist HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r1.status_code, Some(404));

    // 2nd request to missing path MUST return 429 Too Many Requests (Stage 2 Global RL enforced on 404).
    let r2 = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /does-not-exist HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r2.status_code, Some(429));

    // 3rd request with disallowed method on /only-get MUST ALSO return 429 (Stage 2 Global RL enforced on 405).
    let r3 = RawHttpClient::send_tcp(
        handle.addr(),
        b"POST /only-get HTTP/1.1\r\nHost: api.ossyra.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r3.status_code, Some(429));

    handle.shutdown().await;
    upstream.shutdown().await;
}

#[test]
fn upstream_pool_resets_circuit_breaker_when_target_replaced_with_same_len() {
    use ossyra_dataplane::{UpstreamPoolError, UpstreamPoolManager};

    let mgr = UpstreamPoolManager::new();
    let t0 = Instant::now();
    let mut up = make_http_upstream(
        "svc",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 8080),
        UpstreamTimeouts::default(),
    );
    up.circuit_breaker = CircuitBreakerConfig {
        consecutive_failures: 1,
        open_duration_ms: 60_000,
    };

    mgr.record_failure(&up, 0, t0);
    assert!(matches!(
        mgr.select_target(&up, t0),
        Err(UpstreamPoolError::CircuitOpen(_))
    ));

    // Replace target 0 with a brand-new target (same targets.len() == 1) -> stale circuit breaker MUST reset!
    up.targets[0].port = 9090;
    let lease = mgr
        .select_target(&up, t0)
        .expect("replacing circuit-broken target must reset stale circuit breaker");
    assert_eq!(lease.target.port, 9090);
}
