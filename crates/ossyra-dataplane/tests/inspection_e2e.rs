use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ossyra_dataplane::{
    DataPlaneConfig, DataPlaneServer, ListenerTlsMode, RateLimitDecision, RateLimitRequestContext,
    RateLimiter, SystemDnsResolver, UpstreamPoolManager, UpstreamTransportPool,
};
use ossyra_domain::{
    ActorRef, AdvisoryAction, Application, ApplicationId, CircuitBreakerConfig, ConfigOrigin,
    ConnectionPoolLimits, ForwardedHeaderPolicy, HardEnforcementActionSpec, HeaderPolicy,
    HealthCheckConfig, HostPattern, HttpMethod, InspectionMatcher, InspectionRule,
    InspectionTarget, ListenerId, ListenerLimits, ListenerRuntimePolicy, ListenerTimeouts,
    LoadBalancingStrategy, NormalizedPath, PathMatcher, PolicyActionSpec, PolicyCondition,
    PolicyLifecycleState, PolicyRuntimeFailureMode, PolicyScope, PolicyVersion, PolicyVersionId,
    Provenance, RateLimitKey, RateLimitOverflowPolicy, ResourceSensitivity, RetryPolicy, RiskClass,
    Route, RouteId, SecurityEventCategory, SecurityPolicy, SecurityPolicyId, Severity,
    Sha256Digest, SsrfPolicy, Timestamp, Upstream, UpstreamHost, UpstreamId,
    UpstreamResponseLimits, UpstreamScheme, UpstreamTarget, UpstreamTimeouts,
};
use ossyra_policy::{AppliedRateLimit, SnapshotCompileInput, SnapshotCompiler, SnapshotPublisher};
use ossyra_telemetry::{
    DataPlaneHealthView, RedactionRules, TelemetryConfig, TelemetryDropCounters, TelemetryMetrics,
    telemetry_channel_with_counters,
};
use ossyra_test_harness::{RawHttpClient, TestUpstream, TestUpstreamConfig};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_epoch_millis(secs * 1_000)
}

fn make_http_upstream(name: &str, addr: SocketAddr) -> Upstream {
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
        timeouts: UpstreamTimeouts::default(),
        response_limits: UpstreamResponseLimits::default(),
        pool_limits: ConnectionPoolLimits::default(),
        tls_client_config: None,
        origin: ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        },
        provenance: Provenance::Declared,
    }
}

fn make_app(slug: &str, host: &str, default_upstream_id: UpstreamId) -> Application {
    Application {
        id: ApplicationId::new(),
        slug: slug.to_owned(),
        display_name: slug.to_owned(),
        description: None,
        hosts: vec![HostPattern::parse(host).unwrap()],
        default_upstream_id: Some(default_upstream_id),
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
    prefix: &str,
    methods: &[HttpMethod],
) -> Route {
    Route {
        id: RouteId::new(),
        application_id: app_id,
        name: "route".to_owned(),
        hosts: Vec::new(),
        path_matcher: PathMatcher::Prefix(NormalizedPath::parse(prefix).unwrap()),
        methods: methods.iter().cloned().collect(),
        upstream_id,
        path_rewrite: None,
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
    provenance: Provenance,
    action: PolicyActionSpec,
    conditions: Vec<PolicyCondition>,
) -> (SecurityPolicy, PolicyVersion) {
    let policy_id = SecurityPolicyId::new();
    let version_id = PolicyVersionId::new();
    let policy = SecurityPolicy {
        id: policy_id,
        name: "inspect".to_owned(),
        rationale: "p2-test".to_owned(),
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
        provenance,
        evidence: Vec::new(),
        proposed_by: ActorRef::new("operator", "alice"),
        approval: None,
        simulation_report_id: None,
        content_digest: Sha256Digest::compute("ossyra.policy.v1", b"inspect"),
        created_at: ts(100),
    };
    (policy, version)
}

#[tokio::test]
async fn header_query_path_inspection_blocks_malicious_payload_with_zero_upstream_hits() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let up = make_http_upstream("backend", upstream.addr());
    let app = make_app("api", "inspect.ossyra.test", up.id);
    let route = make_route(app.id, up.id, "/api", &[HttpMethod::Get, HttpMethod::Post]);

    let (query_pol, query_ver) = make_policy(
        PolicyScope::Route(route.id),
        100,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "sqli-query".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::QueryString,
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("union+select".to_owned()),
        })],
    );
    let (hdr_pol, hdr_ver) = make_policy(
        PolicyScope::Route(route.id),
        90,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "bad-user-agent".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::HeaderValue {
                name: "User-Agent".to_owned(),
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("sqlmap".to_owned()),
        })],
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
            policies: vec![(query_pol, query_ver), (hdr_pol, hdr_ver)],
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

    // 1. Malicious query string -> 403, 0 upstream hits.
    let r_q = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/search?q=1+UnIoN+SeLeCt+1 HTTP/1.1\r\nHost: inspect.ossyra.test\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_q.status_code, Some(403));

    // 2. Malicious header -> 403, 0 upstream hits.
    let r_h = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/search HTTP/1.1\r\nHost: inspect.ossyra.test\r\nUser-Agent: SQLMap/1.7\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_h.status_code, Some(403));

    // 2b. A non-UTF8 obs-text byte (\x80) must never slip past inspection: HTTP/1 framing rejects
    // it fail-closed (400) before policy evaluation. Policy-level byte matching covers HTTP/2.
    let r_obs = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/search HTTP/1.1\r\nHost: inspect.ossyra.test\r\nUser-Agent: SQLMap/1.7\x80\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_obs.status_code, Some(400));
    assert_eq!(upstream.captured_requests().len(), 0);

    // 3. Clean request -> 200 OK.
    let r_ok = RawHttpClient::send_tcp(
        handle.addr(),
        b"GET /api/search?q=shoes HTTP/1.1\r\nHost: inspect.ossyra.test\r\nUser-Agent: OssyraTest/1.0\r\nConnection: close\r\n\r\n",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_ok.status_code, Some(200));
    assert_eq!(upstream.captured_requests().len(), 1);

    handle.shutdown().await;
    upstream.shutdown().await;
}

#[tokio::test]
async fn bounded_body_prefix_inspection_blocks_malicious_allows_2mib_stream_and_emits_advisory() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let up = make_http_upstream("backend", upstream.addr());
    let app = make_app("api", "body.ossyra.test", up.id);
    let route = make_route(app.id, up.id, "/upload", &[HttpMethod::Post]);

    // Enforced Deny on forbidden pattern in first 4 KiB of body.
    let (deny_pol, deny_ver) = make_policy(
        PolicyScope::Route(route.id),
        100,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "forbidden-body-signature".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 4096,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("<script>alert(".to_owned()),
        })],
    );

    // Advisory Inferred policy on body prefix (must allow traffic while emitting SecurityEvent!).
    let (adv_pol, adv_ver) = make_policy(
        PolicyScope::Route(route.id),
        50,
        Provenance::Inferred,
        PolicyActionSpec::Advisory(AdvisoryAction::EmitSecurityEvent {
            category: SecurityEventCategory::PolicyViolation,
            severity: Severity::Low,
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 4096,
            },
            matcher: InspectionMatcher::StartsWith("OSSYRA-STREAM:".to_owned()),
        })],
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
            policies: vec![(deny_pol, deny_ver), (adv_pol, adv_ver)],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let publisher = SnapshotPublisher::new(snapshot, 2);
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
        metrics,
        health,
    )
    .await
    .unwrap();

    // 1. Forbidden body prefix -> 403 Forbidden, 0 upstream hits!
    let r_bad = RawHttpClient::send_tcp(
        handle.addr(),
        b"POST /upload?secret=abc HTTP/1.1\r\nHost: body.ossyra.test\r\nContent-Length: 31\r\nConnection: close\r\n\r\nhello <ScRiPt>ALERT(1)</script>",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(r_bad.status_code, Some(403));
    assert_eq!(upstream.captured_requests().len(), 0);

    // 2. Clean 2 MiB streamed body starting with advisory prefix -> 200 OK, exact SHA-256 parity,
    //    and redacted advisory SecurityEvent emitted!
    let mut payload = b"OSSYRA-STREAM:".to_vec();
    payload.resize(2 * 1024 * 1024, b'A');
    let expected_sha: [u8; 32] = Sha256::digest(&payload).into();

    let mut tcp = TcpStream::connect(handle.addr()).await.unwrap();
    let head = format!(
        "POST /upload?token=topsecret HTTP/1.1\r\nHost: body.ossyra.test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    tcp.write_all(head.as_bytes()).await.unwrap();
    for chunk in payload.chunks(32 * 1024) {
        tcp.write_all(chunk).await.unwrap();
    }
    let mut resp_bytes = Vec::new();
    tcp.read_to_end(&mut resp_bytes).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp_bytes);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 "),
        "clean 2 MiB upload must succeed, got: {}",
        &resp_str[..resp_str.len().min(120)]
    );

    let captured = upstream.captured_requests();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].body_len, payload.len());
    assert_eq!(captured[0].body_sha256, expected_sha);

    let (_traffic_rx, mut security_rx) = consumer.into_split();
    let mut saw_deny = false;
    let mut saw_advisory = false;
    while let Ok(ev) = security_rx.try_recv() {
        if let Some(p) = &ev.path {
            assert!(!p.contains("topsecret") && !p.contains("abc"));
        }
        if ev.action == "deny" {
            saw_deny = true;
        }
        if ev.action == "advisory" {
            saw_advisory = true;
        }
    }
    assert!(saw_deny, "expected deny SecurityEvent");
    assert!(saw_advisory, "expected advisory SecurityEvent");

    handle.shutdown().await;
    upstream.shutdown().await;
}

#[test]
fn rate_limiter_and_transport_pool_prune_inactive_entries() {
    // 1. RateLimiter::prune_inactive removes retired policy versions.
    let limiter = RateLimiter::new();
    let now = Instant::now();
    let active_vid = PolicyVersionId::new();
    let retired_vid = PolicyVersionId::new();
    let mk_rule = |vid: PolicyVersionId| AppliedRateLimit {
        policy_id: SecurityPolicyId::new(),
        version_id: vid,
        scope: PolicyScope::Global,
        limit: 10,
        window_secs: 60,
        burst: 10,
        key: RateLimitKey::Global,
        max_tracked_keys: 16,
        overflow_policy: RateLimitOverflowPolicy::BoundedOverflowBucket,
    };
    let ctx = RateLimitRequestContext {
        application_id: None,
        route_id: None,
        client_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        trusted_identity: None,
        trusted_tenant: None,
        headers: &[],
    };
    assert_eq!(
        limiter.check(&mk_rule(active_vid), &ctx, now),
        RateLimitDecision::Allow
    );
    assert_eq!(
        limiter.check(&mk_rule(retired_vid), &ctx, now),
        RateLimitDecision::Allow
    );
    assert_eq!(limiter.tracked_rule_count(), 2);

    let active_set = HashSet::from([active_vid]);
    let pruned = limiter.prune_inactive(&active_set);
    assert_eq!(pruned, 1);
    assert_eq!(limiter.tracked_rule_count(), 1);

    // 2. UpstreamTransportPool::prune_inactive removes retired upstream pools.
    let pool =
        UpstreamTransportPool::new(Arc::new(SsrfPolicy::default()), Arc::new(SystemDnsResolver));
    let up1 = make_http_upstream(
        "u1",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18081),
    );
    let up2 = make_http_upstream(
        "u2",
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18082),
    );
    pool.get_or_build(&up1, &up1.targets[0], None).unwrap();
    pool.get_or_build(&up2, &up2.targets[0], None).unwrap();
    assert_eq!(pool.cached_pool_count(), 2);

    let pruned_pools = pool.prune_inactive(&HashSet::new());
    assert_eq!(pruned_pools, 2);
    assert_eq!(pool.cached_pool_count(), 0);

    // 3. UpstreamPoolManager::prune_inactive removes retired upstream circuit-breaker state.
    let mgr = UpstreamPoolManager::new();
    let _ = mgr.select_target(&up1, now).unwrap();
    let _ = mgr.select_target(&up2, now).unwrap();
    assert_eq!(mgr.tracked_upstream_count(), 2);
    assert_eq!(mgr.prune_inactive(&HashSet::from([up1.id])), 1);
    assert_eq!(mgr.tracked_upstream_count(), 1);
}

#[tokio::test]
async fn body_inspection_deny_does_not_charge_route_rate_limit_bucket() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();

    let up = make_http_upstream("api", upstream.addr());
    let app = make_app("api", "rl-body.ossyra.test", up.id);
    let route = make_route(app.id, up.id, "/upload", &[HttpMethod::Post]);
    let listener_id = ListenerId::new();

    // Tight Route RateLimit (burst=1, limit=1/60s) + Route BoundedBodyPrefix Deny.
    let (route_rl_pol, route_rl_ver) = make_policy(
        PolicyScope::Route(route.id),
        10,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
            limit: 1,
            window_secs: 60,
            burst: 1,
            key: RateLimitKey::Route,
            max_tracked_keys: 16,
            overflow_policy: RateLimitOverflowPolicy::FailClosed,
        }),
        vec![],
    );
    let (body_deny_pol, body_deny_ver) = make_policy(
        PolicyScope::Route(route.id),
        50,
        Provenance::Declared,
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "body-blocked".to_owned(),
            pinned_emergency: false,
        }),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 1024,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("malicious".to_owned()),
        })],
    );

    let snapshot = SnapshotCompiler::compile(
        SnapshotCompileInput {
            applications: vec![app],
            routes: vec![route],
            upstreams: vec![up],
            policies: vec![(route_rl_pol, route_rl_ver), (body_deny_pol, body_deny_ver)],
            listeners: vec![ListenerRuntimePolicy {
                listener_id,
                tls: None,
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            }],
            ..Default::default()
        },
        1,
        ts(100),
    )
    .unwrap();
    let publisher = SnapshotPublisher::new(snapshot, 4);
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

    // Send 3 malicious POSTs: all MUST return 403 and MUST NOT consume the Route rate-limit token.
    for _ in 0..3 {
        let resp = RawHttpClient::send_tcp(
            handle.addr(),
            b"POST /upload HTTP/1.1\r\nHost: rl-body.ossyra.test\r\nContent-Length: 14\r\nConnection: close\r\n\r\nbody malicious",
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(resp.status_code, Some(403));
    }
    assert_eq!(upstream.captured_requests().len(), 0);

    // Next clean POST MUST still succeed (200 OK) because the 1-token Route bucket was NOT charged!
    let clean_ok = RawHttpClient::send_tcp(
        handle.addr(),
        b"POST /upload HTTP/1.1\r\nHost: rl-body.ossyra.test\r\nContent-Length: 10\r\nConnection: close\r\n\r\nbody clean",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(clean_ok.status_code, Some(200));

    // Subsequent clean POST MUST now hit 429 Too Many Requests (proving Route RL is active).
    let clean_rl = RawHttpClient::send_tcp(
        handle.addr(),
        b"POST /upload HTTP/1.1\r\nHost: rl-body.ossyra.test\r\nContent-Length: 10\r\nConnection: close\r\n\r\nbody clean",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(clean_rl.status_code, Some(429));

    handle.shutdown().await;
    upstream.shutdown().await;
}

/// Encodings an application would undo must not let a request slip past a deny rule.
#[tokio::test]
async fn deny_rules_cannot_be_dodged_by_encoding_or_small_chunks() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let up = make_http_upstream("backend", upstream.addr());
    let app = make_app("api", "inspect.ossyra.test", up.id);
    let route = make_route(app.id, up.id, "/", &[HttpMethod::Get, HttpMethod::Post]);
    let deny = |target, pattern: &str| {
        make_policy(
            PolicyScope::Route(route.id),
            100,
            Provenance::Declared,
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "blocked".to_owned(),
                pinned_emergency: false,
            }),
            vec![PolicyCondition::Inspect(InspectionRule {
                target,
                matcher: InspectionMatcher::ContainsAsciiCaseInsensitive(pattern.to_owned()),
            })],
        )
    };
    let policies = vec![
        deny(InspectionTarget::Path, "admin"),
        deny(InspectionTarget::Path, ".env"),
        deny(InspectionTarget::Path, "my secret"),
        deny(InspectionTarget::QueryString, "union select"),
        deny(
            InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 65_536,
            },
            "drop table",
        ),
    ];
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
            policies,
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

    let addr = handle.addr();
    let status = async |method: &str, target: &str, headers: &str, body: &str| {
        let length = if method == "POST" && !headers.contains("chunked") {
            format!("Content-Length: {}\r\n", body.len())
        } else {
            String::new()
        };
        let raw = format!(
            "{method} {target} HTTP/1.1\r\nHost: inspect.ossyra.test\r\n{headers}{length}Connection: close\r\n\r\n{body}"
        );
        RawHttpClient::send_tcp(addr, raw.as_bytes(), Duration::from_secs(10))
            .await
            .unwrap()
            .status_code
    };

    for path in [
        "/%61dmin",
        "/ad%6Din",
        "/%2eenv",
        "/x/%2E%65nv",
        "/my%20secret",
    ] {
        assert_eq!(status("GET", path, "", "").await, Some(403), "{path}");
    }
    assert_eq!(status("GET", "/?q=union%20select", "", "").await, Some(403));

    let form = "Content-Type: application/x-www-form-urlencoded; charset=utf-8\r\n";
    for body in ["q=drop+table", "q=drop%20table"] {
        assert_eq!(status("POST", "/", form, body).await, Some(403), "{body}");
    }
    assert_eq!(
        status("POST", "/", "Content-Encoding: gzip\r\n", "opaque").await,
        Some(415),
        "a compressed body cannot be inspected, so it must not pass"
    );
    let twice = "Content-Type: text/plain\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    assert_eq!(status("POST", "/", twice, "q=drop+table").await, Some(403));
    assert_eq!(upstream.captured_requests().len(), 0);

    let tiny_chunks = format!("{}0\r\n\r\n", "1\r\na\r\n".repeat(1_500));
    assert_eq!(
        status("POST", "/", "Transfer-Encoding: chunked\r\n", &tiny_chunks).await,
        Some(200),
        "a benign upload in many small chunks is allowed"
    );

    handle.shutdown().await;
    upstream.shutdown().await;
}

/// Observe-only body rules must never change what happens to a request.
#[tokio::test]
async fn advisory_body_rules_never_block_a_compressed_body() {
    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .unwrap();
    let listener_id = ListenerId::new();
    let up = make_http_upstream("backend", upstream.addr());
    let app = make_app("api", "inspect.ossyra.test", up.id);
    let route = make_route(app.id, up.id, "/", &[HttpMethod::Post]);
    let observe = make_policy(
        PolicyScope::Route(route.id),
        100,
        Provenance::Declared,
        PolicyActionSpec::Advisory(AdvisoryAction::ObserveOnly),
        vec![PolicyCondition::Inspect(InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: 1024,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("anything".to_owned()),
        })],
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
            policies: vec![observe],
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

    let response = RawHttpClient::send_tcp(
        handle.addr(),
        b"POST / HTTP/1.1\r\nHost: inspect.ossyra.test\r\nContent-Encoding: gzip\r\nContent-Length: 6\r\nConnection: close\r\n\r\nopaque",
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert_eq!(response.status_code, Some(200));

    handle.shutdown().await;
    upstream.shutdown().await;
}
