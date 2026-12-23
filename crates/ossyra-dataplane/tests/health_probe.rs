//! Active health checks must not let one slow upstream delay the others.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ossyra_dataplane::{DataPlaneConfig, DataPlaneServer, DnsResolver, ListenerTlsMode};
use ossyra_domain::{
    CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits, ForwardedHeaderPolicy,
    HealthCheckConfig, ListenerId, ListenerLimits, ListenerRuntimePolicy, ListenerTimeouts,
    LoadBalancingStrategy, Provenance, SsrfPolicy, Timestamp, Upstream, UpstreamHost, UpstreamId,
    UpstreamResponseLimits, UpstreamScheme, UpstreamTarget, UpstreamTimeouts,
};
use ossyra_policy::{SnapshotCompileInput, SnapshotCompiler, SnapshotPublisher};
use ossyra_telemetry::{
    DataPlaneHealthView, RedactionRules, TelemetryConfig, TelemetryDropCounters, TelemetryMetrics,
    telemetry_channel_with_counters,
};

/// A name lookup that never finishes.
struct HangingDns;

impl DnsResolver for HangingDns {
    fn resolve(
        &self,
        _host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + '_>> {
        Box::pin(std::future::pending())
    }
}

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

#[tokio::test]
async fn a_hanging_upstream_does_not_delay_checks_of_the_others() {
    let dead_addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut dead = make_http_upstream("dead", dead_addr);
    dead.health_check.interval_ms = 100;
    dead.health_check.timeout_ms = 200;
    let dead_id = dead.id.to_string();

    let mut hanging = make_http_upstream("hanging", dead_addr);
    hanging.targets[0].host = UpstreamHost::Hostname("slow.ossyra.test".to_owned());
    hanging.health_check.interval_ms = 100;
    hanging.health_check.timeout_ms = 60_000;

    let listener_id = ListenerId::new();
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
            upstreams: vec![dead, hanging],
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
            shutdown_drain_timeout: Duration::from_secs(1),
            redaction_rules: RedactionRules::default(),
            dns_resolver: Some(Arc::new(HangingDns)),
            upstream_tls_override: None,
        },
        publisher.reader(),
        emitter,
        metrics,
        Arc::clone(&health),
    )
    .await
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    while !health
        .upstream_health()
        .iter()
        .any(|(id, healthy, _)| *id == dead_id && *healthy == 0)
    {
        assert!(
            Instant::now() < deadline,
            "the dead upstream was never reported"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    handle.shutdown().await;
}
