use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use hyper::client::conn::{http1 as h1_client, http2 as h2_client};
use hyper_util::rt::{TokioExecutor, TokioIo};
use ossyra::{CliCommand, OssyraRuntime, RuntimeConfig, execute_command, parse_args};
use ossyra_admin::{AdminConfig, AdminError, AdminServer, AdminTransport};
use ossyra_controlplane::{ControlPlaneService, StaticProxyConfig};
use ossyra_dataplane::{ShutdownOutcome, TlsCertStore};
use ossyra_domain::{
    Application, ApplicationId, BootstrapConfig, CircuitBreakerConfig, ConfigOrigin,
    ConnectionPoolLimits, ForwardedHeaderPolicy, HeaderPolicy, HealthCheckConfig, HostPattern,
    HttpMethod, ListenerBootstrapConfig, ListenerConfig, ListenerId, ListenerLimits,
    ListenerProtocols, ListenerRuntimePolicy, ListenerTimeouts, LoadBalancingStrategy,
    NormalizedPath, PathMatcher, Provenance, ResourceSensitivity, RetryPolicy, Route, RouteId,
    SecretBytes, SecretError, SecretReader, SecretRef, SecretScope, Timestamp, Upstream,
    UpstreamHost, UpstreamId, UpstreamResponseLimits, UpstreamScheme, UpstreamTarget,
    UpstreamTimeouts,
};
use ossyra_storage::SqliteStorage;
use ossyra_telemetry::{DataPlaneHealthView, TelemetryMetrics};
use ossyra_test_harness::{TestTlsPki, TestUpstream, TestUpstreamConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

fn ts(secs: i64) -> Timestamp {
    Timestamp::from_epoch_millis(secs * 1_000)
}

struct StaticDns(Vec<IpAddr>);

impl ossyra_dataplane::DnsResolver for StaticDns {
    fn resolve(
        &self,
        _host: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<Vec<IpAddr>>> + Send + '_>,
    > {
        let ips = self.0.clone();
        Box::pin(async move { Ok(ips) })
    }
}

struct StaticSecretReader {
    scope: SecretScope,
    expected_ref: String,
    value: Vec<u8>,
}

impl SecretReader for StaticSecretReader {
    fn allowed_scope(&self) -> SecretScope {
        self.scope
    }

    fn read_secret(&self, secret_ref: &SecretRef) -> Result<SecretBytes, SecretError> {
        if secret_ref.as_str() == self.expected_ref {
            Ok(SecretBytes::new(self.value.clone()))
        } else {
            Err(SecretError::NotFound(secret_ref.to_string()))
        }
    }
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ossyra-e2e-{prefix}-{}",
        ossyra_domain::SnapshotId::new()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn uds_request(
    socket_path: &Path,
    method: Method,
    path: &str,
    body: Option<String>,
) -> (StatusCode, String) {
    let stream = UnixStream::connect(socket_path).await.expect("connect uds");
    let (mut sender, conn) = h1_client::handshake(TokioIo::new(stream))
        .await
        .expect("uds h1 handshake");
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = match body {
        Some(b) => Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(b)))
            .unwrap(),
        None => Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap(),
    };

    let resp = sender.send_request(req).await.expect("uds request");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    task.abort();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn full_stack_h1_h2_tls_uds_dynamic_route_audit_chain_and_graceful_shutdown() {
    let dir = temp_dir("fullstack");
    let db_path = dir.join("ossyra.db");
    let uds_path = dir.join("admin.sock");

    let upstream = TestUpstream::start(TestUpstreamConfig::default())
        .await
        .expect("start upstream");

    let pki = TestTlsPki::shared();
    let cert_store = Arc::new(
        TlsCertStore::from_der(pki.leaf_a.chain.clone(), pki.leaf_a.private_key_der()).unwrap(),
    );
    let server_cfg = Arc::new(ArcSwap::from(
        cert_store.server_config(&[b"h2", b"http/1.1"]).unwrap(),
    ));

    let listener_id = ListenerId::new();
    let up_id = UpstreamId::new();
    let app_id = ApplicationId::new();
    let route_id = RouteId::new();

    let static_config = StaticProxyConfig {
        listeners: vec![ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id: listener_id,
                name: "edge-tls".to_owned(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                protocols: ListenerProtocols::Http1AndHttp2,
            },
            runtime: ListenerRuntimePolicy {
                listener_id,
                tls: None,
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        }],
        trusted_proxies: Vec::new(),
        applications: vec![Application {
            id: app_id,
            slug: "demo".to_owned(),
            display_name: "Demo".to_owned(),
            description: None,
            hosts: vec![HostPattern::parse("api.ossyra.test").unwrap()],
            default_upstream_id: Some(up_id),
            metadata: BTreeMap::new(),
            origin: ConfigOrigin::StaticFile {
                source_path: "ossyra.toml".to_owned(),
            },
            provenance: Provenance::Declared,
            created_at: ts(100),
            updated_at: ts(100),
        }],
        routes: vec![Route {
            id: route_id,
            application_id: app_id,
            name: "initial".to_owned(),
            hosts: Vec::new(),
            path_matcher: PathMatcher::Exact(NormalizedPath::parse("/v1/initial").unwrap()),
            methods: BTreeSet::from([HttpMethod::Get]),
            upstream_id: up_id,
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
        }],
        upstreams: vec![Upstream {
            id: up_id,
            name: "backend".to_owned(),
            targets: vec![UpstreamTarget {
                host: UpstreamHost::LiteralIp(upstream.addr().ip()),
                port: upstream.addr().port(),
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
        }],
        intelligence_egress: None,
    };

    let mut initial_tls = BTreeMap::new();
    initial_tls.insert(
        listener_id,
        (
            cert_store,
            server_cfg,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ),
    );

    let ssrf_override = ossyra_domain::SsrfPolicy {
        bootstrap_allowed_loopback_cidrs: vec![
            ossyra_domain::IpCidr::v4(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap(),
        ],
        ..Default::default()
    };

    let runtime = OssyraRuntime::start(RuntimeConfig {
        bootstrap: BootstrapConfig::default(),
        static_config,
        db_path: Some(db_path.clone()),
        admin_transport: AdminTransport::UnixSocket {
            path: uds_path.clone(),
            allowed_uid: None,
        },
        static_config_path: None,
        tls_secrets: None,
        initial_tls,
        dns_resolver: Some(Arc::new(StaticDns(vec![upstream.addr().ip()]))),
        upstream_tls_override: None,
        ssrf_policy_override: Some(ssrf_override),
        shutdown_drain_timeout: Duration::from_secs(2),
    })
    .await
    .expect("start full-stack OssyraRuntime");

    let proxy_addr = runtime.proxy_addrs()[0].1;

    // 1. Verify UDS socket exists with strict 0600 permissions.
    let mode = std::fs::metadata(&uds_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "admin UDS socket must have 0600 permissions");

    // 2. Proxy HTTP/1.1 over TLS (200 OK) and smuggling blocked (400 Bad Request).
    let h1_cfg = pki.client_config(&[b"http/1.1"]).unwrap();
    let connector = tokio_rustls::TlsConnector::from(h1_cfg);
    {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let sn = rustls_pki_types::ServerName::try_from("api.ossyra.test").unwrap();
        let mut tls = connector.connect(sn, tcp).await.unwrap();
        tls.write_all(
            b"GET /v1/initial HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 200 "),
            "expected 200 OK, got: {text}"
        );
    }
    {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let sn = rustls_pki_types::ServerName::try_from("api.ossyra.test").unwrap();
        let mut tls = connector.connect(sn, tcp).await.unwrap();
        // Conflicting Content-Length + Transfer-Encoding smuggling attempt -> 400 Bad Request.
        tls.write_all(
            b"POST /v1/initial HTTP/1.1\r\nHost: api.ossyra.test\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 400 "),
            "expected 400 Bad Request on CL+TE smuggling, got: {text}"
        );
    }

    // 3. Proxy HTTP/2 over TLS ALPN (200 OK).
    {
        let h2_cfg = pki.client_config(&[b"h2"]).unwrap();
        let h2_conn = tokio_rustls::TlsConnector::from(h2_cfg);
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let sn = rustls_pki_types::ServerName::try_from("api.ossyra.test").unwrap();
        let tls = h2_conn.connect(sn, tcp).await.unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
        let (mut sender, conn) = h2_client::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("https://api.ossyra.test/v1/initial")
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        task.abort();
    }

    // 4. Query UDS /api/v1/status, /metrics, /api/v1/audit.
    let (st_code, st_body) = uds_request(&uds_path, Method::GET, "/api/v1/status", None).await;
    assert_eq!(st_code, StatusCode::OK);
    let st_json: serde_json::Value = serde_json::from_str(&st_body).unwrap();
    assert_eq!(st_json["snapshot_generation"], 1);

    let (m_code, m_body) = uds_request(&uds_path, Method::GET, "/metrics", None).await;
    assert_eq!(m_code, StatusCode::OK);
    assert!(m_body.contains("ossyra_requests_total"));

    let (a_code, a_body) = uds_request(&uds_path, Method::GET, "/api/v1/audit", None).await;
    assert_eq!(a_code, StatusCode::OK);
    let a_json: serde_json::Value = serde_json::from_str(&a_body).unwrap();
    let initial_audit_count = a_json["chain_status"]["record_count"].as_u64().unwrap();

    // 5. Dynamically register upstream + application + POST /api/v1/routes ->
    //    live proxy immediately routes to /v1/dynamic without restart!
    let dyn_up_id = UpstreamId::new();
    let dyn_up = Upstream {
        id: dyn_up_id,
        name: "dyn-backend".to_owned(),
        targets: vec![UpstreamTarget {
            host: UpstreamHost::Hostname("dyn-backend.ossyra.test".to_owned()),
            port: upstream.addr().port(),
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
        origin: ConfigOrigin::DynamicApi,
        provenance: Provenance::Declared,
    };
    let (up_code, up_body) = uds_request(
        &uds_path,
        Method::POST,
        "/api/v1/upstreams",
        Some(serde_json::to_string(&dyn_up).unwrap()),
    )
    .await;
    assert_eq!(
        up_code,
        StatusCode::CREATED,
        "POST /api/v1/upstreams failed: {up_body}"
    );

    let dyn_app_id = ApplicationId::new();
    runtime
        .control_plane()
        .upsert_dynamic_application(
            &ossyra_domain::ActorRef::new("operator", "test"),
            Application {
                id: dyn_app_id,
                slug: "demo-dyn".to_owned(),
                display_name: "Demo Dynamic".to_owned(),
                description: None,
                hosts: vec![HostPattern::parse("api.ossyra.test").unwrap()],
                default_upstream_id: Some(dyn_up_id),
                metadata: BTreeMap::new(),
                origin: ConfigOrigin::DynamicApi,
                provenance: Provenance::Declared,
                created_at: ts(100),
                updated_at: ts(100),
            },
        )
        .expect("upsert dynamic app");

    let dyn_route = Route {
        id: RouteId::new(),
        application_id: dyn_app_id,
        name: "dynamic-live".to_owned(),
        hosts: Vec::new(),
        path_matcher: PathMatcher::Exact(NormalizedPath::parse("/v1/dynamic").unwrap()),
        methods: BTreeSet::from([HttpMethod::Get]),
        upstream_id: dyn_up_id,
        path_rewrite: None,
        allow_encoded_slashes: false,
        header_policy: HeaderPolicy::default(),
        timeouts: None,
        retry_policy: RetryPolicy::default(),
        sensitivity: ResourceSensitivity::Standard,
        origin: ConfigOrigin::DynamicApi,
        provenance: Provenance::Declared,
        enabled: true,
    };
    let (post_code, post_body) = uds_request(
        &uds_path,
        Method::POST,
        "/api/v1/routes",
        Some(serde_json::to_string(&dyn_route).unwrap()),
    )
    .await;
    assert_eq!(
        post_code,
        StatusCode::CREATED,
        "POST /api/v1/routes failed: {post_body}"
    );

    // Immediately hit /v1/dynamic over TLS H1 without restart -> 200 OK!
    {
        let tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let sn = rustls_pki_types::ServerName::try_from("api.ossyra.test").unwrap();
        let mut tls = connector.connect(sn, tcp).await.unwrap();
        tls.write_all(
            b"GET /v1/dynamic HTTP/1.1\r\nHost: api.ossyra.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 200 "),
            "dynamic route must be immediately live, got: {text}"
        );
    }

    // Verify audit chain grew and verifies OK.
    let (a2_code, a2_body) = uds_request(&uds_path, Method::GET, "/api/v1/audit", None).await;
    assert_eq!(a2_code, StatusCode::OK);
    let a2_json: serde_json::Value = serde_json::from_str(&a2_body).unwrap();
    assert!(a2_json["chain_status"]["record_count"].as_u64().unwrap() > initial_audit_count);

    // 6. Graceful shutdown drains cleanly.
    let outcomes = runtime.shutdown_graceful(Duration::from_secs(2)).await;
    assert!(
        outcomes
            .iter()
            .all(|o| *o == ShutdownOutcome::DrainedCleanly)
    );
    upstream.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn loopback_http_admin_enforces_bind_auth_host_and_csrf_guards() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let metrics = Arc::new(TelemetryMetrics::default());
    let health = DataPlaneHealthView::new(Arc::clone(&metrics));
    let cp = Arc::new(
        ControlPlaneService::bootstrap(
            BootstrapConfig::default(),
            StaticProxyConfig::default(),
            storage,
            None,
            health,
        )
        .unwrap(),
    );

    let token_ref = SecretRef::parse("env://OSSYRA_ADMIN_TOKEN").unwrap();
    let secrets: Arc<dyn SecretReader> = Arc::new(StaticSecretReader {
        scope: SecretScope::AdminToken,
        expected_ref: token_ref.as_str().to_owned(),
        value: b"super-secret-admin-token-123".to_vec(),
    });

    // 1. Non-loopback bind MUST be rejected fail-closed!
    let bad_bind = AdminServer::start(
        AdminConfig {
            transport: AdminTransport::LoopbackHttp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                token_ref: token_ref.clone(),
                secret_reader: Arc::clone(&secrets),
            },
            static_config_path: None,
            max_body_bytes: 1024 * 1024,
        },
        Arc::clone(&cp),
        Arc::clone(&metrics),
    )
    .await;
    assert!(matches!(
        bad_bind,
        Err(AdminError::NonLoopbackBindForbidden(_))
    ));

    // 2. Valid loopback HTTP admin server.
    let handle = AdminServer::start(
        AdminConfig {
            transport: AdminTransport::LoopbackHttp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                token_ref,
                secret_reader: secrets,
            },
            static_config_path: None,
            max_body_bytes: 1024 * 1024,
        },
        cp,
        metrics,
    )
    .await
    .expect("start loopback HTTP admin");
    let addr = handle.http_addr().unwrap();

    let send_raw = |raw: &'static [u8]| async move {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(raw).await.unwrap();
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    };

    // Missing token -> 401.
    let r_missing =
        send_raw(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await;
    assert!(r_missing.starts_with("HTTP/1.1 401 "), "got: {r_missing}");

    // Wrong token -> 401.
    let r_wrong = send_raw(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrong\r\nConnection: close\r\n\r\n").await;
    assert!(r_wrong.starts_with("HTTP/1.1 401 "), "got: {r_wrong}");

    // Bad Host header (DNS rebinding attempt) -> 400/403.
    let r_bad_host = send_raw(b"GET /api/v1/health HTTP/1.1\r\nHost: evil.attacker.test\r\nAuthorization: Bearer super-secret-admin-token-123\r\nConnection: close\r\n\r\n").await;
    assert!(
        r_bad_host.starts_with("HTTP/1.1 400 ") || r_bad_host.starts_with("HTTP/1.1 403 "),
        "got: {r_bad_host}"
    );

    // Cross-origin Origin header (CSRF guard) -> 403.
    let r_csrf = send_raw(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.test\r\nAuthorization: Bearer super-secret-admin-token-123\r\nConnection: close\r\n\r\n").await;
    assert!(r_csrf.starts_with("HTTP/1.1 403 "), "got: {r_csrf}");

    // Valid token + loopback Host -> 200 OK.
    let r_ok = send_raw(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer super-secret-admin-token-123\r\nConnection: close\r\n\r\n").await;
    assert!(r_ok.starts_with("HTTP/1.1 200 "), "got: {r_ok}");

    handle.shutdown().await;
}

#[tokio::test]
async fn cli_init_validate_and_backup_subcommands_work() {
    let dir = temp_dir("cli");
    let bootstrap_path = dir.join("bootstrap.toml");
    let config_path = dir.join("ossyra.toml");
    let db_path = dir.join("state.db");
    let backup_path = dir.join("backup.db");

    let init_cmd = parse_args(["ossyra", "init", "--dir", dir.to_str().unwrap()]).unwrap();
    assert!(matches!(init_cmd, CliCommand::Init { .. }));
    execute_command(init_cmd).await.expect("init succeeds");
    assert!(bootstrap_path.exists());
    assert!(config_path.exists());

    let validate_cmd = parse_args([
        "ossyra",
        "validate",
        "--bootstrap",
        bootstrap_path.to_str().unwrap(),
        "--config",
        config_path.to_str().unwrap(),
    ])
    .unwrap();
    execute_command(validate_cmd)
        .await
        .expect("validate succeeds on scaffolded config");

    // Create a DB and run online backup.
    let _storage = SqliteStorage::open(&db_path).unwrap();
    let backup_cmd = parse_args([
        "ossyra",
        "backup",
        "--db",
        db_path.to_str().unwrap(),
        "--out",
        backup_path.to_str().unwrap(),
    ])
    .unwrap();
    execute_command(backup_cmd).await.expect("backup succeeds");
    assert!(backup_path.exists());
    let mode = std::fs::metadata(&backup_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "backup DB must have 0600 permissions");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn admin_rejects_non_utf8_origin_missing_content_type_and_returns_policy_ids() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let metrics = Arc::new(TelemetryMetrics::default());
    let health = DataPlaneHealthView::new(Arc::clone(&metrics));
    let cp = Arc::new(
        ControlPlaneService::bootstrap(
            BootstrapConfig::default(),
            StaticProxyConfig::default(),
            storage,
            None,
            health,
        )
        .unwrap(),
    );

    let token_ref = SecretRef::parse("env://OSSYRA_ADMIN_TOKEN").unwrap();
    let secrets: Arc<dyn SecretReader> = Arc::new(StaticSecretReader {
        scope: SecretScope::AdminToken,
        expected_ref: token_ref.as_str().to_owned(),
        value: b"tok-123".to_vec(),
    });

    let handle = AdminServer::start(
        AdminConfig {
            transport: AdminTransport::LoopbackHttp {
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                token_ref,
                secret_reader: secrets,
            },
            static_config_path: None,
            max_body_bytes: 1024 * 1024,
        },
        cp,
        metrics,
    )
    .await
    .unwrap();
    let addr = handle.http_addr().unwrap();

    // 1. Non-UTF8 Origin header MUST be rejected with 403 Forbidden.
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let mut raw = b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-123\r\nOrigin: ".to_vec();
        raw.extend_from_slice(&[0xff, 0xfe]);
        raw.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
        tcp.write_all(&raw).await.unwrap();
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 403 "),
            "non-UTF8 Origin must return 403, got: {text}"
        );
    }

    // 2. Duplicate Authorization header MUST be rejected with 401.
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-123\r\nAuthorization: Bearer tok-123\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 401 "),
            "duplicate Authorization must return 401, got: {text}"
        );
    }

    // 3. POST /api/v1/routes without Content-Type: application/json MUST return 415.
    {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"POST /api/v1/routes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-123\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
        )
        .await
        .unwrap();
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 415 "),
            "missing Content-Type must return 415, got: {text}"
        );
    }

    // 4. POST /api/v1/policies returns accurate policy_id and policy_version_id.
    {
        let policy_id = ossyra_domain::SecurityPolicyId::new();
        let version_id = ossyra_domain::PolicyVersionId::new();
        let policy = ossyra_domain::SecurityPolicy {
            id: policy_id,
            name: "p1".to_owned(),
            rationale: "test".to_owned(),
            scope: ossyra_domain::PolicyScope::Global,
            active_version_id: None,
            canary_version_id: None,
            last_known_good_version_id: None,
            risk_class: ossyra_domain::RiskClass::Low,
            runtime_failure_mode: ossyra_domain::PolicyRuntimeFailureMode::FailClosed,
            created_at: ts(100),
            updated_at: ts(100),
        };
        let initial_version = ossyra_domain::PolicyVersion {
            id: version_id,
            policy_id,
            version: 1,
            schema_version: 1,
            lifecycle_state: ossyra_domain::PolicyLifecycleState::Proposed,
            conditions: Vec::new(),
            action_spec: ossyra_domain::PolicyActionSpec::Advisory(
                ossyra_domain::AdvisoryAction::ObserveOnly,
            ),
            priority: 10,
            effective_from: None,
            expires_at: None,
            provenance: Provenance::Declared,
            evidence: Vec::new(),
            proposed_by: ossyra_domain::ActorRef::new("operator", "alice"),
            approval: None,
            simulation_report_id: None,
            content_digest: ossyra_domain::Sha256Digest::compute("ossyra.policy.v1", b"p1"),
            created_at: ts(100),
        };
        let body = serde_json::json!({
            "policy": policy,
            "initial_version": initial_version,
        })
        .to_string();

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let raw = format!(
            "POST /api/v1/policies HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-123\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        tcp.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 201 "),
            "expected 201, got: {text}"
        );
        let json_body = text.split("\r\n\r\n").nth(1).unwrap();
        let val: serde_json::Value = serde_json::from_str(json_body).unwrap();
        assert_eq!(val["policy_id"], policy_id.to_string());
        assert_eq!(val["policy_version_id"], version_id.to_string());
    }

    handle.shutdown().await;
}

#[tokio::test]
async fn runtime_fails_closed_on_missing_tls_bundle_and_cleans_up_admin_socket() {
    let dir = temp_dir("missing-tls");
    let uds_path = dir.join("nested").join("admin.sock");
    let listener_id = ListenerId::new();

    let static_config = StaticProxyConfig {
        listeners: vec![ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id: listener_id,
                name: "tls-required".to_owned(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                protocols: ListenerProtocols::Http1AndHttp2,
            },
            runtime: ListenerRuntimePolicy {
                listener_id,
                tls: Some(ossyra_domain::ListenerTlsConfig {
                    cert_ref: SecretRef::parse("systemd-cred://cert").unwrap(),
                    key_ref: SecretRef::parse("systemd-cred://key").unwrap(),
                    require_sni: true,
                }),
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        }],
        ..StaticProxyConfig::default()
    };

    let res = OssyraRuntime::start(RuntimeConfig {
        bootstrap: BootstrapConfig::default(),
        static_config,
        db_path: None,
        admin_transport: AdminTransport::UnixSocket {
            path: uds_path.clone(),
            allowed_uid: None,
        },
        static_config_path: None,
        tls_secrets: None,
        initial_tls: BTreeMap::new(),
        dns_resolver: None,
        upstream_tls_override: None,
        ssrf_policy_override: None,
        shutdown_drain_timeout: Duration::from_secs(2),
    })
    .await;

    assert!(
        matches!(res, Err(ossyra::RuntimeError::MissingTlsBundle(id)) if id == listener_id),
        "listener with tls configured MUST fail closed instead of downgrading to plaintext"
    );
    // Partial startup cleanup must have removed the UDS socket file.
    assert!(!uds_path.exists());
    // Created parent directory must have 0700 permissions.
    let parent_mode = std::fs::metadata(uds_path.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(parent_mode, 0o700);

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn backup_rejects_dangling_symlink_init_no_overwrite_and_status_rejects_non_loopback() {
    let dir = temp_dir("sec-cli");
    let db_path = dir.join("state.db");
    let dangling = dir.join("dangling.db");

    // 1. Dangling symlink at backup destination MUST be rejected.
    std::os::unix::fs::symlink(dir.join("nonexistent-target.db"), &dangling).unwrap();
    let storage = SqliteStorage::open(&db_path).unwrap();
    assert!(
        storage.backup_to(&dangling).is_err(),
        "backup_to must reject dangling symlinks"
    );

    // 2. ossyra init MUST NOT overwrite existing bootstrap.toml / ossyra.toml.
    let init_dir = dir.join("cfg");
    let cmd1 = parse_args(["ossyra", "init", "--dir", init_dir.to_str().unwrap()]).unwrap();
    execute_command(cmd1.clone())
        .await
        .expect("first init succeeds");
    assert!(
        execute_command(cmd1).await.is_err(),
        "second init must fail rather than overwriting existing config"
    );

    // 3. ossyra status MUST reject non-loopback --admin-url.
    let bad_status = parse_args([
        "ossyra",
        "status",
        "--admin-url",
        "http://evil.attacker.test:8081",
    ])
    .unwrap();
    assert!(execute_command(bad_status).await.is_err());

    let _ = std::fs::remove_dir_all(&dir);
}
