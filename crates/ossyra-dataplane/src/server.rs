//! Production edge reverse-proxy server wiring `SnapshotReader`, `ossyra-policy`, `RateLimiter`,
//! `UpstreamPoolManager`, `UpstreamTransportPool`, and non-blocking `TelemetryEmitter`.

use std::collections::HashMap;
use std::collections::{HashSet, VecDeque};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Uri, Version, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use ossyra_domain::{
    AdvisoryAction, ApplicationId, ForwardedHeaderStrategy, HttpMethod, ListenerId, ListenerLimits,
    ListenerTimeouts, MAX_BODY_INSPECT_BYTES, NormalizedPath, PolicyScope, PolicyVersionId,
    Provenance, RouteId, SecurityEventCategory, SecurityEventId, Severity, SsrfPolicy, Timestamp,
    Upstream, UpstreamId,
};
use ossyra_policy::{
    AppliedAdvisory, AppliedRateLimit, BodyInspectionAction, BodyInspectionOutcome,
    EvaluationDecision, EvaluationRequest, SnapshotReader, evaluate,
    evaluate_body_inspection_policies, evaluate_form_body_inspection_policies,
};
use ossyra_telemetry::{
    DataPlaneHealthView, PolicyDecisionAction, RedactionRules, SecurityEvent, TelemetryEmitter,
    TelemetryMetrics, TrafficEvent, UpstreamErrorReason,
};
use rustls::{ClientConfig, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::warn;

use crate::http_hygiene::{StrictH1Io, sanitize_response_headers, validate_and_sanitize_request};
use crate::rate_limit::{RateLimitDecision, RateLimitRequestContext, RateLimiter};
use crate::tls::{ConnectionContext, canonicalize_hostname, validate_sni_host_match};
use crate::transport::{
    BodyIdleTimeoutError, BoxBody, BoxError, DnsResolver, IdleTimeoutBody, SystemDnsResolver,
    TransportError, UpstreamTransport, UpstreamTransportPool,
};
use crate::upstream_pool::{UpstreamPoolError, UpstreamPoolManager};

/// Result of [`DataPlaneHandle::shutdown_graceful`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownOutcome {
    /// All in-flight connections drained cleanly before the deadline.
    DrainedCleanly,
    /// Drain deadline expired before all in-flight connections completed.
    DrainDeadlineExceeded,
}

/// Listener TLS mode (plaintext HTTP/1.1 or lock-free rotatable TLS ALPN).
#[derive(Clone)]
pub enum ListenerTlsMode {
    PlaintextHttp1,
    TlsAlpn {
        server_config: Arc<ArcSwap<ServerConfig>>,
        require_sni: bool,
    },
}

impl ListenerTlsMode {
    fn is_tls(&self) -> bool {
        matches!(self, Self::TlsAlpn { .. })
    }

    fn require_sni(&self) -> bool {
        match self {
            Self::PlaintextHttp1 => false,
            Self::TlsAlpn { require_sni, .. } => *require_sni,
        }
    }
}

/// Configuration for starting a [`DataPlaneServer`] listener.
pub struct DataPlaneConfig {
    pub listener_id: ListenerId,
    pub bind_addr: SocketAddr,
    pub tls: ListenerTlsMode,
    pub limits: ListenerLimits,
    pub timeouts: ListenerTimeouts,
    pub ssrf_policy: Arc<SsrfPolicy>,
    pub shutdown_drain_timeout: Duration,
    pub redaction_rules: RedactionRules,
    pub dns_resolver: Option<Arc<dyn DnsResolver>>,
    pub upstream_tls_override: Option<Arc<ClientConfig>>,
}

/// Running data-plane server handle.
pub struct DataPlaneHandle {
    addr: SocketAddr,
    accept_cancel: CancellationToken,
    force_cancel: CancellationToken,
    graceful_rx: Option<tokio::sync::oneshot::Receiver<GracefulShutdown>>,
    tracker: TaskTracker,
}

impl DataPlaneHandle {
    /// Returns the bound listener address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops accepting new connections and immediately cancels active tasks.
    pub async fn shutdown(mut self) {
        self.accept_cancel.cancel();
        self.force_cancel.cancel();
        let _ = self.graceful_rx.take();
        self.tracker.close();
        self.tracker.wait().await;
    }

    /// Stops accepting new connections and waits up to `drain_timeout` for in-flight
    /// requests to complete cleanly before force-cancelling remaining tasks.
    pub async fn shutdown_graceful(mut self, drain_timeout: Duration) -> ShutdownOutcome {
        self.accept_cancel.cancel();
        let outcome = if let Some(rx) = self.graceful_rx.take() {
            match tokio::time::timeout(drain_timeout, async move {
                if let Ok(graceful) = rx.await {
                    graceful.shutdown().await;
                }
            })
            .await
            {
                Ok(()) => ShutdownOutcome::DrainedCleanly,
                Err(_) => {
                    self.force_cancel.cancel();
                    ShutdownOutcome::DrainDeadlineExceeded
                }
            }
        } else {
            ShutdownOutcome::DrainedCleanly
        };
        self.tracker.close();
        self.tracker.wait().await;
        outcome
    }
}

impl Drop for DataPlaneHandle {
    fn drop(&mut self) {
        self.accept_cancel.cancel();
        self.force_cancel.cancel();
    }
}

struct SharedState {
    listener_id: ListenerId,
    is_tls: bool,
    require_sni: bool,
    limits: ListenerLimits,
    timeouts: ListenerTimeouts,
    snapshots: SnapshotReader,
    rate_limiter: RateLimiter,
    pool_mgr: UpstreamPoolManager,
    transport_pool: UpstreamTransportPool,
    upstream_tls_override: Option<Arc<ClientConfig>>,
    telemetry: TelemetryEmitter,
    redaction_rules: RedactionRules,
    metrics: Arc<TelemetryMetrics>,
    health: Arc<DataPlaneHealthView>,
    last_pruned_generation: AtomicU64,
    prune_lock: Mutex<()>,
}

/// Production edge data-plane server.
pub struct DataPlaneServer;

impl DataPlaneServer {
    /// Binds and starts the production edge data-plane listener.
    pub async fn start(
        config: DataPlaneConfig,
        snapshots: SnapshotReader,
        telemetry: TelemetryEmitter,
        metrics: Arc<TelemetryMetrics>,
        health: Arc<DataPlaneHealthView>,
    ) -> std::io::Result<DataPlaneHandle> {
        let listener = TcpListener::bind(config.bind_addr).await?;
        let addr = listener.local_addr()?;

        let initial_gen = snapshots.load().metadata.generation;
        health.set_snapshot_generation(initial_gen);

        let resolver = config
            .dns_resolver
            .unwrap_or_else(|| Arc::new(SystemDnsResolver));
        let mut effective_ssrf = (*config.ssrf_policy).clone();
        if !effective_ssrf.self_listeners.contains(&addr) {
            effective_ssrf.self_listeners.push(addr);
        }
        let transport_pool = UpstreamTransportPool::new(Arc::new(effective_ssrf), resolver);

        let shared = Arc::new(SharedState {
            listener_id: config.listener_id,
            is_tls: config.tls.is_tls(),
            require_sni: config.tls.require_sni(),
            limits: config.limits,
            timeouts: config.timeouts,
            snapshots,
            rate_limiter: RateLimiter::new(),
            pool_mgr: UpstreamPoolManager::new(),
            transport_pool,
            upstream_tls_override: config.upstream_tls_override,
            telemetry,
            redaction_rules: config.redaction_rules,
            metrics,
            health,
            last_pruned_generation: AtomicU64::new(initial_gen),
            prune_lock: Mutex::new(()),
        });

        let tls_mode = config.tls;
        let accept_cancel = CancellationToken::new();
        let force_cancel = CancellationToken::new();
        let graceful = GracefulShutdown::new();
        let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel();
        let tracker = TaskTracker::new();
        let loop_accept_cancel = accept_cancel.clone();
        let loop_force_cancel = force_cancel.clone();
        let accept_tracker = tracker.clone();

        tracker.spawn(probe_upstreams(Arc::clone(&shared), accept_cancel.clone()));
        tracker.spawn(async move {
            loop {
                tokio::select! {
                    () = loop_accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        // Accept errors such as running out of descriptors are transient: back off and
                        // keep the listener, rather than closing it until restart.
                        let Ok((stream, peer)) = res else {
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        };
                        let _ = stream.set_nodelay(true);
                        let state = Arc::clone(&shared);
                        let mode = tls_mode.clone();
                        let conn_cancel = loop_force_cancel.clone();
                        let conn_watcher = graceful.watcher();

                        accept_tracker.spawn(async move {
                            state.metrics.inc_active_connections();
                            let _conn_guard = ConnectionMetricGuard(Arc::clone(&state.metrics));

                            match mode {
                                ListenerTlsMode::PlaintextHttp1 => {
                                    let conn_ctx = ConnectionContext {
                                        peer_addr: peer,
                                        tls_sni: None,
                                        tls_version: None,
                                    };
                                    serve_strict_h1(
                                        stream,
                                        conn_ctx,
                                        state,
                                        conn_cancel,
                                        conn_watcher,
                                    )
                                    .await;
                                }
                                ListenerTlsMode::TlsAlpn { server_config, .. } => {
                                    let tls_timeout =
                                        Duration::from_millis(state.timeouts.tls_handshake_ms);
                                    let acceptor = TlsAcceptor::from(server_config.load_full());
                                    let tls_stream = tokio::select! {
                                        () = conn_cancel.cancelled() => return,
                                        res = tokio::time::timeout(tls_timeout, acceptor.accept(stream)) => {
                                            match res {
                                                Ok(Ok(s)) => s,
                                                _ => return,
                                            }
                                        }
                                    };
                                    let (_, server_conn) = tls_stream.get_ref();
                                    let conn_ctx = ConnectionContext {
                                        peer_addr: peer,
                                        tls_sni: server_conn
                                            .server_name()
                                            .and_then(canonicalize_hostname),
                                        tls_version: server_conn.protocol_version(),
                                    };

                                    if server_conn.alpn_protocol() == Some(&b"h2"[..]) {
                                        let io = TokioIo::new(tls_stream);
                                        let h2_state = Arc::clone(&state);
                                        let svc = service_fn(move |req: Request<Incoming>| {
                                            let st = Arc::clone(&h2_state);
                                            let ctx = conn_ctx.clone();
                                            async move {
                                                Ok::<_, Infallible>(
                                                    handle_request(req, ctx, st, None).await,
                                                )
                                            }
                                        });
                                        let mut h2_builder =
                                            http2::Builder::new(TokioExecutor::new());
                                        h2_builder.max_concurrent_streams(
                                            state.limits.h2_max_concurrent_streams,
                                        );
                                        h2_builder.max_header_list_size(
                                            u32::try_from(state.limits.max_total_header_bytes)
                                                .unwrap_or(u32::MAX),
                                        );
                                        let conn = h2_builder.serve_connection(io, svc);
                                        let watched = conn_watcher.watch(conn);
                                        tokio::select! {
                                            _ = watched => {}
                                            () = conn_cancel.cancelled() => {}
                                        }
                                    } else {
                                        serve_strict_h1(
                                            tls_stream,
                                            conn_ctx,
                                            state,
                                            conn_cancel,
                                            conn_watcher,
                                        )
                                        .await;
                                    }
                                }
                            }
                        });
                    }
                }
            }
            let _ = graceful_tx.send(graceful);
        });

        Ok(DataPlaneHandle {
            addr,
            accept_cancel,
            force_cancel,
            graceful_rx: Some(graceful_rx),
            tracker,
        })
    }
}

/// Probes every configured target on its own interval until the listener stops accepting.
/// Probes run independently, so a slow target delays nothing but itself.
async fn probe_upstreams(state: Arc<SharedState>, cancel: CancellationToken) {
    let mut next_due: HashMap<UpstreamId, Instant> = HashMap::new();
    let mut in_flight: HashSet<(UpstreamId, usize)> = HashSet::new();
    let mut probes: JoinSet<(UpstreamId, usize)> = JoinSet::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = cancel.cancelled() => return,
            Some(done) = probes.join_next() => {
                if let Ok(key) = done {
                    in_flight.remove(&key);
                }
                continue;
            }
            _ = tick.tick() => {}
        }
        let snapshot = state.snapshots.load();
        next_due.retain(|id, _| snapshot.upstreams.contains_key(id));
        state.metrics.retain_upstream_health(|id| {
            snapshot
                .upstreams
                .values()
                .any(|u| u.health_check.interval_ms != 0 && u.id.to_string() == id)
        });

        let now = Instant::now();
        for upstream in snapshot.upstreams.values() {
            let check = &upstream.health_check;
            // An interval of zero turns active checks off.
            if check.interval_ms == 0 {
                state.pool_mgr.clear_probes(upstream.id);
                next_due.remove(&upstream.id);
                continue;
            }
            if next_due.get(&upstream.id).is_some_and(|due| now < *due) {
                continue;
            }
            next_due.insert(
                upstream.id,
                now + Duration::from_millis(check.interval_ms.max(100)),
            );
            for index in 0..upstream.targets.len() {
                let key = (upstream.id, index);
                // A target still being probed is not probed again.
                if !in_flight.insert(key) {
                    continue;
                }
                let state = Arc::clone(&state);
                let upstream = upstream.clone();
                probes.spawn(async move {
                    probe_one(&state, &upstream, index).await;
                    key
                });
            }
        }
    }
}

async fn probe_one(state: &SharedState, upstream: &Upstream, index: usize) {
    let limit = Duration::from_millis(upstream.health_check.timeout_ms.max(1));
    let ok = state
        .transport_pool
        .probe(upstream, &upstream.targets[index], limit)
        .await;
    state.pool_mgr.record_probe(upstream, index, ok);
    let health = state
        .pool_mgr
        .health_snapshot(upstream, Instant::now(), now_timestamp());
    state.metrics.set_upstream_health(
        upstream.id.to_string(),
        health.healthy_targets,
        health.total_targets,
    );
}

struct ConnectionMetricGuard(Arc<TelemetryMetrics>);

impl Drop for ConnectionMetricGuard {
    fn drop(&mut self) {
        self.0.dec_active_connections();
    }
}

async fn serve_strict_h1<IO>(
    stream: IO,
    conn_ctx: ConnectionContext,
    state: Arc<SharedState>,
    conn_cancel: CancellationToken,
    conn_watcher: Watcher,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, write_half) = tokio::io::split(stream);
    let writer = Arc::new(tokio::sync::Mutex::new(write_half));
    let rejected: Arc<Mutex<Option<StatusCode>>> = Arc::new(Mutex::new(None));
    let head_timeout = Duration::from_millis(state.timeouts.header_read_ms);
    let keepalive_idle_timeout = Duration::from_millis(state.timeouts.keepalive_idle_ms);

    let strict_io = StrictH1Io::new(
        read_half,
        Arc::clone(&writer),
        state.limits,
        head_timeout,
        keepalive_idle_timeout,
        Arc::clone(&rejected),
    );
    let io = TokioIo::new(strict_io);

    let svc_rejected = Arc::clone(&rejected);
    let svc_state = Arc::clone(&state);
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&svc_state);
        let ctx = conn_ctx.clone();
        let rej = Arc::clone(&svc_rejected);
        async move { Ok::<_, Infallible>(handle_request(req, ctx, st, Some(rej)).await) }
    });

    let mut h1_builder = http1::Builder::new();
    h1_builder
        .timer(TokioTimer::new())
        .header_read_timeout(head_timeout)
        .max_headers(state.limits.max_header_count)
        .max_buf_size(state.limits.max_total_header_bytes.saturating_add(8 * 1024))
        .keep_alive(true);

    let conn = h1_builder.serve_connection(io, svc);
    let watched = conn_watcher.watch(conn);
    let mut cancelled = false;
    tokio::select! {
        _res = watched => {}
        () = conn_cancel.cancelled() => {
            cancelled = true;
        }
    }
    if !cancelled {
        let status = rejected.lock().expect("rejected lock").take();
        if let Some(status) = status {
            let mut w = writer.lock().await;
            let _ = write_raw_h1_error(&mut *w, status).await;
            let _ = w.shutdown().await;
        }
    }
}

async fn write_raw_h1_error<W: AsyncWrite + Unpin>(
    writer: &mut W,
    status: StatusCode,
) -> std::io::Result<()> {
    let reason = status.canonical_reason().unwrap_or("Error");
    let raw = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        status.as_u16(),
        reason
    );
    writer.write_all(raw.as_bytes()).await?;
    writer.flush().await
}

fn now_timestamp() -> Timestamp {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0i64, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    Timestamp::from_epoch_nanos(nanos)
}

async fn handle_request(
    mut req: Request<Incoming>,
    conn_ctx: ConnectionContext,
    state: Arc<SharedState>,
    h1_rejected: Option<Arc<Mutex<Option<StatusCode>>>>,
) -> Response<BoxBody> {
    let started = Instant::now();
    let now_ts = now_timestamp();
    let downstream_version = req.version();

    let snapshot = state.snapshots.load();
    let snapshot_gen = snapshot.metadata.generation;
    state.health.set_snapshot_generation(snapshot_gen);
    maybe_prune_for_generation(&state, snapshot_gen);

    let raw_path_and_query = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let raw_path = req.uri().path().to_owned();
    let raw_query = req.uri().query().map(str::to_owned);

    let domain_method = match HttpMethod::parse(req.method().as_str()) {
        Ok(m) => m,
        Err(_) => {
            state
                .metrics
                .record_request(StatusCode::METHOD_NOT_ALLOWED.as_u16(), &HttpMethod::Get);
            return reject_response(StatusCode::METHOD_NOT_ALLOWED, downstream_version);
        }
    };

    // Extract client IP via per-listener CompiledTrustedProxyMap using ONLY the configured
    // header strategy (never concatenating X-Forwarded-For and Forwarded, and mapping non-UTF8
    // values to "" so malformed hops fail closed rather than being silently skipped).
    let raw_fwd_values: Vec<String> = match snapshot
        .trusted_proxies
        .policy_for(state.listener_id)
        .map(|p| p.header_strategy)
    {
        Some(ForwardedHeaderStrategy::XForwardedFor) => req
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .collect(),
        Some(ForwardedHeaderStrategy::Rfc7239Forwarded) => req
            .headers()
            .get_all("forwarded")
            .iter()
            .map(|v| v.to_str().unwrap_or("").to_owned())
            .collect(),
        None => Vec::new(),
    };
    let raw_fwd_refs: Vec<&str> = raw_fwd_values.iter().map(String::as_str).collect();
    let ip_resolution = snapshot.trusted_proxies.extract_client_ip(
        state.listener_id,
        conn_ctx.peer_addr.ip(),
        &raw_fwd_refs,
    );

    // Stage 1: RFC-strict HTTP framing & header hygiene.
    let effective_host = match validate_and_sanitize_request(
        &mut req,
        state.is_tls,
        Some(ip_resolution.client_ip),
        ip_resolution.strip_forwarded_headers,
        state.limits,
    ) {
        Ok(h) => h,
        Err(err) => {
            let status = err.status_code();
            state
                .metrics
                .record_request(status.as_u16(), &domain_method);
            return reject_response(status, downstream_version);
        }
    };

    if state.is_tls
        && let Err(status) = validate_sni_host_match(&conn_ctx, &effective_host, state.require_sni)
    {
        state
            .metrics
            .record_request(status.as_u16(), &domain_method);
        return reject_response(status, downstream_version);
    }

    let Some(canonical_host) = canonicalize_hostname(&effective_host) else {
        state
            .metrics
            .record_request(StatusCode::BAD_REQUEST.as_u16(), &domain_method);
        return reject_response(StatusCode::BAD_REQUEST, downstream_version);
    };

    // D-04 path normalization (try strict first, fall back to opt-in only so evaluator can check
    // per-route `allow_encoded_slashes` and fail closed with 400 if disallowed).
    let normalized_path = match NormalizedPath::parse(&raw_path) {
        Ok(p) => p,
        Err(_) => match NormalizedPath::parse_with_encoded_slash_opt_in(&raw_path) {
            Ok(p) => p,
            Err(_) => {
                state
                    .metrics
                    .record_request(StatusCode::BAD_REQUEST.as_u16(), &domain_method);
                return reject_response(StatusCode::BAD_REQUEST, downstream_version);
            }
        },
    };

    // Snapshot raw header bytes (preserving obs-text >= 0x80 so policy inspection & rate limits
    // can never be bypassed by appending non-UTF8 bytes).
    let mut header_pairs: Vec<(String, Vec<u8>)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.as_bytes().to_vec()))
        .collect();
    // HTTP/2 carries the host in `:authority`; rules on `Host` must see it too.
    if !req.headers().contains_key(header::HOST)
        && let Some(authority) = req.uri().authority()
    {
        header_pairs.push(("host".to_owned(), authority.as_str().as_bytes().to_vec()));
    }
    let header_refs: Vec<(&str, &[u8])> = header_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();

    let eval_req = EvaluationRequest {
        host: &canonical_host,
        path: &normalized_path,
        query: raw_query.as_deref(),
        method: &domain_method,
        headers: &header_refs,
        now: now_ts,
    };

    // Stages 2-6: Deterministic ossyra-policy evaluation.
    let decision = evaluate(&snapshot, &eval_req);

    let redacted_path = RedactionRules::strip_query_string(&raw_path_and_query).to_owned();
    let lossy_headers: Vec<(String, String)> = header_pairs
        .iter()
        .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
        .collect();
    let redacted_headers = state
        .redaction_rules
        .redact_headers(lossy_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())));

    let mut matched_app_id = None;
    let mut matched_route_id = None;
    let mut matched_upstream_id = None;

    let response = match decision {
        EvaluationDecision::Deny {
            status_code,
            reason_code,
            policy_id,
            version_id,
            advisories,
            ..
        } => {
            emit_advisories(
                &state,
                advisories,
                now_ts,
                None,
                None,
                &redacted_path,
                snapshot_gen,
            );
            state
                .metrics
                .record_policy_decision(PolicyDecisionAction::Deny);
            let _ = state.telemetry.try_emit_security(SecurityEvent {
                id: SecurityEventId::new(),
                timestamp: now_ts,
                category: SecurityEventCategory::PolicyViolation,
                severity: Severity::Medium,
                provenance: Provenance::Declared,
                listener_id: Some(state.listener_id),
                application_id: None,
                route_id: None,
                policy_id: Some(policy_id),
                policy_version_id: Some(version_id),
                action: "deny".to_owned(),
                reason: reason_code,
                path: Some(redacted_path.clone()),
                snapshot_generation: snapshot_gen,
            });
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::FORBIDDEN);
            reject_response(status, downstream_version)
        }
        EvaluationDecision::TemporaryRestriction {
            reason_code,
            policy_id,
            version_id,
            advisories,
            ..
        } => {
            emit_advisories(
                &state,
                advisories,
                now_ts,
                None,
                None,
                &redacted_path,
                snapshot_gen,
            );
            state
                .metrics
                .record_policy_decision(PolicyDecisionAction::TemporaryRestriction);
            let _ = state.telemetry.try_emit_security(SecurityEvent {
                id: SecurityEventId::new(),
                timestamp: now_ts,
                category: SecurityEventCategory::PolicyViolation,
                severity: Severity::High,
                provenance: Provenance::Declared,
                listener_id: Some(state.listener_id),
                application_id: None,
                route_id: None,
                policy_id: Some(policy_id),
                policy_version_id: Some(version_id),
                action: "temporary_restriction".to_owned(),
                reason: reason_code,
                path: Some(redacted_path.clone()),
                snapshot_generation: snapshot_gen,
            });
            reject_response(StatusCode::FORBIDDEN, downstream_version)
        }
        EvaluationDecision::NotFound {
            rate_limits,
            advisories,
        } => {
            emit_advisories(
                &state,
                advisories,
                now_ts,
                None,
                None,
                &redacted_path,
                snapshot_gen,
            );
            let rl_ctx = RateLimitRequestContext {
                application_id: None,
                route_id: None,
                client_ip: ip_resolution.client_ip,
                trusted_identity: None,
                trusted_tenant: None,
                headers: &header_refs,
            };
            if let Some(retry_after) = enforce_rate_limits(
                &state,
                &rate_limits,
                &rl_ctx,
                started,
                now_ts,
                &redacted_path,
                snapshot_gen,
            ) {
                rate_limited_response(retry_after, downstream_version)
            } else {
                reject_response(StatusCode::NOT_FOUND, downstream_version)
            }
        }
        EvaluationDecision::MethodNotAllowed {
            allowed_methods,
            rate_limits,
            advisories,
        } => {
            emit_advisories(
                &state,
                advisories,
                now_ts,
                None,
                None,
                &redacted_path,
                snapshot_gen,
            );
            let rl_ctx = RateLimitRequestContext {
                application_id: None,
                route_id: None,
                client_ip: ip_resolution.client_ip,
                trusted_identity: None,
                trusted_tenant: None,
                headers: &header_refs,
            };
            if let Some(retry_after) = enforce_rate_limits(
                &state,
                &rate_limits,
                &rl_ctx,
                started,
                now_ts,
                &redacted_path,
                snapshot_gen,
            ) {
                rate_limited_response(retry_after, downstream_version)
            } else {
                let mut resp = reject_response(StatusCode::METHOD_NOT_ALLOWED, downstream_version);
                let allow_str = allowed_methods
                    .iter()
                    .map(HttpMethod::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                if let Ok(val) = HeaderValue::from_str(&allow_str) {
                    resp.headers_mut().insert(header::ALLOW, val);
                }
                resp
            }
        }
        EvaluationDecision::InvalidRewrittenPath { advisories, .. } => {
            emit_advisories(
                &state,
                advisories,
                now_ts,
                None,
                None,
                &redacted_path,
                snapshot_gen,
            );
            reject_response(StatusCode::BAD_REQUEST, downstream_version)
        }
        EvaluationDecision::Forward {
            route_id,
            application_id,
            upstream_id,
            rewritten_path,
            rate_limits,
            advisories,
            body_inspection_rules,
            max_body_inspect_bytes,
        } => {
            matched_app_id = Some(application_id);
            matched_route_id = Some(route_id);
            matched_upstream_id = Some(upstream_id);

            emit_advisories(
                &state,
                advisories,
                now_ts,
                Some(application_id),
                Some(route_id),
                &redacted_path,
                snapshot_gen,
            );

            let rl_ctx = RateLimitRequestContext {
                application_id: Some(application_id),
                route_id: Some(route_id),
                client_ip: ip_resolution.client_ip,
                trusted_identity: None,
                trusted_tenant: None,
                headers: &header_refs,
            };
            // ADR-0003 §2.1: Enforce Stage 2 Global rate limits first, then run deferred
            // bounded body-prefix inspection, and only charge Application/Route rate-limit
            // buckets if body inspection allows the request.
            let (global_rate_limits, scoped_rate_limits): (Vec<_>, Vec<_>) = rate_limits
                .into_iter()
                .partition(|r| matches!(r.scope, PolicyScope::Global));

            if let Some(retry_after) = enforce_rate_limits(
                &state,
                &global_rate_limits,
                &rl_ctx,
                started,
                now_ts,
                &redacted_path,
                snapshot_gen,
            ) {
                rate_limited_response(retry_after, downstream_version)
            } else {
                let body_stall = Duration::from_millis(state.timeouts.body_stall_ms);
                let req_is_form = req
                    .headers()
                    .get_all(header::CONTENT_TYPE)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|v| {
                        v.trim_start()
                            .to_ascii_lowercase()
                            .starts_with("application/x-www-form-urlencoded")
                    });
                let is_compressed = req
                    .headers()
                    .get_all(header::CONTENT_ENCODING)
                    .iter()
                    .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
                let boxed_req =
                    req.map(|b| IdleTimeoutBody::downstream(b, body_stall).boxed_unsync());

                let is_form = req_is_form;
                // Observe-only rules must never change what happens to a request.
                let enforces_on_body = body_inspection_rules
                    .iter()
                    .any(|p| !matches!(p.action, BodyInspectionAction::Advisory(_)));
                let peek_deadline = if enforces_on_body {
                    body_stall
                } else {
                    Duration::MAX
                };
                let inspected_req = if enforces_on_body
                    && max_body_inspect_bytes > 0
                    && is_compressed
                    && !boxed_req.body().is_end_stream()
                {
                    state
                        .metrics
                        .record_policy_decision(PolicyDecisionAction::Deny);
                    let _ = state.telemetry.try_emit_security(SecurityEvent {
                        id: SecurityEventId::new(),
                        timestamp: now_ts,
                        category: SecurityEventCategory::PolicyViolation,
                        severity: Severity::Medium,
                        provenance: Provenance::Declared,
                        listener_id: Some(state.listener_id),
                        application_id: Some(application_id),
                        route_id: Some(route_id),
                        policy_id: None,
                        policy_version_id: None,
                        action: "deny".to_owned(),
                        reason: "uninspectable-content-encoding".to_owned(),
                        path: Some(redacted_path.clone()),
                        snapshot_generation: snapshot_gen,
                    });
                    Err(reject_response(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        downstream_version,
                    ))
                } else if !body_inspection_rules.is_empty() && max_body_inspect_bytes > 0 {
                    let inspect_cap = max_body_inspect_bytes.min(MAX_BODY_INSPECT_BYTES);
                    match tokio::time::timeout(
                        peek_deadline,
                        peek_bounded_body_prefix(boxed_req, inspect_cap),
                    )
                    .await
                    .unwrap_or(Err(BodyPeekError::ClientTimeout))
                    {
                        Ok((prefix_bytes, replayed_req)) => {
                            let evaluate_body = if is_form {
                                evaluate_form_body_inspection_policies
                            } else {
                                evaluate_body_inspection_policies
                            };
                            match evaluate_body(&body_inspection_rules, &prefix_bytes) {
                                BodyInspectionOutcome::Allow { advisories } => {
                                    emit_body_advisories(
                                        &state,
                                        advisories,
                                        now_ts,
                                        Some(application_id),
                                        Some(route_id),
                                        &redacted_path,
                                        snapshot_gen,
                                    );
                                    Ok(replayed_req)
                                }
                                BodyInspectionOutcome::Deny {
                                    status_code,
                                    reason_code,
                                    policy_id,
                                    version_id,
                                    advisories,
                                    ..
                                } => {
                                    emit_body_advisories(
                                        &state,
                                        advisories,
                                        now_ts,
                                        Some(application_id),
                                        Some(route_id),
                                        &redacted_path,
                                        snapshot_gen,
                                    );
                                    state
                                        .metrics
                                        .record_policy_decision(PolicyDecisionAction::Deny);
                                    let _ = state.telemetry.try_emit_security(SecurityEvent {
                                        id: SecurityEventId::new(),
                                        timestamp: now_ts,
                                        category: SecurityEventCategory::PolicyViolation,
                                        severity: Severity::Medium,
                                        provenance: Provenance::Declared,
                                        listener_id: Some(state.listener_id),
                                        application_id: Some(application_id),
                                        route_id: Some(route_id),
                                        policy_id: Some(policy_id),
                                        policy_version_id: Some(version_id),
                                        action: "deny".to_owned(),
                                        reason: reason_code,
                                        path: Some(redacted_path.clone()),
                                        snapshot_generation: snapshot_gen,
                                    });
                                    let status = StatusCode::from_u16(status_code)
                                        .unwrap_or(StatusCode::FORBIDDEN);
                                    Err(reject_response(status, downstream_version))
                                }
                                BodyInspectionOutcome::TemporaryRestriction {
                                    reason_code,
                                    policy_id,
                                    version_id,
                                    advisories,
                                    ..
                                } => {
                                    emit_body_advisories(
                                        &state,
                                        advisories,
                                        now_ts,
                                        Some(application_id),
                                        Some(route_id),
                                        &redacted_path,
                                        snapshot_gen,
                                    );
                                    state.metrics.record_policy_decision(
                                        PolicyDecisionAction::TemporaryRestriction,
                                    );
                                    let _ = state.telemetry.try_emit_security(SecurityEvent {
                                        id: SecurityEventId::new(),
                                        timestamp: now_ts,
                                        category: SecurityEventCategory::PolicyViolation,
                                        severity: Severity::High,
                                        provenance: Provenance::Declared,
                                        listener_id: Some(state.listener_id),
                                        application_id: Some(application_id),
                                        route_id: Some(route_id),
                                        policy_id: Some(policy_id),
                                        policy_version_id: Some(version_id),
                                        action: "temporary_restriction".to_owned(),
                                        reason: reason_code,
                                        path: Some(redacted_path.clone()),
                                        snapshot_generation: snapshot_gen,
                                    });
                                    Err(reject_response(StatusCode::FORBIDDEN, downstream_version))
                                }
                            }
                        }
                        Err(BodyPeekError::ClientTimeout) => Err(reject_response(
                            StatusCode::REQUEST_TIMEOUT,
                            downstream_version,
                        )),
                        Err(BodyPeekError::ClientReadError) => {
                            let status = h1_rejected
                                .as_ref()
                                .and_then(|r| r.lock().expect("rejected lock").take())
                                .unwrap_or(StatusCode::BAD_REQUEST);
                            Err(reject_response(status, downstream_version))
                        }
                    }
                } else {
                    Ok(boxed_req)
                };

                match inspected_req {
                    Ok(ready_req) => {
                        if let Some(retry_after) = enforce_rate_limits(
                            &state,
                            &scoped_rate_limits,
                            &rl_ctx,
                            started,
                            now_ts,
                            &redacted_path,
                            snapshot_gen,
                        ) {
                            rate_limited_response(retry_after, downstream_version)
                        } else {
                            state
                                .metrics
                                .record_policy_decision(PolicyDecisionAction::Allow);
                            forward_to_upstream(
                                ready_req,
                                downstream_version,
                                &snapshot,
                                upstream_id,
                                &rewritten_path,
                                raw_query.as_deref(),
                                &state,
                                h1_rejected,
                                started,
                            )
                            .await
                        }
                    }
                    Err(blocked_resp) => blocked_resp,
                }
            }
        }
    };

    let status_u16 = response.status().as_u16();
    state.metrics.record_request(status_u16, &domain_method);

    let duration_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let _ = state.telemetry.try_emit_traffic(TrafficEvent {
        timestamp: now_ts,
        listener_id: Some(state.listener_id),
        application_id: matched_app_id,
        route_id: matched_route_id,
        upstream_id: matched_upstream_id,
        method: domain_method,
        path: redacted_path,
        status_code: status_u16,
        duration_us,
        request_bytes: 0,
        response_bytes: 0,
        headers: redacted_headers,
        snapshot_generation: snapshot_gen,
    });

    response
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_upstream(
    mut boxed_req: Request<BoxBody>,
    downstream_version: Version,
    snapshot: &ossyra_policy::CompiledRuntimeSnapshot,
    upstream_id: ossyra_domain::UpstreamId,
    rewritten_path: &NormalizedPath,
    raw_query: Option<&str>,
    state: &SharedState,
    h1_rejected: Option<Arc<Mutex<Option<StatusCode>>>>,
    now: Instant,
) -> Response<BoxBody> {
    let Some(upstream) = snapshot.upstreams.get(&upstream_id) else {
        state
            .metrics
            .record_upstream_error(UpstreamErrorReason::Other);
        return reject_response(StatusCode::BAD_GATEWAY, downstream_version);
    };

    let lease = match state.pool_mgr.select_target(upstream, now) {
        Ok(l) => l,
        Err(UpstreamPoolError::CircuitOpen(_)) => {
            state
                .metrics
                .record_upstream_error(UpstreamErrorReason::CircuitOpen);
            return reject_response(StatusCode::SERVICE_UNAVAILABLE, downstream_version);
        }
        Err(_) => {
            state
                .metrics
                .record_upstream_error(UpstreamErrorReason::Other);
            return reject_response(StatusCode::SERVICE_UNAVAILABLE, downstream_version);
        }
    };

    let transport = match state.transport_pool.get_or_build(
        upstream,
        &lease.target,
        state.upstream_tls_override.clone(),
    ) {
        Ok(t) => t,
        Err(err) => {
            warn!(error = %err, "failed to build upstream transport");
            state
                .pool_mgr
                .record_failure(upstream, lease.target_index, now);
            state
                .metrics
                .record_upstream_error(UpstreamErrorReason::Other);
            return reject_response(StatusCode::BAD_GATEWAY, downstream_version);
        }
    };

    let new_pq = match raw_query {
        Some(q) => format!("{}?{q}", rewritten_path.as_str()),
        None => rewritten_path.as_str().to_owned(),
    };
    let Ok(uri) = new_pq.parse::<Uri>() else {
        return reject_response(StatusCode::BAD_REQUEST, downstream_version);
    };
    *boxed_req.uri_mut() = uri;

    match transport.send(boxed_req).await {
        Ok(mut resp) => {
            if let Some(ref rej) = h1_rejected
                && let Some(client_status) = rej.lock().expect("rejected lock").take()
            {
                return reject_response(client_status, downstream_version);
            }
            state.pool_mgr.record_success(upstream, lease.target_index);
            sanitize_response_headers(resp.headers_mut(), downstream_version);
            *resp.version_mut() = downstream_version;
            resp
        }
        Err(err) => {
            if let Some(ref rej) = h1_rejected
                && let Some(client_status) = rej.lock().expect("rejected lock").take()
            {
                return reject_response(client_status, downstream_version);
            }
            match err {
                TransportError::ClientBodyTimeout => {
                    reject_response(StatusCode::REQUEST_TIMEOUT, downstream_version)
                }
                TransportError::UpstreamTimeout(_) => {
                    state
                        .pool_mgr
                        .record_failure(upstream, lease.target_index, Instant::now());
                    state
                        .metrics
                        .record_upstream_error(UpstreamErrorReason::Timeout);
                    reject_response(StatusCode::GATEWAY_TIMEOUT, downstream_version)
                }
                TransportError::SsrfBlocked(_) => {
                    state
                        .metrics
                        .record_upstream_error(UpstreamErrorReason::SsrfBlocked);
                    reject_response(StatusCode::BAD_GATEWAY, downstream_version)
                }
                TransportError::InvalidUri(_) | TransportError::Upstream(_) => {
                    state
                        .pool_mgr
                        .record_failure(upstream, lease.target_index, Instant::now());
                    state
                        .metrics
                        .record_upstream_error(UpstreamErrorReason::Connect);
                    reject_response(StatusCode::BAD_GATEWAY, downstream_version)
                }
            }
        }
    }
}

/// Hard cap on empty frames read during bounded body-prefix peeking. Data frames are bounded by
/// their bytes.
const MAX_PREFIX_PEEK_FRAMES: usize = 1024;

fn maybe_prune_for_generation(state: &SharedState, snapshot_gen: u64) {
    if snapshot_gen <= state.last_pruned_generation.load(Ordering::Acquire) {
        return;
    }
    let _guard = state.prune_lock.lock().expect("prune lock poisoned");
    let latest = state.snapshots.load();
    let latest_gen = latest.metadata.generation;
    if latest_gen <= state.last_pruned_generation.load(Ordering::Acquire) {
        return;
    }
    let active_versions: HashSet<PolicyVersionId> =
        latest.metadata.policy_versions.values().copied().collect();
    let _ = state.rate_limiter.prune_inactive(&active_versions);
    let active_pools = UpstreamTransportPool::active_keys_for_snapshot(&latest);
    let _ = state.transport_pool.prune_inactive(&active_pools);
    let active_upstreams: HashSet<UpstreamId> = latest.upstreams.keys().copied().collect();
    let _ = state.pool_mgr.prune_inactive(&active_upstreams);
    state
        .last_pruned_generation
        .store(latest_gen, Ordering::Release);
}

#[derive(Debug)]
enum BodyPeekError {
    ClientTimeout,
    ClientReadError,
}

/// Streaming body wrapper that replays bounded peeked frames and then seamlessly streams
/// the remaining live request body without buffering the full payload in memory.
struct PrefixReplayBody {
    buffered: VecDeque<Frame<Bytes>>,
    rest: Option<BoxBody>,
}

impl Body for PrefixReplayBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.buffered.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        let Some(rest) = self.rest.as_mut() else {
            return Poll::Ready(None);
        };
        let poll = Pin::new(rest).poll_frame(cx);
        if matches!(poll, Poll::Ready(None)) {
            self.rest = None;
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.buffered.is_empty() && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let buffered_bytes: u64 = self
            .buffered
            .iter()
            .filter_map(|f| f.data_ref().map(|d| d.len() as u64))
            .sum();
        let Some(rest) = &self.rest else {
            return SizeHint::with_exact(buffered_bytes);
        };
        let mut hint = rest.size_hint();
        if let Some(upper) = hint.upper() {
            hint.set_upper(upper.saturating_add(buffered_bytes));
        }
        let lower = hint.lower().saturating_add(buffered_bytes);
        hint.set_lower(lower);
        hint
    }
}

async fn peek_bounded_body_prefix(
    req: Request<BoxBody>,
    max_inspect_bytes: usize,
) -> Result<(Vec<u8>, Request<BoxBody>), BodyPeekError> {
    let cap = max_inspect_bytes.min(MAX_BODY_INSPECT_BYTES);
    let (parts, mut body) = req.into_parts();
    let mut inspect_buf = Vec::with_capacity(cap.min(4096));
    // Data is copied into one buffer, so many tiny frames cost no more than their bytes.
    let mut data_buf = Vec::with_capacity(cap.min(4096));
    let mut other_frames = VecDeque::new();
    let mut empty_frames = 0usize;
    let mut reached_eof = false;

    while inspect_buf.len() < cap {
        match body.frame().await {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) if data.is_empty() => {
                    empty_frames += 1;
                    if empty_frames > MAX_PREFIX_PEEK_FRAMES {
                        return Err(BodyPeekError::ClientReadError);
                    }
                }
                Ok(data) => {
                    let take = (cap - inspect_buf.len()).min(data.len());
                    inspect_buf.extend_from_slice(&data[..take]);
                    data_buf.extend_from_slice(&data);
                }
                Err(trailers) => {
                    other_frames.push_back(trailers);
                    reached_eof = true;
                    break;
                }
            },
            Some(Err(err)) => {
                if err.downcast_ref::<BodyIdleTimeoutError>().is_some() {
                    return Err(BodyPeekError::ClientTimeout);
                }
                return Err(BodyPeekError::ClientReadError);
            }
            None => {
                reached_eof = true;
                break;
            }
        }
    }

    let mut buffered = VecDeque::new();
    if !data_buf.is_empty() {
        buffered.push_back(Frame::data(Bytes::from(data_buf)));
    }
    buffered.append(&mut other_frames);
    let replayed = PrefixReplayBody {
        buffered,
        rest: (!reached_eof).then_some(body),
    }
    .boxed_unsync();
    Ok((inspect_buf, Request::from_parts(parts, replayed)))
}

fn emit_body_advisories(
    state: &SharedState,
    advisories: Vec<(
        ossyra_domain::SecurityPolicyId,
        PolicyVersionId,
        ossyra_domain::PolicyScope,
        AdvisoryAction,
    )>,
    now_ts: Timestamp,
    application_id: Option<ApplicationId>,
    route_id: Option<RouteId>,
    redacted_path: &str,
    snapshot_gen: u64,
) {
    let converted = advisories
        .into_iter()
        .map(|(policy_id, version_id, scope, action)| AppliedAdvisory {
            policy_id,
            version_id,
            scope,
            action,
        })
        .collect();
    emit_advisories(
        state,
        converted,
        now_ts,
        application_id,
        route_id,
        redacted_path,
        snapshot_gen,
    );
}

fn emit_advisories(
    state: &SharedState,
    advisories: Vec<AppliedAdvisory>,
    now_ts: Timestamp,
    application_id: Option<ApplicationId>,
    route_id: Option<RouteId>,
    redacted_path: &str,
    snapshot_gen: u64,
) {
    for adv in advisories {
        state
            .metrics
            .record_policy_decision(PolicyDecisionAction::Advisory);
        match adv.action {
            AdvisoryAction::EmitSecurityEvent { category, severity } => {
                let _ = state.telemetry.try_emit_security(SecurityEvent {
                    id: SecurityEventId::new(),
                    timestamp: now_ts,
                    category,
                    severity,
                    provenance: Provenance::Observed,
                    listener_id: Some(state.listener_id),
                    application_id,
                    route_id,
                    policy_id: Some(adv.policy_id),
                    policy_version_id: Some(adv.version_id),
                    action: "advisory".to_owned(),
                    reason: "policy_advisory".to_owned(),
                    path: Some(redacted_path.to_owned()),
                    snapshot_generation: snapshot_gen,
                });
            }
            AdvisoryAction::ShadowEvaluate { .. } => {
                let _ = state.telemetry.try_emit_security(SecurityEvent {
                    id: SecurityEventId::new(),
                    timestamp: now_ts,
                    category: SecurityEventCategory::PolicyViolation,
                    severity: Severity::Low,
                    provenance: Provenance::Observed,
                    listener_id: Some(state.listener_id),
                    application_id,
                    route_id,
                    policy_id: Some(adv.policy_id),
                    policy_version_id: Some(adv.version_id),
                    action: "shadow_evaluate".to_owned(),
                    reason: "policy_shadow_advisory".to_owned(),
                    path: Some(redacted_path.to_owned()),
                    snapshot_generation: snapshot_gen,
                });
            }
            AdvisoryAction::ObserveOnly | AdvisoryAction::EnhancedMonitoring { .. } => {}
        }
    }
}

fn enforce_rate_limits(
    state: &SharedState,
    rate_limits: &[AppliedRateLimit],
    rl_ctx: &RateLimitRequestContext<'_>,
    now: Instant,
    now_ts: Timestamp,
    redacted_path: &str,
    snapshot_gen: u64,
) -> Option<u64> {
    for rule in rate_limits {
        match state.rate_limiter.check(rule, rl_ctx, now) {
            RateLimitDecision::Allow => {}
            RateLimitDecision::AllowWithOverflowAlert => {
                let _ = state.telemetry.try_emit_security(SecurityEvent {
                    id: SecurityEventId::new(),
                    timestamp: now_ts,
                    category: SecurityEventCategory::RateLimit,
                    severity: Severity::Medium,
                    provenance: Provenance::Observed,
                    listener_id: Some(state.listener_id),
                    application_id: rl_ctx.application_id,
                    route_id: rl_ctx.route_id,
                    policy_id: Some(rule.policy_id),
                    policy_version_id: Some(rule.version_id),
                    action: "rate_limit_overflow_fail_open".to_owned(),
                    reason: "max_tracked_keys_exceeded".to_owned(),
                    path: Some(redacted_path.to_owned()),
                    snapshot_generation: snapshot_gen,
                });
            }
            RateLimitDecision::Reject {
                scope,
                retry_after_secs,
            } => {
                state.metrics.record_rate_limit_rejection(scope);
                state
                    .metrics
                    .record_policy_decision(PolicyDecisionAction::RateLimit);
                let _ = state.telemetry.try_emit_security(SecurityEvent {
                    id: SecurityEventId::new(),
                    timestamp: now_ts,
                    category: SecurityEventCategory::RateLimit,
                    severity: Severity::Low,
                    provenance: Provenance::Declared,
                    listener_id: Some(state.listener_id),
                    application_id: rl_ctx.application_id,
                    route_id: rl_ctx.route_id,
                    policy_id: Some(rule.policy_id),
                    policy_version_id: Some(rule.version_id),
                    action: "rate_limit".to_owned(),
                    reason: format!("rate_limit_exceeded:{}", scope.as_label()),
                    path: Some(redacted_path.to_owned()),
                    snapshot_generation: snapshot_gen,
                });
                return Some(retry_after_secs);
            }
        }
    }
    None
}

fn rate_limited_response(retry_after: u64, version: Version) -> Response<BoxBody> {
    let mut resp = reject_response(StatusCode::TOO_MANY_REQUESTS, version);
    if let Ok(val) = HeaderValue::from_str(&retry_after.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, val);
    }
    resp
}

fn reject_response(status: StatusCode, version: Version) -> Response<BoxBody> {
    let body = Full::new(Bytes::new())
        .map_err(|never| match never {})
        .boxed_unsync();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.version_mut() = version;
    if version != Version::HTTP_2 {
        resp.headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FrameFloodBody {
        frames: VecDeque<Frame<Bytes>>,
    }

    impl Body for FrameFloodBody {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(self.frames.pop_front().map(Ok))
        }
    }

    #[tokio::test]
    async fn peek_bounded_body_prefix_caps_frame_count_and_skips_empty_frames() {
        // 1. Exceeding MAX_PREFIX_PEEK_FRAMES with zero-length frames MUST fail closed.
        let flood_frames: VecDeque<Frame<Bytes>> = (0..=MAX_PREFIX_PEEK_FRAMES)
            .map(|_| Frame::data(Bytes::new()))
            .collect();
        let req = Request::new(
            FrameFloodBody {
                frames: flood_frames,
            }
            .boxed_unsync(),
        );
        let res = peek_bounded_body_prefix(req, 1024).await;
        assert!(matches!(res, Err(BodyPeekError::ClientReadError)));

        // 2. Empty frames interleaved with real data under the frame cap are skipped and data replays intact.
        let mut mixed = VecDeque::new();
        for _ in 0..10 {
            mixed.push_back(Frame::data(Bytes::new()));
        }
        mixed.push_back(Frame::data(Bytes::from_static(b"hello ")));
        mixed.push_back(Frame::data(Bytes::new()));
        mixed.push_back(Frame::data(Bytes::from_static(b"world")));
        let req2 = Request::new(FrameFloodBody { frames: mixed }.boxed_unsync());
        let (prefix, replayed_req) = peek_bounded_body_prefix(req2, 64).await.unwrap();
        assert_eq!(prefix, b"hello world");
        let collected = replayed_req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"hello world");
    }
}
