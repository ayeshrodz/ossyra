//! Hyper-backed local Management API server (UDS 0600 + SO_PEERCRED or loopback HTTP).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use ossyra_controlplane::{
    ControlPlaneError, ControlPlaneService, StaticProxyConfig, load_static_config_file,
};
use ossyra_domain::{
    ActorRef, PolicyVersion, Route, SecretReader, SecretRef, SecretScope, SecurityPolicy,
    SecurityPolicyId, Upstream,
};
use ossyra_telemetry::TelemetryMetrics;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::{TcpListener, UnixListener};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::auth::{
    AdminAuthError, validate_loopback_host, verify_bearer_token, verify_unix_peer_uid,
};
use crate::console;

/// Default maximum request body size for admin mutations (1 MiB).
pub const DEFAULT_ADMIN_MAX_BODY_BYTES: usize = 1024 * 1024;

/// Admin API transport configuration (Decision D-02).
#[derive(Clone)]
pub enum AdminTransport {
    UnixSocket {
        path: PathBuf,
        allowed_uid: Option<u32>,
    },
    LoopbackHttp {
        bind_addr: SocketAddr,
        token_ref: SecretRef,
        secret_reader: Arc<dyn SecretReader>,
    },
}

/// Configuration for [`AdminServer`].
#[derive(Clone)]
pub struct AdminConfig {
    pub transport: AdminTransport,
    pub static_config_path: Option<PathBuf>,
    pub max_body_bytes: usize,
}

impl AdminConfig {
    #[must_use]
    pub fn unix_socket(path: PathBuf) -> Self {
        Self {
            transport: AdminTransport::UnixSocket {
                path,
                allowed_uid: None,
            },
            static_config_path: None,
            max_body_bytes: DEFAULT_ADMIN_MAX_BODY_BYTES,
        }
    }
}

/// Errors returned when starting [`AdminServer`].
#[derive(Debug, Error)]
pub enum AdminError {
    #[error("non-loopback HTTP bind address {0} is forbidden (Decision D-02)")]
    NonLoopbackBindForbidden(SocketAddr),
    #[error("admin SecretReader must be scoped to SecretScope::AdminToken")]
    InvalidSecretScope,
    #[error("admin socket path '{0}' is not a Unix socket")]
    NotASocket(PathBuf),
    #[error("admin socket '{0}' is already in use by another process")]
    SocketInUse(PathBuf),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Running Management API server handle.
pub struct AdminHandle {
    uds_path: Option<PathBuf>,
    http_addr: Option<SocketAddr>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl AdminHandle {
    /// Returns the bound Unix Domain Socket path, if running in UDS mode.
    #[must_use]
    pub fn uds_path(&self) -> Option<&Path> {
        self.uds_path.as_deref()
    }

    /// Returns the bound loopback HTTP address, if running in HTTP mode.
    #[must_use]
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    /// Stops accepting admin requests, awaits active admin tasks, and removes the UDS socket file.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
        if let Some(ref path) = self.uds_path {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for AdminHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[derive(Clone)]
enum HttpAuthMode {
    UnixPeer {
        uid: u32,
    },
    BearerToken {
        token_ref: SecretRef,
        secret_reader: Arc<dyn SecretReader>,
    },
}

struct AdminState {
    control_plane: Arc<ControlPlaneService>,
    metrics: Arc<TelemetryMetrics>,
    static_config_path: Option<PathBuf>,
    max_body_bytes: usize,
}

/// Local Management API server (Decision D-02).
pub struct AdminServer;

impl AdminServer {
    /// Binds and starts the Management API on either a `0600` Unix Domain Socket (with
    /// `SO_PEERCRED`) or authenticated loopback-only HTTP.
    pub async fn start(
        config: AdminConfig,
        control_plane: Arc<ControlPlaneService>,
        metrics: Arc<TelemetryMetrics>,
    ) -> Result<AdminHandle, AdminError> {
        let state = Arc::new(AdminState {
            control_plane,
            metrics,
            static_config_path: config.static_config_path,
            max_body_bytes: config.max_body_bytes.max(1024),
        });
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        match config.transport {
            AdminTransport::UnixSocket { path, allowed_uid } => {
                let expected_uid = match allowed_uid {
                    Some(uid) => uid,
                    None => current_process_uid()?,
                };
                prepare_stale_socket(&path)?;
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                    && !parent.exists()
                {
                    let mut builder = std::fs::DirBuilder::new();
                    builder.recursive(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::DirBuilderExt;
                        builder.mode(0o700);
                    }
                    builder.create(parent)?;
                }
                let listener = UnixListener::bind(&path)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
                }

                let loop_cancel = cancel.clone();
                let accept_tracker = tracker.clone();
                tracker.spawn(async move {
                    loop {
                        tokio::select! {
                            () = loop_cancel.cancelled() => break,
                            res = listener.accept() => {
                                // Accept errors such as running out of descriptors are transient: back off and
                                // keep the listener, rather than closing it until restart.
                                let Ok((stream, _peer)) = res else {
                                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                    continue;
                                };
                                let uid = match verify_unix_peer_uid(&stream, expected_uid) {
                                    Ok(uid) => uid,
                                    Err(_) => continue,
                                };
                                let st = Arc::clone(&state);
                                let conn_cancel = loop_cancel.clone();
                                accept_tracker.spawn(async move {
                                    let io = TokioIo::new(stream);
                                    let auth = HttpAuthMode::UnixPeer { uid };
                                    serve_admin_connection(io, st, auth, conn_cancel).await;
                                });
                            }
                        }
                    }
                });

                Ok(AdminHandle {
                    uds_path: Some(path),
                    http_addr: None,
                    cancel,
                    tracker,
                })
            }
            AdminTransport::LoopbackHttp {
                bind_addr,
                token_ref,
                secret_reader,
            } => {
                if !bind_addr.ip().is_loopback() {
                    return Err(AdminError::NonLoopbackBindForbidden(bind_addr));
                }
                if secret_reader.allowed_scope() != SecretScope::AdminToken {
                    return Err(AdminError::InvalidSecretScope);
                }

                let listener = TcpListener::bind(bind_addr).await?;
                let actual_addr = listener.local_addr()?;

                let loop_cancel = cancel.clone();
                let accept_tracker = tracker.clone();
                tracker.spawn(async move {
                    loop {
                        tokio::select! {
                            () = loop_cancel.cancelled() => break,
                            res = listener.accept() => {
                                // Accept errors such as running out of descriptors are transient: back off and
                                // keep the listener, rather than closing it until restart.
                                let Ok((stream, _peer)) = res else {
                                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                    continue;
                                };
                                let _ = stream.set_nodelay(true);
                                let st = Arc::clone(&state);
                                let auth = HttpAuthMode::BearerToken {
                                    token_ref: token_ref.clone(),
                                    secret_reader: Arc::clone(&secret_reader),
                                };
                                let conn_cancel = loop_cancel.clone();
                                accept_tracker.spawn(async move {
                                    let io = TokioIo::new(stream);
                                    serve_admin_connection(io, st, auth, conn_cancel).await;
                                });
                            }
                        }
                    }
                });

                Ok(AdminHandle {
                    uds_path: None,
                    http_addr: Some(actual_addr),
                    cancel,
                    tracker,
                })
            }
        }
    }
}

#[cfg(unix)]
fn current_process_uid() -> Result<u32, AdminError> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata("/proc/self")?;
    Ok(meta.uid())
}

#[cfg(unix)]
fn prepare_stale_socket(path: &Path) -> Result<(), AdminError> {
    use std::os::unix::fs::FileTypeExt;
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(AdminError::Io(e)),
    };
    if !meta.file_type().is_socket() {
        return Err(AdminError::NotASocket(path.to_path_buf()));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(AdminError::SocketInUse(path.to_path_buf())),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            std::fs::remove_file(path)?;
            Ok(())
        }
        Err(e) => Err(AdminError::Io(e)),
    }
}

async fn serve_admin_connection<IO>(
    io: TokioIo<IO>,
    state: Arc<AdminState>,
    auth: HttpAuthMode,
    cancel: CancellationToken,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: Request<Incoming>| {
        let st = Arc::clone(&state);
        let auth_mode = auth.clone();
        async move { Ok::<_, Infallible>(handle_admin_request(req, st, auth_mode).await) }
    });

    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .keep_alive(true);
    let conn = builder.serve_connection(io, svc);
    tokio::select! {
        _ = conn => {}
        () = cancel.cancelled() => {}
    }
}

const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_EVENT_LIMIT: u32 = 500;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposePolicyPayload {
    policy: SecurityPolicy,
    initial_version: PolicyVersion,
}

#[derive(Serialize)]
struct AuditChainDto {
    record_count: u64,
    last_seq: Option<u64>,
    head_hash: Option<String>,
    verified: bool,
}

#[derive(Serialize)]
struct AuditRecordDto {
    seq: u64,
    id: String,
    actor: ActorRef,
    action: String,
    target_kind: String,
    target_id: String,
    timestamp_nanos: i64,
    prev_hash: String,
    record_hash: String,
    payload_json: String,
}

async fn handle_admin_request(
    req: Request<Incoming>,
    state: Arc<AdminState>,
    auth: HttpAuthMode,
) -> Response<Full<Bytes>> {
    // Origin CSRF guard: only the console served by this listener is same-origin. Everything else,
    // including other pages on other local ports and `null`, is rejected.
    if req.headers().contains_key(header::ORIGIN) && !is_own_origin(req.headers(), &auth) {
        return auth_error_response(AdminAuthError::ForbiddenOrigin);
    }

    if req.method() == Method::GET
        && let Some(resp) = console::asset(req.uri().path())
    {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok());
        return match &auth {
            HttpAuthMode::BearerToken { .. } => match validate_loopback_host(host) {
                Ok(()) => resp,
                Err(err) => auth_error_response(err),
            },
            HttpAuthMode::UnixPeer { .. } => resp,
        };
    }

    let actor = match &auth {
        HttpAuthMode::UnixPeer { uid } => ActorRef::new("operator", format!("uid:{uid}")),
        HttpAuthMode::BearerToken {
            token_ref,
            secret_reader,
        } => {
            let host_headers: Vec<_> = req.headers().get_all(header::HOST).iter().collect();
            if host_headers.len() != 1 {
                return auth_error_response(AdminAuthError::BadHost);
            }
            let host = host_headers[0].to_str().ok();
            if let Err(err) = validate_loopback_host(host) {
                return auth_error_response(err);
            }

            let auth_headers: Vec<_> = req
                .headers()
                .get_all(header::AUTHORIZATION)
                .iter()
                .collect();
            if auth_headers.len() != 1 {
                return auth_error_response(AdminAuthError::Unauthorized);
            }
            let auth_hdr = auth_headers[0].to_str().ok();
            if let Err(err) = verify_bearer_token(auth_hdr, secret_reader.as_ref(), token_ref) {
                return auth_error_response(err);
            }
            ActorRef::new("operator", "loopback-token")
        }
    };

    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    if method == Method::POST
        && let Some((policy_id, step)) = path
            .strip_prefix("/api/v1/policies/")
            .and_then(|rest| rest.split_once('/'))
    {
        let Ok(policy_id) = policy_id.parse::<SecurityPolicyId>() else {
            return error_json(StatusCode::BAD_REQUEST, "invalid policy id");
        };
        let step = step.to_owned();
        return policy_step(req, &state, &actor, policy_id, &step).await;
    }

    match (method, path.as_str()) {
        (Method::GET, "/api/v1/health") => {
            let gen_num = state
                .control_plane
                .health_view()
                .active_snapshot_generation();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "status": "ok",
                    "snapshot_generation": gen_num,
                }),
            )
        }
        (Method::GET, "/api/v1/status") => match state.control_plane.status() {
            Ok(st) => json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "snapshot_generation": st.snapshot_generation,
                    "active_connections": st.active_connections,
                    "telemetry_drops": st.telemetry_drops,
                    "intelligence_egress": st.intelligence_egress,
                    "audit_chain": AuditChainDto {
                        record_count: st.audit_chain.record_count,
                        last_seq: st.audit_chain.last_seq,
                        head_hash: st.audit_chain.head_hash.map(|h| h.to_string()),
                        verified: true,
                    },
                    "upstream_health": state.control_plane.health_view().upstream_health()
                        .into_iter()
                        .map(|(upstream_id, healthy, total)| serde_json::json!({
                            "upstream_id": upstream_id,
                            "healthy_targets": healthy,
                            "total_targets": total,
                        }))
                        .collect::<Vec<_>>(),
                    "inventory": {
                        "applications": st.inventory.applications,
                        "routes": st.inventory.routes,
                        "upstreams": st.inventory.upstreams,
                        "security_policies": st.inventory.security_policies,
                    },
                    "telemetry_ingested": {
                        "traffic_events_processed": st.telemetry_ingested.traffic_events_processed,
                        "security_events_processed": st.telemetry_ingested.security_events_processed,
                        "security_events_persisted": st.telemetry_ingested.security_events_persisted,
                    }
                }),
            ),
            Err(err) => cp_error_response(err),
        },
        (Method::GET, "/api/v1/routes") => match state.control_plane.list_routes() {
            Ok(routes) => json_response(StatusCode::OK, &routes),
            Err(err) => cp_error_response(err),
        },
        (Method::POST, "/api/v1/routes") => {
            if let Err(resp) = require_json_content_type(req.headers()) {
                return resp;
            }
            let body = match read_bounded_body(req, state.max_body_bytes).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let route: Route = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    return error_json(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid Route JSON: {e}"),
                    );
                }
            };
            match state.control_plane.upsert_dynamic_route(&actor, route) {
                Ok(meta) => json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "snapshot_generation": meta.generation,
                        "snapshot_id": meta.snapshot_id.to_string(),
                        "digest": meta.digest.to_string(),
                    }),
                ),
                Err(err) => cp_error_response(err),
            }
        }
        (Method::GET, "/api/v1/upstreams") => match state.control_plane.list_upstreams() {
            Ok(upstreams) => json_response(StatusCode::OK, &upstreams),
            Err(err) => cp_error_response(err),
        },
        (Method::POST, "/api/v1/upstreams") => {
            if let Err(resp) = require_json_content_type(req.headers()) {
                return resp;
            }
            let body = match read_bounded_body(req, state.max_body_bytes).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let upstream: Upstream = match serde_json::from_slice(&body) {
                Ok(u) => u,
                Err(e) => {
                    return error_json(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid Upstream JSON: {e}"),
                    );
                }
            };
            match state
                .control_plane
                .upsert_dynamic_upstream(&actor, upstream)
            {
                Ok(meta) => json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "snapshot_generation": meta.generation,
                        "snapshot_id": meta.snapshot_id.to_string(),
                        "digest": meta.digest.to_string(),
                    }),
                ),
                Err(err) => cp_error_response(err),
            }
        }
        (Method::GET, "/api/v1/policies") => match state.control_plane.list_policies() {
            Ok(policies) => json_response(StatusCode::OK, &policies),
            Err(err) => cp_error_response(err),
        },
        (Method::POST, "/api/v1/policies") => {
            if let Err(resp) = require_json_content_type(req.headers()) {
                return resp;
            }
            let body = match read_bounded_body(req, state.max_body_bytes).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let payload: ProposePolicyPayload = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return error_json(
                        StatusCode::BAD_REQUEST,
                        &format!("invalid Policy proposal JSON: {e}"),
                    );
                }
            };
            let policy_id = payload.policy.id;
            let policy_version_id = payload.initial_version.id;
            match state.control_plane.propose_policy(
                &actor,
                payload.policy,
                payload.initial_version,
            ) {
                Ok(rec) => json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "policy_id": policy_id.to_string(),
                        "policy_version_id": policy_version_id.to_string(),
                        "audit_record_id": rec.id.to_string(),
                    }),
                ),
                Err(err) => cp_error_response(err),
            }
        }
        (Method::POST, "/api/v1/rules") => {
            let draft: console::RuleDraft = match read_json(req, state.max_body_bytes).await {
                Ok(d) => d,
                Err(resp) => return resp,
            };
            let (policy, version) = match draft.into_policy(&actor) {
                Ok(built) => built,
                Err(e) => return error_json(StatusCode::BAD_REQUEST, &e),
            };
            let (policy_id, version_id) = (policy.id, version.id);
            match state.control_plane.propose_policy(&actor, policy, version) {
                Ok(_) => json_response(
                    StatusCode::CREATED,
                    &serde_json::json!({
                        "policy_id": policy_id.to_string(),
                        "policy_version_id": version_id.to_string(),
                    }),
                ),
                Err(err) => cp_error_response(err),
            }
        }
        (Method::GET, "/api/v1/events") => {
            let limit = req
                .uri()
                .query()
                .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("limit=")))
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(100)
                .clamp(1, MAX_EVENT_LIMIT);
            match state.control_plane.list_security_events(Some(limit)) {
                Ok(events) => {
                    let body: Vec<_> = events
                        .into_iter()
                        .map(|e| {
                            serde_json::json!({
                                "id": e.id.to_string(),
                                "category": e.category,
                                "severity": e.severity,
                                "timestamp_nanos": e.timestamp.as_epoch_nanos(),
                                "detail": serde_json::from_str::<serde_json::Value>(&e.payload_json)
                                    .unwrap_or_default(),
                            })
                        })
                        .collect();
                    json_response(StatusCode::OK, &body)
                }
                Err(err) => cp_error_response(err),
            }
        }
        (Method::GET, "/api/v1/audit") => {
            let chain = match state.control_plane.verify_audit_chain() {
                Ok(c) => c,
                Err(err) => return cp_error_response(err),
            };
            let records = match state
                .control_plane
                .list_audit_records(chain.last_seq.map(|s| s.saturating_sub(100)), Some(100))
            {
                Ok(r) => r,
                Err(err) => return cp_error_response(err),
            };
            let dtos: Vec<AuditRecordDto> = records
                .into_iter()
                .map(|r| AuditRecordDto {
                    seq: r.seq,
                    id: r.id.to_string(),
                    actor: r.actor,
                    action: r.action,
                    target_kind: r.target_kind,
                    target_id: r.target_id,
                    timestamp_nanos: r.timestamp.as_epoch_nanos(),
                    prev_hash: r.prev_hash.to_string(),
                    record_hash: r.record_hash.to_string(),
                    payload_json: r.payload_json,
                })
                .collect();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "chain_status": AuditChainDto {
                        record_count: chain.record_count,
                        last_seq: chain.last_seq,
                        head_hash: chain.head_hash.map(|h| h.to_string()),
                        verified: true,
                    },
                    "records": dtos,
                }),
            )
        }
        (Method::POST, "/api/v1/reload") => {
            let has_body = req
                .headers()
                .get(header::CONTENT_LENGTH)
                .is_some_and(|v| v != "0")
                || req.headers().contains_key(header::TRANSFER_ENCODING);
            if has_body && let Err(resp) = require_json_content_type(req.headers()) {
                return resp;
            }
            let body = match read_bounded_body(req, state.max_body_bytes).await {
                Ok(b) => b,
                Err(resp) => return resp,
            };
            let new_static: StaticProxyConfig = if !body.is_empty() {
                match serde_json::from_slice(&body) {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        return error_json(
                            StatusCode::BAD_REQUEST,
                            &format!("invalid StaticProxyConfig JSON: {e}"),
                        );
                    }
                }
            } else if let Some(ref path) = state.static_config_path {
                match load_static_config_file(path) {
                    Ok(cfg) => cfg,
                    Err(e) => return error_json(StatusCode::BAD_REQUEST, &e.to_string()),
                }
            } else {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "no static_config_path configured and empty reload body",
                );
            };
            match state.control_plane.reload_static_config(&actor, new_static) {
                Ok(meta) => json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "snapshot_generation": meta.generation,
                        "snapshot_id": meta.snapshot_id.to_string(),
                        "digest": meta.digest.to_string(),
                    }),
                ),
                Err(err) => cp_error_response(err),
            }
        }
        (Method::GET, "/metrics") => {
            let text = state.metrics.render_prometheus_text();
            let mut resp = Response::new(Full::new(Bytes::from(text)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        _ => error_json(StatusCode::NOT_FOUND, "unknown admin endpoint"),
    }
}

fn require_json_content_type(headers: &http::HeaderMap) -> Result<(), Response<Full<Bytes>>> {
    let ct_values: Vec<_> = headers.get_all(header::CONTENT_TYPE).iter().collect();
    if ct_values.len() != 1 {
        return Err(error_json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    let Ok(ct) = ct_values[0].to_str() else {
        return Err(error_json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be valid UTF-8 application/json",
        ));
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    if !media_type.eq_ignore_ascii_case("application/json") {
        return Err(error_json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    Ok(())
}

async fn read_bounded_body(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<Bytes, Response<Full<Bytes>>> {
    let limited = Limited::new(req.into_body(), max_bytes);
    match tokio::time::timeout(BODY_READ_TIMEOUT, limited.collect()).await {
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(_)) => Err(error_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body exceeds limit",
        )),
        Err(_) => Err(error_json(
            StatusCode::REQUEST_TIMEOUT,
            "request body timed out",
        )),
    }
}

async fn read_json<T: serde::de::DeserializeOwned>(
    req: Request<Incoming>,
    max_bytes: usize,
) -> Result<T, Response<Full<Bytes>>> {
    require_json_content_type(req.headers())?;
    let body = read_bounded_body(req, max_bytes).await?;
    serde_json::from_slice(&body)
        .map_err(|e| error_json(StatusCode::BAD_REQUEST, &format!("invalid JSON: {e}")))
}

/// Drives one audited lifecycle step: validate, approve, activate or rollback.
async fn policy_step(
    req: Request<Incoming>,
    state: &AdminState,
    actor: &ActorRef,
    policy_id: SecurityPolicyId,
    step: &str,
) -> Response<Full<Bytes>> {
    let cp = &state.control_plane;
    let max = state.max_body_bytes;
    let result = match step {
        "validate" => match read_json::<console::VersionPayload>(req, max).await {
            Ok(p) => cp.validate_policy(actor, policy_id, p.version_id).map(drop),
            Err(resp) => return resp,
        },
        "approve" => match read_json::<console::ApprovePayload>(req, max).await {
            Ok(p) => cp
                .approve_policy(actor, policy_id, p.version_id, p.rationale)
                .map(drop),
            Err(resp) => return resp,
        },
        "activate" => match read_json::<console::ActivatePayload>(req, max).await {
            Ok(p) => cp
                .activate_policy(actor, policy_id, p.version_id, p.canary, p.confirm_direct)
                .map(drop),
            Err(resp) => return resp,
        },
        "rollback" => match read_json::<console::RollbackPayload>(req, max).await {
            Ok(p) => cp
                .rollback_policy(actor, policy_id, p.confirm_unpin_emergency)
                .map(drop),
            Err(resp) => return resp,
        },
        _ => return error_json(StatusCode::NOT_FOUND, "unknown admin endpoint"),
    };
    match result {
        Ok(()) => json_response(StatusCode::OK, &serde_json::json!({ "ok": true })),
        Err(err) => cp_error_response(err),
    }
}

/// True only for `Origin: http://<this request's loopback Host>` on the token-authenticated
/// HTTP transport.
fn is_own_origin(headers: &http::HeaderMap, auth: &HttpAuthMode) -> bool {
    if !matches!(auth, HttpAuthMode::BearerToken { .. }) {
        return false;
    }
    let single = |name| {
        let mut values = headers.get_all(name).iter();
        match (values.next(), values.next()) {
            (Some(v), None) => v.to_str().ok(),
            _ => None,
        }
    };
    match (single(header::ORIGIN), single(header::HOST)) {
        (Some(origin), Some(host)) => {
            validate_loopback_host(Some(host)).is_ok()
                && origin.strip_prefix("http://") == Some(host)
        }
        _ => false,
    }
}

fn auth_error_response(err: AdminAuthError) -> Response<Full<Bytes>> {
    let status = match err {
        AdminAuthError::Unauthorized => StatusCode::UNAUTHORIZED,
        AdminAuthError::ForbiddenOrigin | AdminAuthError::ForbiddenPeerUid { .. } => {
            StatusCode::FORBIDDEN
        }
        AdminAuthError::BadHost => StatusCode::BAD_REQUEST,
        AdminAuthError::Secret(_) => {
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "admin authentication is unavailable",
            );
        }
    };
    error_json(status, &err.to_string())
}

fn cp_error_response(err: ControlPlaneError) -> Response<Full<Bytes>> {
    let status = match err {
        ControlPlaneError::StaticOwnershipConflict { .. } => StatusCode::CONFLICT,
        ControlPlaneError::NotFound { .. } => StatusCode::NOT_FOUND,
        // Never echo filesystem paths or SQLite internals to clients.
        ControlPlaneError::Storage(_) => {
            return error_json(StatusCode::SERVICE_UNAVAILABLE, "storage is unavailable");
        }
        ControlPlaneError::Config(_)
        | ControlPlaneError::Compiler(_)
        | ControlPlaneError::PolicyLifecycle(_)
        | ControlPlaneError::PinnedEmergencyRollbackRequiresConfirmation { .. }
        | ControlPlaneError::NothingToRollback { .. }
        | ControlPlaneError::InvalidPolicyMutation(_)
        | ControlPlaneError::Serialization(_) => StatusCode::BAD_REQUEST,
    };
    error_json(status, &err.to_string())
}

fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<Full<Bytes>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(bytes)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn error_json(status: StatusCode, message: &str) -> Response<Full<Bytes>> {
    json_response(status, &serde_json::json!({ "error": message }))
}
