//! Upstream HTTP transport, DNS-pinned D-01 SSRF connector, typed timeout errors, and pool isolation.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri, Version, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use ossyra_domain::{
    ConfigOrigin, Sha256Digest, SsrfError, SsrfPolicy, Upstream, UpstreamHost, UpstreamPool,
    UpstreamScheme, UpstreamTarget, validate_dns_resolved_ips, validate_literal_target,
};
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};
use tower_service::Service;

/// Boxed error type for streaming HTTP bodies.
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// Type-erased streaming HTTP body used across proxy boundaries.
pub type BoxBody = UnsyncBoxBody<Bytes, BoxError>;

/// Direction of an [`IdleTimeoutBody`] stall.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdleTimeoutKind {
    DownstreamClient,
    UpstreamResponse,
}

/// Strictly typed body idle timeout error (never matched via string substrings).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("body idle timeout ({kind:?})")]
pub struct BodyIdleTimeoutError {
    pub kind: IdleTimeoutKind,
}

/// Strictly typed connector timeout error (connect or TLS handshake).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[error("connector timeout: {0}")]
pub struct ConnectorTimeoutError(pub &'static str);

/// Layered upstream timeout configuration.
#[derive(Clone, Copy, Debug)]
pub struct UpstreamTimeouts {
    pub connect: Duration,
    pub tls_handshake: Duration,
    pub response_header: Duration,
    pub body_idle: Duration,
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            tls_handshake: Duration::from_secs(5),
            response_header: Duration::from_secs(30),
            body_idle: Duration::from_secs(30),
        }
    }
}

impl From<ossyra_domain::UpstreamTimeouts> for UpstreamTimeouts {
    fn from(t: ossyra_domain::UpstreamTimeouts) -> Self {
        Self {
            connect: Duration::from_millis(t.connect_ms),
            tls_handshake: Duration::from_millis(t.tls_handshake_ms),
            response_header: Duration::from_millis(t.response_header_ms),
            body_idle: Duration::from_millis(t.body_idle_ms),
        }
    }
}

/// Errors returned by [`UpstreamTransport::send`].
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid upstream URI: {0}")]
    InvalidUri(String),
    #[error("downstream client request body timed out")]
    ClientBodyTimeout,
    #[error("upstream timeout: {0}")]
    UpstreamTimeout(&'static str),
    #[error("SSRF policy blocked upstream target: {0}")]
    SsrfBlocked(String),
    #[error("upstream request failed: {0}")]
    Upstream(String),
}

/// Async DNS resolver seam for [`DnsPinnedConnector`].
pub trait DnsResolver: Send + Sync + 'static {
    fn resolve(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + '_>>;
}

/// System DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve(
        &self,
        host: &str,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + '_>> {
        let query = format!("{host}:0");
        Box::pin(async move {
            let addrs = tokio::net::lookup_host(query).await?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

#[derive(Clone)]
struct TimeoutConnector<C> {
    inner: C,
    timeout: Duration,
}

impl<C> Service<Uri> for TimeoutConnector<C>
where
    C: Service<Uri>,
    C::Future: Send + 'static,
    C::Response: Send + 'static,
    C::Error: Into<BoxError>,
{
    type Response = C::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let fut = self.inner.call(uri);
        let timeout = self.timeout;
        Box::pin(async move {
            match tokio::time::timeout(timeout, fut).await {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => Err(e.into()),
                Err(_) => Err(BoxError::from(ConnectorTimeoutError(
                    "upstream connect or TLS handshake timeout",
                ))),
            }
        })
    }
}

/// Validated literal-IP TCP connector enforcing Decision D-01 SSRF policy before dialing.
#[derive(Clone)]
struct ValidatedLiteralConnector {
    addr: SocketAddr,
    origin: ConfigOrigin,
    policy: Arc<SsrfPolicy>,
    connect_timeout: Duration,
}

impl Service<Uri> for ValidatedLiteralConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let addr = self.addr;
        let origin = self.origin.clone();
        let policy = Arc::clone(&self.policy);
        let timeout = self.connect_timeout;
        Box::pin(async move {
            let validated =
                validate_literal_target(addr, &origin, &policy).map_err(BoxError::from)?;
            let stream = match tokio::time::timeout(timeout, TcpStream::connect(validated)).await {
                Ok(res) => res.map_err(BoxError::from)?,
                Err(_) => {
                    return Err(BoxError::from(ConnectorTimeoutError(
                        "upstream connect timeout",
                    )));
                }
            };
            let _ = stream.set_nodelay(true);
            Ok(TokioIo::new(stream))
        })
    }
}

/// Single-lookup DNS-pinned validating TCP connector enforcing Decision D-01 SSRF policy on
/// every returned IP before opening any TCP socket, then dialing the pinned IP directly.
#[derive(Clone)]
pub struct DnsPinnedConnector {
    host: String,
    port: u16,
    resolver: Arc<dyn DnsResolver>,
    policy: Arc<SsrfPolicy>,
    connect_timeout: Duration,
}

impl DnsPinnedConnector {
    #[must_use]
    pub fn new(
        host: String,
        port: u16,
        resolver: Arc<dyn DnsResolver>,
        policy: Arc<SsrfPolicy>,
        connect_timeout: Duration,
    ) -> Self {
        Self {
            host,
            port,
            resolver,
            policy,
            connect_timeout,
        }
    }
}

impl Service<Uri> for DnsPinnedConnector {
    type Response = TokioIo<TcpStream>;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let host = self.host.clone();
        let port = self.port;
        let resolver = Arc::clone(&self.resolver);
        let policy = Arc::clone(&self.policy);
        let deadline = Instant::now() + self.connect_timeout;
        Box::pin(async move {
            let resolved = match tokio::time::timeout_at(deadline, resolver.resolve(&host)).await {
                Ok(res) => res.map_err(BoxError::from)?,
                Err(_) => {
                    return Err(BoxError::from(ConnectorTimeoutError(
                        "upstream DNS resolve timeout",
                    )));
                }
            };
            let validated = validate_dns_resolved_ips(&host, &resolved, port, &policy)
                .map_err(BoxError::from)?;
            let pinned_addr = SocketAddr::new(validated[0], port);
            let stream =
                match tokio::time::timeout_at(deadline, TcpStream::connect(pinned_addr)).await {
                    Ok(res) => res.map_err(BoxError::from)?,
                    Err(_) => {
                        return Err(BoxError::from(ConnectorTimeoutError(
                            "upstream connect timeout",
                        )));
                    }
                };
            let _ = stream.set_nodelay(true);
            Ok(TokioIo::new(stream))
        })
    }
}

/// Streaming body wrapper enforcing an idle timeout between consecutive frames without
/// bounding total transfer duration, distinguishing downstream (`408`) vs upstream (`504`).
pub struct IdleTimeoutBody<B> {
    inner: B,
    kind: IdleTimeoutKind,
    idle_timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl<B> IdleTimeoutBody<B> {
    /// Wraps a downstream client request body (stalls emit `IdleTimeoutKind::DownstreamClient`).
    #[must_use]
    pub fn downstream(inner: B, idle_timeout: Duration) -> Self {
        Self {
            inner,
            kind: IdleTimeoutKind::DownstreamClient,
            idle_timeout,
            sleep: Box::pin(tokio::time::sleep_until(Instant::now() + idle_timeout)),
        }
    }

    /// Wraps an upstream response body (stalls emit `IdleTimeoutKind::UpstreamResponse`).
    #[must_use]
    pub fn upstream(inner: B, idle_timeout: Duration) -> Self {
        Self {
            inner,
            kind: IdleTimeoutKind::UpstreamResponse,
            idle_timeout,
            sleep: Box::pin(tokio::time::sleep_until(Instant::now() + idle_timeout)),
        }
    }
}

impl<B> Body for IdleTimeoutBody<B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.sleep
                    .as_mut()
                    .reset(Instant::now() + this.idle_timeout);
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err.into()))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => {
                if this.sleep.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Some(Err(Box::new(BodyIdleTimeoutError {
                        kind: this.kind,
                    }))))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Target descriptor for [`HyperUpstreamTransport`].
#[derive(Clone)]
pub struct UpstreamEndpoint {
    pub target: UpstreamTarget,
    pub origin: ConfigOrigin,
    pub allow_private_dns_targets: bool,
    pub tls_client_config: Option<Arc<ClientConfig>>,
}

/// Internal seam separating proxy pipeline logic from `hyper-util` client internals.
pub trait UpstreamTransport: Send + Sync + 'static {
    fn send(
        &self,
        req: Request<BoxBody>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<BoxBody>, TransportError>> + Send + '_>>;
}

enum ClientKind {
    HttpLiteral {
        authority: String,
        client: Client<TimeoutConnector<ValidatedLiteralConnector>, BoxBody>,
    },
    HttpDnsPinned {
        authority: String,
        client: Client<TimeoutConnector<DnsPinnedConnector>, BoxBody>,
    },
    HttpsLiteral {
        authority: String,
        client: Client<TimeoutConnector<HttpsConnector<ValidatedLiteralConnector>>, BoxBody>,
    },
    HttpsDnsPinned {
        authority: String,
        client: Client<TimeoutConnector<HttpsConnector<DnsPinnedConnector>>, BoxBody>,
    },
}

/// `hyper-util` + `hyper-rustls` backed [`UpstreamTransport`].
pub struct HyperUpstreamTransport {
    inner: ClientKind,
    timeouts: UpstreamTimeouts,
}

impl HyperUpstreamTransport {
    /// Builds a transport for `endpoint` using `base_ssrf_policy`, `resolver`, and `timeouts`.
    pub fn build(
        endpoint: &UpstreamEndpoint,
        base_ssrf_policy: &SsrfPolicy,
        resolver: Arc<dyn DnsResolver>,
        timeouts: UpstreamTimeouts,
    ) -> Result<Self, TransportError> {
        let mut effective_policy = base_ssrf_policy.clone();
        // Bootstrap ceiling always wins: private DNS targets require BOTH bootstrap & upstream opt-in.
        effective_policy.allow_private_dns_targets =
            base_ssrf_policy.allow_private_dns_targets && endpoint.allow_private_dns_targets;
        let policy = Arc::new(effective_policy);

        let total_connect_budget = timeouts.connect.saturating_add(timeouts.tls_handshake);
        let port = endpoint.target.port;

        let inner = match (&endpoint.target.scheme, &endpoint.target.host) {
            (UpstreamScheme::Http, UpstreamHost::LiteralIp(ip)) => {
                let addr = SocketAddr::new(*ip, port);
                let conn = TimeoutConnector {
                    inner: ValidatedLiteralConnector {
                        addr,
                        origin: endpoint.origin.clone(),
                        policy,
                        connect_timeout: timeouts.connect,
                    },
                    timeout: timeouts.connect,
                };
                let client = Client::builder(TokioExecutor::new()).build(conn);
                ClientKind::HttpLiteral {
                    authority: addr.to_string(),
                    client,
                }
            }
            (UpstreamScheme::Http, UpstreamHost::Hostname(host)) => {
                let conn = TimeoutConnector {
                    inner: DnsPinnedConnector::new(
                        host.clone(),
                        port,
                        resolver,
                        policy,
                        timeouts.connect,
                    ),
                    timeout: timeouts.connect,
                };
                let client = Client::builder(TokioExecutor::new()).build(conn);
                ClientKind::HttpDnsPinned {
                    authority: format!("{host}:{port}"),
                    client,
                }
            }
            (UpstreamScheme::Https, UpstreamHost::LiteralIp(ip)) => {
                let server_name = endpoint.target.tls_server_name.clone().ok_or_else(|| {
                    TransportError::InvalidUri(
                        "HTTPS literal IP target requires explicit tls_server_name".to_owned(),
                    )
                })?;
                let tls_cfg = build_client_tls_config(endpoint.tls_client_config.as_ref())?;
                let addr = SocketAddr::new(*ip, port);
                let https = HttpsConnectorBuilder::new()
                    .with_tls_config(tls_cfg)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(ValidatedLiteralConnector {
                        addr,
                        origin: endpoint.origin.clone(),
                        policy,
                        connect_timeout: timeouts.connect,
                    });
                let wrapped = TimeoutConnector {
                    inner: https,
                    timeout: total_connect_budget,
                };
                let client = Client::builder(TokioExecutor::new()).build(wrapped);
                ClientKind::HttpsLiteral {
                    authority: format!("{server_name}:{port}"),
                    client,
                }
            }
            (UpstreamScheme::Https, UpstreamHost::Hostname(host)) => {
                let server_name = endpoint
                    .target
                    .tls_server_name
                    .clone()
                    .unwrap_or_else(|| host.clone());
                let tls_cfg = build_client_tls_config(endpoint.tls_client_config.as_ref())?;
                let https = HttpsConnectorBuilder::new()
                    .with_tls_config(tls_cfg)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(DnsPinnedConnector::new(
                        host.clone(),
                        port,
                        resolver,
                        policy,
                        timeouts.connect,
                    ));
                let wrapped = TimeoutConnector {
                    inner: https,
                    timeout: total_connect_budget,
                };
                let client = Client::builder(TokioExecutor::new()).build(wrapped);
                ClientKind::HttpsDnsPinned {
                    authority: format!("{server_name}:{port}"),
                    client,
                }
            }
        };

        Ok(Self { inner, timeouts })
    }
}

fn build_client_tls_config(
    override_cfg: Option<&Arc<ClientConfig>>,
) -> Result<ClientConfig, TransportError> {
    if let Some(cfg) = override_cfg {
        let mut cloned = (**cfg).clone();
        cloned.alpn_protocols.clear();
        return Ok(cloned);
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let root_store = rustls::RootCertStore::empty();
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Upstream(format!("TLS client config error: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(cfg)
}

/// Strictly typed error classifier (zero string-substring matching).
fn map_client_error(err: hyper_util::client::legacy::Error) -> TransportError {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(&err);
    while let Some(e) = cur {
        if let Some(body_err) = e.downcast_ref::<BodyIdleTimeoutError>() {
            return match body_err.kind {
                IdleTimeoutKind::DownstreamClient => TransportError::ClientBodyTimeout,
                IdleTimeoutKind::UpstreamResponse => {
                    TransportError::UpstreamTimeout("upstream body idle timeout")
                }
            };
        }
        if let Some(conn_err) = e.downcast_ref::<ConnectorTimeoutError>() {
            return TransportError::UpstreamTimeout(conn_err.0);
        }
        if let Some(ssrf_err) = e.downcast_ref::<SsrfError>() {
            return TransportError::SsrfBlocked(ssrf_err.to_string());
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::TimedOut
        {
            return TransportError::UpstreamTimeout("upstream I/O timeout");
        }
        cur = e.source();
    }
    TransportError::Upstream(err.to_string())
}

impl UpstreamTransport for HyperUpstreamTransport {
    fn send(
        &self,
        req: Request<BoxBody>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<BoxBody>, TransportError>> + Send + '_>> {
        Box::pin(async move {
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str)
                .to_owned();
            let header_timeout = self.timeouts.response_header;
            let body_idle = self.timeouts.body_idle;

            let resp = match &self.inner {
                ClientKind::HttpLiteral { authority, client } => {
                    send_http(client, authority, &path_and_query, req, header_timeout).await?
                }
                ClientKind::HttpDnsPinned { authority, client } => {
                    send_http(client, authority, &path_and_query, req, header_timeout).await?
                }
                ClientKind::HttpsLiteral { authority, client } => {
                    send_https(client, authority, &path_and_query, req, header_timeout).await?
                }
                ClientKind::HttpsDnsPinned { authority, client } => {
                    send_https(client, authority, &path_and_query, req, header_timeout).await?
                }
            };

            Ok(resp.map(|incoming| IdleTimeoutBody::upstream(incoming, body_idle).boxed_unsync()))
        })
    }
}

async fn send_http<C>(
    client: &Client<C, BoxBody>,
    authority: &str,
    path_and_query: &str,
    mut req: Request<BoxBody>,
    header_timeout: Duration,
) -> Result<Response<hyper::body::Incoming>, TransportError>
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    let uri = Uri::builder()
        .scheme("http")
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .map_err(|e| TransportError::InvalidUri(e.to_string()))?;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_11;
    req.headers_mut().remove(header::TE);

    tokio::time::timeout(header_timeout, client.request(req))
        .await
        .map_err(|_| TransportError::UpstreamTimeout("upstream response header timeout"))?
        .map_err(map_client_error)
}

async fn send_https<C>(
    client: &Client<C, BoxBody>,
    authority: &str,
    path_and_query: &str,
    mut req: Request<BoxBody>,
    header_timeout: Duration,
) -> Result<Response<hyper::body::Incoming>, TransportError>
where
    C: hyper_util::client::legacy::connect::Connect + Clone + Send + Sync + 'static,
{
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(path_and_query)
        .build()
        .map_err(|e| TransportError::InvalidUri(e.to_string()))?;
    *req.uri_mut() = uri;
    *req.version_mut() = Version::HTTP_11;
    req.headers_mut().remove(header::HOST);

    tokio::time::timeout(header_timeout, client.request(req))
        .await
        .map_err(|_| TransportError::UpstreamTimeout("upstream response header timeout"))?
        .map_err(map_client_error)
}

/// Pool cache keyed by `(UpstreamId, target_config_digest)` for strict connection-pool isolation.
pub struct UpstreamTransportPool {
    ssrf_policy: Arc<SsrfPolicy>,
    resolver: Arc<dyn DnsResolver>,
    cache: Mutex<HashMap<UpstreamPool, Arc<HyperUpstreamTransport>>>,
}

impl UpstreamTransportPool {
    /// Creates a new transport pool enforcing `ssrf_policy` via `resolver`.
    #[must_use]
    pub fn new(ssrf_policy: Arc<SsrfPolicy>, resolver: Arc<dyn DnsResolver>) -> Self {
        Self {
            ssrf_policy,
            resolver,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Returns a pooled [`HyperUpstreamTransport`] isolated by `(UpstreamId, config_digest)`.
    pub fn get_or_build(
        &self,
        upstream: &Upstream,
        target: &UpstreamTarget,
        tls_override: Option<Arc<ClientConfig>>,
    ) -> Result<Arc<HyperUpstreamTransport>, TransportError> {
        let config_digest = compute_target_config_digest(upstream, target);
        let key = UpstreamPool {
            upstream_id: upstream.id,
            config_digest,
        };

        {
            let guard = self.cache.lock().expect("transport pool mutex poisoned");
            if let Some(existing) = guard.get(&key) {
                return Ok(Arc::clone(existing));
            }
        }

        let endpoint = UpstreamEndpoint {
            target: target.clone(),
            origin: upstream.origin.clone(),
            allow_private_dns_targets: upstream.allow_private_dns_targets,
            tls_client_config: tls_override,
        };
        let timeouts = UpstreamTimeouts::from(upstream.timeouts);
        let built = Arc::new(HyperUpstreamTransport::build(
            &endpoint,
            &self.ssrf_policy,
            Arc::clone(&self.resolver),
            timeouts,
        )?);

        let mut guard = self.cache.lock().expect("transport pool mutex poisoned");
        let entry = guard.entry(key).or_insert_with(|| Arc::clone(&built));
        Ok(Arc::clone(entry))
    }

    /// Opens and drops a TCP connection to `target`, applying the same D-01 SSRF checks and DNS
    /// validation as proxied requests. A blocked target counts as unhealthy and is never dialled.
    pub async fn probe(
        &self,
        upstream: &Upstream,
        target: &UpstreamTarget,
        limit: Duration,
    ) -> bool {
        // As on the proxy path, private DNS answers need both bootstrap and upstream opt-in.
        let mut policy = (*self.ssrf_policy).clone();
        policy.allow_private_dns_targets &= upstream.allow_private_dns_targets;
        let attempt = async {
            let addrs: Vec<SocketAddr> = match &target.host {
                UpstreamHost::LiteralIp(ip) => validate_literal_target(
                    SocketAddr::new(*ip, target.port),
                    &upstream.origin,
                    &policy,
                )
                .map(|a| vec![a])
                .ok()?,
                UpstreamHost::Hostname(host) => {
                    let ips = self.resolver.resolve(host).await.ok()?;
                    validate_dns_resolved_ips(host, &ips, target.port, &policy)
                        .ok()?
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, target.port))
                        .collect()
                }
            };
            for addr in addrs {
                if TcpStream::connect(addr).await.is_ok() {
                    return Some(());
                }
            }
            None
        };
        tokio::time::timeout(limit, attempt)
            .await
            .ok()
            .flatten()
            .is_some()
    }

    /// Prunes cached transport pools not present in `active_keys` (`(UpstreamId, config_digest)`).
    pub fn prune_inactive(
        &self,
        active_keys: &std::collections::HashSet<(ossyra_domain::UpstreamId, [u8; 32])>,
    ) -> usize {
        let mut guard = self.cache.lock().expect("transport pool mutex poisoned");
        let before = guard.len();
        guard.retain(|k, _| active_keys.contains(&(k.upstream_id, *k.config_digest.as_bytes())));
        before.saturating_sub(guard.len())
    }

    /// Computes the set of active `(UpstreamId, config_digest)` pool keys for a snapshot.
    #[must_use]
    pub fn active_keys_for_snapshot(
        snapshot: &ossyra_policy::CompiledRuntimeSnapshot,
    ) -> std::collections::HashSet<(ossyra_domain::UpstreamId, [u8; 32])> {
        let mut keys = std::collections::HashSet::new();
        for upstream in snapshot.upstreams.values() {
            for target in &upstream.targets {
                let digest = compute_target_config_digest(upstream, target);
                keys.insert((upstream.id, *digest.as_bytes()));
            }
        }
        keys
    }

    /// Returns the number of pooled upstream transports currently cached.
    #[must_use]
    pub fn cached_pool_count(&self) -> usize {
        self.cache
            .lock()
            .expect("transport pool mutex poisoned")
            .len()
    }
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn compute_target_config_digest(upstream: &Upstream, target: &UpstreamTarget) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"ossyra.upstream_pool.v2\0");
    match &target.host {
        UpstreamHost::LiteralIp(ip) => {
            hasher.update([0u8]);
            update_len_prefixed(&mut hasher, ip.to_string().as_bytes());
        }
        UpstreamHost::Hostname(h) => {
            hasher.update([1u8]);
            update_len_prefixed(&mut hasher, h.as_bytes());
        }
    }
    hasher.update(target.port.to_be_bytes());
    hasher.update([match target.scheme {
        UpstreamScheme::Http => 0u8,
        UpstreamScheme::Https => 1u8,
    }]);
    match &target.tls_server_name {
        Some(sni) => {
            hasher.update([1u8]);
            update_len_prefixed(&mut hasher, sni.as_bytes());
        }
        None => hasher.update([0u8]),
    }
    match &upstream.origin {
        ConfigOrigin::StaticFile { source_path } => {
            hasher.update([0u8]);
            update_len_prefixed(&mut hasher, source_path.as_bytes());
        }
        ConfigOrigin::DynamicApi => hasher.update([1u8]),
    }
    match &upstream.tls_client_config {
        Some(tls) => {
            hasher.update([1u8, u8::from(tls.verify_server_cert)]);
            match &tls.ca_bundle_ref {
                Some(ca) => {
                    hasher.update([1u8]);
                    update_len_prefixed(&mut hasher, ca.as_str().as_bytes());
                }
                None => hasher.update([0u8]),
            }
        }
        None => hasher.update([0u8]),
    }
    hasher.update([u8::from(upstream.allow_private_dns_targets)]);
    hasher.update(upstream.timeouts.connect_ms.to_be_bytes());
    hasher.update(upstream.timeouts.tls_handshake_ms.to_be_bytes());
    hasher.update(upstream.timeouts.response_header_ms.to_be_bytes());
    hasher.update(upstream.timeouts.body_idle_ms.to_be_bytes());
    Sha256Digest::from_bytes(hasher.finalize().into())
}
