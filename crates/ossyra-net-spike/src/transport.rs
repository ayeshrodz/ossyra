//! Upstream HTTP transport abstraction encapsulating `hyper-util` client details.

use std::error::Error as StdError;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, Uri, Version, header};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::body::{Body, Frame, SizeHint};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::time::{Instant, Sleep};
use tower_service::Service;

use crate::config::UpstreamTarget;
use crate::ssrf::{DnsResolver, SsrfPolicy, validate_dns_resolved_ips};

/// Boxed error type for streaming HTTP bodies.
pub type BoxError = Box<dyn StdError + Send + Sync>;

/// Type-erased streaming HTTP body used across proxy boundaries.
pub type BoxBody = UnsyncBoxBody<Bytes, BoxError>;

/// Layered timeout configuration for [`HyperUpstreamTransport`].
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

/// Errors returned by [`UpstreamTransport::send`].
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid upstream URI: {0}")]
    InvalidUri(String),
    #[error("upstream timeout: {0}")]
    Timeout(&'static str),
    #[error("upstream request failed: {0}")]
    Upstream(String),
}

/// Internal seam separating proxy pipeline logic from `hyper-util` client internals.
pub trait UpstreamTransport: Send + Sync + 'static {
    fn send(
        &self,
        req: Request<BoxBody>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<BoxBody>, TransportError>> + Send + '_>>;
}

/// Wraps a connector service with an explicit timeout (used for upstream TLS handshakes).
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
                Err(_) => Err(BoxError::from(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "upstream TLS handshake timeout",
                ))),
            }
        })
    }
}

/// Pinned-address TCP connector that dials `SocketAddr` directly without OS DNS resolution,
/// allowing `hyper-rustls` to verify TLS SNI/SAN against the URI's logical hostname.
#[derive(Clone, Copy, Debug)]
struct FixedAddrConnector {
    addr: SocketAddr,
    connect_timeout: Duration,
}

impl Service<Uri> for FixedAddrConnector {
    type Response = TokioIo<TcpStream>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let addr = self.addr;
        let timeout = self.connect_timeout;
        Box::pin(async move {
            let stream = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(res) => res?,
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream connect timeout",
                    ));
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
struct DnsPinnedConnector {
    host: String,
    port: u16,
    resolver: Arc<dyn DnsResolver>,
    policy: Arc<SsrfPolicy>,
    connect_timeout: Duration,
}

impl Service<Uri> for DnsPinnedConnector {
    type Response = TokioIo<TcpStream>;
    type Error = std::io::Error;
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
                Ok(res) => res?,
                Err(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream connect timeout",
                    ));
                }
            };
            let validated = validate_dns_resolved_ips(&host, &resolved, port, &policy)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
            let pinned_addr = SocketAddr::new(validated[0], port);
            let stream =
                match tokio::time::timeout_at(deadline, TcpStream::connect(pinned_addr)).await {
                    Ok(res) => res?,
                    Err(_) => {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "upstream connect timeout",
                        ));
                    }
                };
            let _ = stream.set_nodelay(true);
            Ok(TokioIo::new(stream))
        })
    }
}

/// Streaming body wrapper enforcing an idle timeout between consecutive frames without
/// bounding total transfer duration.
pub(crate) struct IdleTimeoutBody<B> {
    inner: B,
    idle_timeout: Duration,
    sleep: Pin<Box<Sleep>>,
}

impl<B> IdleTimeoutBody<B> {
    pub(crate) fn new(inner: B, idle_timeout: Duration) -> Self {
        Self {
            inner,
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
                    Poll::Ready(Some(Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream body idle timeout",
                    )))))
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

enum ClientKind {
    Http1 {
        addr: SocketAddr,
        client: Client<HttpConnector, BoxBody>,
    },
    HttpsAlpn {
        addr: SocketAddr,
        server_name: String,
        client: Client<TimeoutConnector<HttpsConnector<FixedAddrConnector>>, BoxBody>,
    },
    HttpsDnsPinned {
        port: u16,
        tls_server_name: String,
        client: Client<TimeoutConnector<HttpsConnector<DnsPinnedConnector>>, BoxBody>,
    },
}

/// `hyper-util` + `hyper-rustls` backed [`UpstreamTransport`].
pub struct HyperUpstreamTransport {
    inner: ClientKind,
    timeouts: UpstreamTimeouts,
}

impl HyperUpstreamTransport {
    /// Creates a new upstream transport with default layered timeouts.
    #[must_use]
    pub fn new(target: UpstreamTarget) -> Self {
        Self::new_with_timeouts(target, UpstreamTimeouts::default())
    }

    /// Creates a new upstream transport with explicit layered timeouts.
    #[must_use]
    pub fn new_with_timeouts(target: UpstreamTarget, timeouts: UpstreamTimeouts) -> Self {
        let inner = match target {
            UpstreamTarget::Http1(addr) => {
                let mut http = HttpConnector::new();
                http.enforce_http(true);
                http.set_connect_timeout(Some(timeouts.connect));
                let client = Client::builder(TokioExecutor::new()).build(http);
                ClientKind::Http1 { addr, client }
            }
            UpstreamTarget::HttpsAlpn {
                addr,
                server_name,
                client_config,
            } => {
                let mut tls_cfg = (*client_config).clone();
                // hyper-rustls sets ALPN itself via enable_http1/enable_http2.
                tls_cfg.alpn_protocols.clear();
                let https = HttpsConnectorBuilder::new()
                    .with_tls_config(tls_cfg)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(FixedAddrConnector {
                        addr,
                        connect_timeout: timeouts.connect,
                    });
                let wrapped = TimeoutConnector {
                    inner: https,
                    timeout: timeouts.connect.saturating_add(timeouts.tls_handshake),
                };
                let client = Client::builder(TokioExecutor::new()).build(wrapped);
                ClientKind::HttpsAlpn {
                    addr,
                    server_name,
                    client,
                }
            }
            UpstreamTarget::HttpsDnsPinned {
                host,
                port,
                tls_server_name,
                client_config,
                resolver,
                ssrf_policy,
            } => {
                let mut tls_cfg = (*client_config).clone();
                tls_cfg.alpn_protocols.clear();
                let connector = DnsPinnedConnector {
                    host,
                    port,
                    resolver,
                    policy: ssrf_policy,
                    connect_timeout: timeouts.connect,
                };
                let https = HttpsConnectorBuilder::new()
                    .with_tls_config(tls_cfg)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(connector);
                let wrapped = TimeoutConnector {
                    inner: https,
                    timeout: timeouts.connect.saturating_add(timeouts.tls_handshake),
                };
                let client = Client::builder(TokioExecutor::new()).build(wrapped);
                ClientKind::HttpsDnsPinned {
                    port,
                    tls_server_name,
                    client,
                }
            }
        };
        Self { inner, timeouts }
    }
}

fn is_timeout_error(err: &(dyn StdError + 'static)) -> bool {
    let mut cur: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && io_err.kind() == std::io::ErrorKind::TimedOut
        {
            return true;
        }
        if e.to_string().to_ascii_lowercase().contains("timed out")
            || e.to_string().to_ascii_lowercase().contains("timeout")
        {
            return true;
        }
        cur = e.source();
    }
    false
}

fn map_client_error(err: hyper_util::client::legacy::Error) -> TransportError {
    if is_timeout_error(&err) {
        TransportError::Timeout("upstream connect or TLS handshake timeout")
    } else {
        TransportError::Upstream(err.to_string())
    }
}

impl UpstreamTransport for HyperUpstreamTransport {
    fn send(
        &self,
        mut req: Request<BoxBody>,
    ) -> Pin<Box<dyn Future<Output = Result<Response<BoxBody>, TransportError>> + Send + '_>> {
        Box::pin(async move {
            let path_and_query = req
                .uri()
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            let header_timeout = self.timeouts.response_header;
            let body_idle = self.timeouts.body_idle;

            let resp = match &self.inner {
                ClientKind::Http1 { addr, client } => {
                    let uri = Uri::builder()
                        .scheme("http")
                        .authority(addr.to_string())
                        .path_and_query(path_and_query)
                        .build()
                        .map_err(|e| TransportError::InvalidUri(e.to_string()))?;
                    *req.uri_mut() = uri;
                    *req.version_mut() = Version::HTTP_11;
                    req.headers_mut().remove(header::TE);

                    tokio::time::timeout(header_timeout, client.request(req))
                        .await
                        .map_err(|_| TransportError::Timeout("upstream response header timeout"))?
                        .map_err(map_client_error)?
                }
                ClientKind::HttpsAlpn {
                    addr,
                    server_name,
                    client,
                } => {
                    let authority = format!("{server_name}:{}", addr.port());
                    let uri = Uri::builder()
                        .scheme("https")
                        .authority(authority)
                        .path_and_query(path_and_query)
                        .build()
                        .map_err(|e| TransportError::InvalidUri(e.to_string()))?;
                    *req.uri_mut() = uri;
                    // Let hyper-rustls negotiate HTTP/2 or HTTP/1.1 via ALPN.
                    *req.version_mut() = Version::HTTP_11;
                    req.headers_mut().remove(header::HOST);

                    tokio::time::timeout(header_timeout, client.request(req))
                        .await
                        .map_err(|_| TransportError::Timeout("upstream response header timeout"))?
                        .map_err(map_client_error)?
                }
                ClientKind::HttpsDnsPinned {
                    port,
                    tls_server_name,
                    client,
                } => {
                    let authority = format!("{tls_server_name}:{port}");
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
                        .map_err(|_| TransportError::Timeout("upstream response header timeout"))?
                        .map_err(map_client_error)?
                }
            };

            Ok(resp.map(|incoming| IdleTimeoutBody::new(incoming, body_idle).boxed_unsync()))
        })
    }
}
