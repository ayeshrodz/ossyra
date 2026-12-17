//! Upstream HTTP transport abstraction encapsulating `hyper-util` client details.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response, Uri, Version, header};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use thiserror::Error;
use tokio::net::TcpStream;
use tower_service::Service;

use crate::config::UpstreamTarget;
use crate::ssrf::{DnsResolver, SsrfPolicy, validate_dns_resolved_ips};

/// Type-erased streaming HTTP body used across proxy boundaries.
pub type BoxBody = UnsyncBoxBody<Bytes, hyper::Error>;

/// Errors returned by [`UpstreamTransport::send`].
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid upstream URI: {0}")]
    InvalidUri(String),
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

/// Pinned-address TCP connector that dials `SocketAddr` directly without OS DNS resolution,
/// allowing `hyper-rustls` to verify TLS SNI/SAN against the URI's logical hostname.
#[derive(Clone, Copy, Debug)]
struct FixedAddrConnector(SocketAddr);

impl Service<Uri> for FixedAddrConnector {
    type Response = TokioIo<TcpStream>;
    type Error = std::io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let addr = self.0;
        Box::pin(async move {
            let stream = TcpStream::connect(addr).await?;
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
        Box::pin(async move {
            let resolved = resolver.resolve(&host).await?;
            let validated = validate_dns_resolved_ips(&host, &resolved, port, &policy)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e))?;
            let pinned_addr = SocketAddr::new(validated[0], port);
            let stream = TcpStream::connect(pinned_addr).await?;
            let _ = stream.set_nodelay(true);
            Ok(TokioIo::new(stream))
        })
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
        client: Client<HttpsConnector<FixedAddrConnector>, BoxBody>,
    },
    HttpsDnsPinned {
        port: u16,
        tls_server_name: String,
        client: Client<HttpsConnector<DnsPinnedConnector>, BoxBody>,
    },
}

/// `hyper-util` + `hyper-rustls` backed [`UpstreamTransport`].
pub struct HyperUpstreamTransport {
    inner: ClientKind,
}

impl HyperUpstreamTransport {
    /// Creates a new upstream transport for the configured target.
    #[must_use]
    pub fn new(target: UpstreamTarget) -> Self {
        let inner = match target {
            UpstreamTarget::Http1(addr) => {
                let mut http = HttpConnector::new();
                http.enforce_http(true);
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
                    .wrap_connector(FixedAddrConnector(addr));
                let client = Client::builder(TokioExecutor::new()).build(https);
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
                };
                let https = HttpsConnectorBuilder::new()
                    .with_tls_config(tls_cfg)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(connector);
                let client = Client::builder(TokioExecutor::new()).build(https);
                ClientKind::HttpsDnsPinned {
                    port,
                    tls_server_name,
                    client,
                }
            }
        };
        Self { inner }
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

            match &self.inner {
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

                    let resp = client
                        .request(req)
                        .await
                        .map_err(|e| TransportError::Upstream(e.to_string()))?;
                    Ok(resp.map(BodyExt::boxed_unsync))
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

                    let resp = client
                        .request(req)
                        .await
                        .map_err(|e| TransportError::Upstream(e.to_string()))?;
                    Ok(resp.map(BodyExt::boxed_unsync))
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

                    let resp = client
                        .request(req)
                        .await
                        .map_err(|e| TransportError::Upstream(e.to_string()))?;
                    Ok(resp.map(BodyExt::boxed_unsync))
                }
            }
        })
    }
}
