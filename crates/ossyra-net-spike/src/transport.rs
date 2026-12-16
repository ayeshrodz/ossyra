//! Upstream HTTP transport abstraction encapsulating `hyper-util` client details.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;

use bytes::Bytes;
use http::{Request, Response, Uri, Version, header};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use thiserror::Error;

use crate::config::UpstreamTarget;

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

enum ClientKind {
    Http1 {
        addr: SocketAddr,
        client: Client<HttpConnector, BoxBody>,
    },
    HttpsAlpn {
        addr: SocketAddr,
        server_name: String,
        client: Client<HttpsConnector<HttpConnector>, BoxBody>,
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
                let mut http = HttpConnector::new();
                http.enforce_http(false);
                // Bind IPv4 loopback when targeting IPv4 loopback to avoid IPv6 localhost mismatch.
                if addr.is_ipv4() && addr.ip().is_loopback() {
                    http.set_local_address(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
                }
                let mut tls_cfg = (*client_config).clone();
                // hyper-rustls sets ALPN itself via enable_http1/enable_http2.
                tls_cfg.alpn_protocols.clear();
                let https = HttpsConnectorBuilder::new()
                    .with_tls_config(tls_cfg)
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(http);
                let client = Client::builder(TokioExecutor::new()).build(https);
                ClientKind::HttpsAlpn {
                    addr,
                    server_name,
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
            }
        })
    }
}
