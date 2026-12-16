//! Spike reverse-proxy listener and connection lifecycle management.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::warn;

use crate::config::{HeaderLimits, ListenerMode, ProxyConfig};
use crate::http_hygiene::{
    sanitize_response_headers, validate_and_sanitize_request, validate_raw_h1_head,
};
use crate::transport::{BoxBody, HyperUpstreamTransport, UpstreamTransport};

/// Running spike proxy handle bound to a loopback ephemeral port.
pub struct SpikeProxyHandle {
    addr: SocketAddr,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl SpikeProxyHandle {
    /// Returns the bound listener address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Gracefully stops accepting new connections and awaits active tasks.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

/// Phase 0 networking spike reverse proxy.
pub struct SpikeProxy;

impl SpikeProxy {
    /// Starts the proxy on `127.0.0.1:0` with the default [`HyperUpstreamTransport`].
    pub async fn start(config: ProxyConfig) -> std::io::Result<SpikeProxyHandle> {
        let transport = Arc::new(HyperUpstreamTransport::new(config.upstream.clone()));
        Self::start_with_transport(config, transport).await
    }

    /// Starts the proxy on `127.0.0.1:0` with a caller-supplied [`UpstreamTransport`].
    pub async fn start_with_transport<T: UpstreamTransport>(
        config: ProxyConfig,
        transport: Arc<T>,
    ) -> std::io::Result<SpikeProxyHandle> {
        let listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let addr = listener.local_addr()?;

        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();
        let accept_cancel = cancel.clone();
        let accept_tracker = tracker.clone();

        tracker.spawn(async move {
            loop {
                tokio::select! {
                    () = accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else {
                            break;
                        };
                        let mode = config.listener.clone();
                        let limits = config.header_limits;
                        let is_tls = mode.is_tls();
                        let conn_transport = Arc::clone(&transport);
                        let conn_cancel = accept_cancel.clone();
                        accept_tracker.spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let t = Arc::clone(&conn_transport);
                                async move {
                                    Ok::<_, Infallible>(
                                        handle_request(req, is_tls, peer.ip(), limits, t).await,
                                    )
                                }
                            });
                            match mode {
                                ListenerMode::PlaintextHttp1 => {
                                    serve_strict_h1(stream, limits, svc, conn_cancel).await;
                                }
                                ListenerMode::TlsAlpn(tls_cfg) => {
                                    let acceptor = TlsAcceptor::from(tls_cfg.load_full());
                                    let Ok(tls_stream) = acceptor.accept(stream).await else {
                                        return;
                                    };
                                    if tls_stream.get_ref().1.alpn_protocol() == Some(&b"h2"[..]) {
                                        let io = TokioIo::new(tls_stream);
                                        let builder = auto::Builder::new(TokioExecutor::new());
                                        let conn = builder.serve_connection(io, svc);
                                        tokio::select! {
                                            _ = conn => {}
                                            () = conn_cancel.cancelled() => {}
                                        }
                                    } else {
                                        serve_strict_h1(tls_stream, limits, svc, conn_cancel).await;
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Ok(SpikeProxyHandle {
            addr,
            cancel,
            tracker,
        })
    }
}

async fn handle_request<T: UpstreamTransport>(
    mut req: Request<Incoming>,
    is_tls: bool,
    peer_ip: IpAddr,
    limits: HeaderLimits,
    transport: Arc<T>,
) -> Response<BoxBody> {
    let downstream_version = req.version();

    if let Err(err) = validate_and_sanitize_request(&mut req, is_tls, Some(peer_ip), limits) {
        return reject_response(err.status_code(), downstream_version);
    }

    let boxed_req = req.map(BodyExt::boxed_unsync);
    match transport.send(boxed_req).await {
        Ok(mut resp) => {
            sanitize_response_headers(resp.headers_mut(), downstream_version);
            resp
        }
        Err(err) => {
            warn!(error = %err, "upstream request failed");
            reject_response(StatusCode::BAD_GATEWAY, downstream_version)
        }
    }
}

fn reject_response(status: StatusCode, downstream_version: Version) -> Response<BoxBody> {
    let mut builder = Response::builder().status(status);
    if downstream_version != Version::HTTP_2 {
        builder = builder.header(header::CONNECTION, HeaderValue::from_static("close"));
    }
    builder
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .expect("valid rejection response")
}

async fn serve_strict_h1<IO, S>(
    mut stream: IO,
    limits: HeaderLimits,
    svc: S,
    cancel: CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::HttpService<Incoming, ResBody = BoxBody, Error = Infallible> + 'static,
{
    let max_head_buf = limits.max_total_header_bytes.saturating_add(8 * 1024);
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];

    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        // Fail fast on bare LF before waiting for \r\n\r\n.
        if let Some(lf_pos) = buf.iter().position(|&b| b == b'\n')
            && (lf_pos == 0 || buf[lf_pos - 1] != b'\r')
        {
            write_raw_h1_error(&mut stream, StatusCode::BAD_REQUEST).await;
            return;
        }
        if buf.len() > max_head_buf {
            write_raw_h1_error(&mut stream, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE).await;
            return;
        }
        let read_res = tokio::select! {
            () = cancel.cancelled() => return,
            r = stream.read(&mut tmp) => r,
        };
        match read_res {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return,
        }
    };

    if let Err(err) = validate_raw_h1_head(&buf[..head_end], limits) {
        write_raw_h1_error(&mut stream, err.status_code()).await;
        return;
    }

    let io = TokioIo::new(PrefixedIo {
        prefix: buf,
        offset: 0,
        inner: stream,
    });
    let conn = http1::Builder::new().serve_connection(io, svc);
    tokio::select! {
        _ = conn => {}
        () = cancel.cancelled() => {}
    }
}

async fn write_raw_h1_error<IO: AsyncWrite + Unpin>(stream: &mut IO, status: StatusCode) {
    let reason = status.canonical_reason().unwrap_or("Error");
    let raw = format!(
        "HTTP/1.1 {} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        status.as_u16()
    );
    let _ = stream.write_all(raw.as_bytes()).await;
    let _ = stream.shutdown().await;
}

struct PrefixedIo<IO> {
    prefix: Vec<u8>,
    offset: usize,
    inner: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for PrefixedIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let take = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..take]);
            self.offset += take;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
