//! Deterministic loopback-only upstream server and fault injector.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use socket2::SockRef;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

/// Deterministic synchronization gate for streaming and inflight tests.
#[derive(Clone, Debug, Default)]
pub struct AsyncGate {
    notify: Arc<Notify>,
    released: Arc<std::sync::atomic::AtomicBool>,
}

impl AsyncGate {
    /// Creates a closed gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Opens the gate and wakes all waiters.
    pub fn release(&self) {
        self.released
            .store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Waits until [`Self::release`] has been called.
    pub async fn wait(&self) {
        while !self.released.load(std::sync::atomic::Ordering::Acquire) {
            let notified = self.notify.notified();
            if self.released.load(std::sync::atomic::Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }
}

/// Transport protocol spoken by [`TestUpstream`].
#[derive(Clone)]
pub enum Protocol {
    Http1Only,
    TlsAlpn(Arc<ServerConfig>),
    Http2PriorKnowledge,
    RawTcp,
}

/// Response body generation mode for [`TestUpstream`].
#[derive(Clone)]
pub enum StreamMode {
    Echo,
    Chunked {
        chunks: Vec<Bytes>,
        gate: AsyncGate,
    },
    FixedStream {
        total_bytes: usize,
        chunk_size: usize,
    },
}

/// Fault injection behavior for [`TestUpstream`].
#[derive(Clone, Debug, Default)]
pub enum Fault {
    #[default]
    None,
    RefusedPort,
    StallAfterAccept,
    TcpRst,
    PrematureEof,
}

/// Configuration for spawning a [`TestUpstream`].
#[derive(Clone)]
pub struct TestUpstreamConfig {
    pub protocol: Protocol,
    pub stream_mode: StreamMode,
    pub fault: Fault,
    pub response_status: StatusCode,
    pub response_headers: Vec<(HeaderName, HeaderValue)>,
    pub response_trailers: Vec<(HeaderName, HeaderValue)>,
}

impl Default for TestUpstreamConfig {
    fn default() -> Self {
        Self {
            protocol: Protocol::Http1Only,
            stream_mode: StreamMode::Echo,
            fault: Fault::None,
            response_status: StatusCode::OK,
            response_headers: Vec::new(),
            response_trailers: Vec::new(),
        }
    }
}

/// Recorded inbound request observed by [`TestUpstream`].
#[derive(Clone, Debug)]
pub struct CapturedRequest {
    pub version: Version,
    pub method: Method,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub body_len: usize,
    pub body_sha256: [u8; 32],
}

impl CapturedRequest {
    /// Returns all header values matching `name` (case-insensitive).
    #[must_use]
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

/// Running loopback-only test upstream server.
pub struct TestUpstream {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    cancel: CancellationToken,
    tracker: TaskTracker,
}

impl TestUpstream {
    /// Spawns a new loopback-only upstream server on `127.0.0.1:0`.
    pub async fn start(config: TestUpstreamConfig) -> std::io::Result<Self> {
        let listener =
            TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let addr = listener.local_addr()?;

        let captured = Arc::new(Mutex::new(Vec::new()));
        let cancel = CancellationToken::new();
        let tracker = TaskTracker::new();

        if matches!(config.fault, Fault::RefusedPort) {
            drop(listener);
            return Ok(Self {
                addr,
                captured,
                cancel,
                tracker,
            });
        }

        let accept_cancel = cancel.clone();
        let accept_tracker = tracker.clone();
        let accept_captured = Arc::clone(&captured);

        tracker.spawn(async move {
            loop {
                tokio::select! {
                    () = accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, _peer)) = res else {
                            break;
                        };
                        let cfg = config.clone();
                        let cap = Arc::clone(&accept_captured);
                        let conn_cancel = accept_cancel.clone();
                        accept_tracker.spawn(async move {
                            handle_connection(stream, cfg, cap, conn_cancel).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            captured,
            cancel,
            tracker,
        })
    }

    /// Returns the bound loopback socket address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a snapshot of all requests received so far.
    #[must_use]
    pub fn captured_requests(&self) -> Vec<CapturedRequest> {
        self.captured
            .lock()
            .expect("captured requests lock")
            .clone()
    }

    /// Gracefully stops accepting new connections and waits for active tasks to finish.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }
}

impl Drop for TestUpstream {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    config: TestUpstreamConfig,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
    cancel: CancellationToken,
) {
    match config.fault {
        Fault::RefusedPort => return,
        Fault::StallAfterAccept => {
            cancel.cancelled().await;
            return;
        }
        Fault::TcpRst => {
            let sock = SockRef::from(&stream);
            let _ = sock.set_linger(Some(Duration::ZERO));
            drop(stream);
            return;
        }
        Fault::PrematureEof => {
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial")
                .await;
            let _ = stream.shutdown().await;
            return;
        }
        Fault::None => {}
    }

    let protocol = config.protocol.clone();
    let svc = move |req: Request<Incoming>| {
        let cfg = config.clone();
        let cap = Arc::clone(&captured);
        async move { handle_request(req, cfg, cap).await }
    };

    match protocol {
        Protocol::RawTcp => {
            let _ = stream.shutdown().await;
        }
        Protocol::Http1Only => {
            let io = TokioIo::new(stream);
            let conn = http1::Builder::new().serve_connection(io, service_fn(svc));
            tokio::select! {
                _ = conn => {}
                () = cancel.cancelled() => {}
            }
        }
        Protocol::Http2PriorKnowledge => {
            let io = TokioIo::new(stream);
            let conn =
                http2::Builder::new(TokioExecutor::new()).serve_connection(io, service_fn(svc));
            tokio::select! {
                _ = conn => {}
                () = cancel.cancelled() => {}
            }
        }
        Protocol::TlsAlpn(ref server_cfg) => {
            let acceptor = TlsAcceptor::from(Arc::clone(server_cfg));
            let tls_stream = tokio::select! {
                () = cancel.cancelled() => return,
                res = acceptor.accept(stream) => match res {
                    Ok(s) => s,
                    Err(_) => return,
                },
            };
            let io = TokioIo::new(tls_stream);
            let builder = auto::Builder::new(TokioExecutor::new());
            let conn = builder.serve_connection(io, service_fn(svc));
            tokio::select! {
                _ = conn => {}
                () = cancel.cancelled() => {}
            }
        }
    }
}

async fn handle_request(
    req: Request<Incoming>,
    config: TestUpstreamConfig,
    captured: Arc<Mutex<Vec<CapturedRequest>>>,
) -> Result<Response<UpstreamBody>, Infallible> {
    let version = req.version();
    let method = req.method().clone();
    let uri = req.uri().to_string();
    let headers: Vec<(String, String)> = req
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_owned(),
                v.to_str().unwrap_or("<non-utf8>").to_owned(),
            )
        })
        .collect();

    let collected = req
        .into_body()
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();

    let mut hasher = Sha256::new();
    hasher.update(&collected);
    let digest: [u8; 32] = hasher.finalize().into();

    {
        let mut guard = captured.lock().expect("captured requests lock");
        guard.push(CapturedRequest {
            version,
            method,
            uri,
            headers,
            body_len: collected.len(),
            body_sha256: digest,
        });
    }

    let trailers = if config.response_trailers.is_empty() {
        None
    } else {
        let mut map = HeaderMap::new();
        for (name, value) in config.response_trailers {
            map.append(name, value);
        }
        Some(map)
    };

    let body = match config.stream_mode {
        StreamMode::Echo => UpstreamBody::from_chunks(vec![collected], None, trailers),
        StreamMode::Chunked { chunks, gate } => {
            UpstreamBody::from_chunks(chunks, Some(gate), trailers)
        }
        StreamMode::FixedStream {
            total_bytes,
            chunk_size,
        } => UpstreamBody::fixed_stream(total_bytes, chunk_size.max(1), trailers),
    };

    let mut resp = Response::builder().status(config.response_status);
    for (name, value) in config.response_headers {
        resp = resp.header(name, value);
    }
    Ok(resp.body(body).expect("valid test upstream response"))
}

struct UpstreamBody {
    chunks: std::collections::VecDeque<Bytes>,
    fixed_remaining: usize,
    fixed_template: Option<Bytes>,
    gate: Option<AsyncGate>,
    emitted_first: bool,
    gate_fut: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    trailers: Option<HeaderMap>,
}

impl UpstreamBody {
    fn from_chunks(
        chunks: Vec<Bytes>,
        gate: Option<AsyncGate>,
        trailers: Option<HeaderMap>,
    ) -> Self {
        Self {
            chunks: chunks.into_iter().filter(|c| !c.is_empty()).collect(),
            fixed_remaining: 0,
            fixed_template: None,
            gate,
            emitted_first: false,
            gate_fut: None,
            trailers,
        }
    }

    fn fixed_stream(total_bytes: usize, chunk_size: usize, trailers: Option<HeaderMap>) -> Self {
        let template_len = chunk_size.min(total_bytes.max(1));
        Self {
            chunks: std::collections::VecDeque::new(),
            fixed_remaining: total_bytes,
            fixed_template: Some(Bytes::from(vec![b'x'; template_len])),
            gate: None,
            emitted_first: false,
            gate_fut: None,
            trailers,
        }
    }
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = Infallible;

    fn size_hint(&self) -> hyper::body::SizeHint {
        if self.gate.is_none() && self.trailers.is_none() {
            let queued: u64 = self.chunks.iter().map(|c| c.len() as u64).sum();
            let exact = queued.saturating_add(self.fixed_remaining as u64);
            hyper::body::SizeHint::with_exact(exact)
        } else {
            hyper::body::SizeHint::default()
        }
    }

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.emitted_first
            && !self.chunks.is_empty()
            && let Some(gate) = self.gate.clone()
        {
            let fut = self
                .gate_fut
                .get_or_insert_with(|| Box::pin(async move { gate.wait().await }));
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    self.gate = None;
                    self.gate_fut = None;
                }
            }
        }

        if let Some(chunk) = self.chunks.pop_front() {
            self.emitted_first = true;
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }

        if self.fixed_remaining > 0
            && let Some(template) = &self.fixed_template
        {
            let take = self.fixed_remaining.min(template.len());
            let chunk = template.slice(..take);
            self.fixed_remaining -= take;
            self.emitted_first = true;
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }

        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }

        Poll::Ready(None)
    }
}
