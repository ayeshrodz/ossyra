//! Spike reverse-proxy listener and connection lifecycle management.

use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::graceful::{GracefulShutdown, Watcher};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tokio::net::TcpListener;
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::warn;

use crate::config::{HeaderLimits, ListenerMode, ProxyConfig};
use crate::http_hygiene::{
    RawH1Framing, sanitize_response_headers, scan_h1_bytes_incremental,
    validate_and_sanitize_request, validate_raw_h1_head, validate_raw_h1_trailers,
};
use crate::tls::{ConnectionContext, canonicalize_hostname, validate_sni_host_match};
use crate::transport::{
    BoxBody, HyperUpstreamTransport, IdleTimeoutBody, TransportError, UpstreamTimeouts,
    UpstreamTransport,
};

/// Result of [`SpikeProxyHandle::shutdown_graceful`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownOutcome {
    /// All in-flight connections drained cleanly before the deadline.
    DrainedCleanly,
    /// Drain deadline expired before all in-flight connections completed.
    DrainDeadlineExceeded,
}

/// Running spike proxy handle bound to a loopback ephemeral port.
pub struct SpikeProxyHandle {
    addr: SocketAddr,
    accept_cancel: CancellationToken,
    force_cancel: CancellationToken,
    graceful_rx: Option<tokio::sync::oneshot::Receiver<GracefulShutdown>>,
    tracker: TaskTracker,
}

impl SpikeProxyHandle {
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

impl Drop for SpikeProxyHandle {
    fn drop(&mut self) {
        self.accept_cancel.cancel();
        self.force_cancel.cancel();
    }
}

/// Phase 0 networking spike reverse proxy.
pub struct SpikeProxy;

impl SpikeProxy {
    /// Starts the proxy on `127.0.0.1:0` with the default [`HyperUpstreamTransport`].
    pub async fn start(config: ProxyConfig) -> std::io::Result<SpikeProxyHandle> {
        let timeouts = UpstreamTimeouts {
            connect: config.connect_timeout,
            tls_handshake: config.upstream_tls_handshake_timeout,
            response_header: config.upstream_response_header_timeout,
            body_idle: config.body_idle_timeout,
        };
        let transport = Arc::new(HyperUpstreamTransport::new_with_timeouts(
            config.upstream.clone(),
            timeouts,
        ));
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

        let accept_cancel = CancellationToken::new();
        let force_cancel = CancellationToken::new();
        let graceful = GracefulShutdown::new();
        let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel();
        let tracker = TaskTracker::new();
        let loop_accept_cancel = accept_cancel.clone();
        let loop_force_cancel = force_cancel.clone();
        let accept_tracker = tracker.clone();

        tracker.spawn(async move {
            loop {
                tokio::select! {
                    () = loop_accept_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((stream, peer)) = res else {
                            break;
                        };
                        let _ = stream.set_nodelay(true);
                        let mode = config.listener.clone();
                        let limits = config.header_limits;
                        let tls_timeout = config.tls_handshake_timeout;
                        let head_timeout = config.h1_head_read_timeout;
                        let body_idle_timeout = config.body_idle_timeout;
                        let h2_max_streams = config.h2_max_concurrent_streams;
                        let require_sni = config.require_sni;
                        let is_tls = mode.is_tls();
                        let conn_transport = Arc::clone(&transport);
                        let conn_cancel = loop_force_cancel.clone();
                        let conn_watcher = graceful.watcher();
                        accept_tracker.spawn(async move {
                            match mode {
                                ListenerMode::PlaintextHttp1 => {
                                    let conn_ctx = ConnectionContext {
                                        peer_addr: peer,
                                        tls_sni: None,
                                        tls_version: None,
                                    };
                                    serve_strict_h1(
                                        stream,
                                        limits,
                                        head_timeout,
                                        body_idle_timeout,
                                        is_tls,
                                        require_sni,
                                        conn_ctx,
                                        conn_transport,
                                        conn_cancel,
                                        conn_watcher,
                                    )
                                    .await;
                                }
                                ListenerMode::TlsAlpn(tls_cfg) => {
                                    let acceptor = TlsAcceptor::from(tls_cfg.load_full());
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
                                        // Strictly serve HTTP/2 when ALPN negotiates `h2`; never fall back to HTTP/1.1.
                                        let io = TokioIo::new(tls_stream);
                                        let svc = service_fn(move |req: Request<Incoming>| {
                                            let t = Arc::clone(&conn_transport);
                                            let ctx = conn_ctx.clone();
                                            async move {
                                                Ok::<_, Infallible>(
                                                    handle_request(
                                                        req,
                                                        is_tls,
                                                        require_sni,
                                                        ctx,
                                                        limits,
                                                        body_idle_timeout,
                                                        t,
                                                        None,
                                                    )
                                                    .await,
                                                )
                                            }
                                        });
                                        let mut h2_builder =
                                            http2::Builder::new(TokioExecutor::new());
                                        h2_builder.max_concurrent_streams(h2_max_streams);
                                        h2_builder.max_header_list_size(
                                            u32::try_from(limits.max_total_header_bytes)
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
                                            limits,
                                            head_timeout,
                                            body_idle_timeout,
                                            is_tls,
                                            require_sni,
                                            conn_ctx,
                                            conn_transport,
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

        Ok(SpikeProxyHandle {
            addr,
            accept_cancel,
            force_cancel,
            graceful_rx: Some(graceful_rx),
            tracker,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_request<T: UpstreamTransport>(
    mut req: Request<Incoming>,
    is_tls: bool,
    require_sni: bool,
    conn_ctx: ConnectionContext,
    limits: HeaderLimits,
    body_idle_timeout: Duration,
    transport: Arc<T>,
    h1_rejected: Option<Arc<Mutex<Option<StatusCode>>>>,
) -> Response<BoxBody> {
    let downstream_version = req.version();

    if let Err(err) =
        validate_and_sanitize_request(&mut req, is_tls, Some(conn_ctx.peer_addr.ip()), limits)
    {
        return reject_response(err.status_code(), downstream_version);
    }

    if is_tls {
        let effective_host = req
            .headers()
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if let Err(status) = validate_sni_host_match(&conn_ctx, effective_host, require_sni) {
            return reject_response(status, downstream_version);
        }
    }

    // Bound stalled/Slow-POST downstream request bodies with `body_idle_timeout`.
    let boxed_req = req.map(|b| IdleTimeoutBody::new(b, body_idle_timeout).boxed_unsync());
    match transport.send(boxed_req).await {
        Ok(mut resp) => {
            if let Some(ref rej) = h1_rejected
                && let Some(client_status) = rej.lock().expect("rejected lock").take()
            {
                return reject_response(client_status, downstream_version);
            }
            sanitize_response_headers(resp.headers_mut(), downstream_version);
            resp
        }
        Err(err) => {
            if let Some(ref rej) = h1_rejected
                && let Some(client_status) = rej.lock().expect("rejected lock").take()
            {
                return reject_response(client_status, downstream_version);
            }
            let status = match err {
                TransportError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
                _ => StatusCode::BAD_GATEWAY,
            };
            warn!(error = %err, status = status.as_u16(), "upstream request failed");
            reject_response(status, downstream_version)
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

#[allow(clippy::too_many_arguments)]
async fn serve_strict_h1<IO, T>(
    stream: IO,
    limits: HeaderLimits,
    head_timeout: Duration,
    body_idle_timeout: Duration,
    is_tls: bool,
    require_sni: bool,
    conn_ctx: ConnectionContext,
    transport: Arc<T>,
    cancel: CancellationToken,
    watcher: Watcher,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: UpstreamTransport,
{
    let (read_half, write_half) = tokio::io::split(stream);
    let shared_writer = Arc::new(tokio::sync::Mutex::new(write_half));
    let rejected = Arc::new(Mutex::new(None));

    let strict_io = StrictH1Io::new(
        read_half,
        Arc::clone(&shared_writer),
        limits,
        head_timeout,
        Arc::clone(&rejected),
    );
    let io = TokioIo::new(strict_io);

    let svc_rejected = Arc::clone(&rejected);
    let svc = service_fn(move |req: Request<Incoming>| {
        let t = Arc::clone(&transport);
        let r = Arc::clone(&svc_rejected);
        let ctx = conn_ctx.clone();
        async move {
            Ok::<_, Infallible>(
                handle_request(
                    req,
                    is_tls,
                    require_sni,
                    ctx,
                    limits,
                    body_idle_timeout,
                    t,
                    Some(r),
                )
                .await,
            )
        }
    });

    let max_buf = limits
        .max_total_header_bytes
        .saturating_add(8 * 1024)
        .max(8 * 1024);
    let mut builder = http1::Builder::new();
    builder.max_headers(limits.max_header_count.max(16));
    builder.max_buf_size(max_buf);

    let conn = builder.serve_connection(io, svc);
    let watched = watcher.watch(conn);
    tokio::select! {
        _ = watched => {}
        () = cancel.cancelled() => return,
    }

    let status = *rejected.lock().expect("rejected lock");
    if let Some(code) = status {
        let mut writer = shared_writer.lock().await;
        write_raw_h1_error(&mut *writer, code).await;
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

/// Framing-aware HTTP/1.1 stream wrapper that validates EVERY request head across keep-alive
/// and pipelined connections before `hyper` parses it, without buffering request bodies.
struct StrictH1Io<IO> {
    reader: ReadHalf<IO>,
    writer: Arc<tokio::sync::Mutex<WriteHalf<IO>>>,
    limits: HeaderLimits,
    max_head_buf: usize,
    head_timeout: Duration,
    rejected: Arc<Mutex<Option<StatusCode>>>,
    state: H1State,
}

enum H1State {
    ReadingHead {
        buf: Vec<u8>,
        scanned_pos: usize,
        head_end: Option<usize>,
        emit_pos: usize,
        framing: RawH1Framing,
        deadline: Option<Pin<Box<Sleep>>>,
    },
    FixedBody {
        rem: u64,
        buffered: Vec<u8>,
        offset: usize,
    },
    ChunkedSizeLine {
        buf: Vec<u8>,
        scanned_pos: usize,
        line_end: Option<usize>,
        emit_pos: usize,
        chunk_size: u64,
        deadline: Option<Pin<Box<Sleep>>>,
    },
    ChunkedData {
        rem: u64,
        buffered: Vec<u8>,
        offset: usize,
        crlf_rem: usize,
        crlf_buf: [u8; 2],
    },
    ChunkedTrailers {
        buf: Vec<u8>,
        scanned_pos: usize,
        end_pos: Option<usize>,
        emit_pos: usize,
        deadline: Option<Pin<Box<Sleep>>>,
    },
    Failed,
}

impl<IO> StrictH1Io<IO> {
    fn new(
        reader: ReadHalf<IO>,
        writer: Arc<tokio::sync::Mutex<WriteHalf<IO>>>,
        limits: HeaderLimits,
        head_timeout: Duration,
        rejected: Arc<Mutex<Option<StatusCode>>>,
    ) -> Self {
        let max_head_buf = limits.max_total_header_bytes.saturating_add(8 * 1024);
        Self {
            reader,
            writer,
            limits,
            max_head_buf,
            head_timeout,
            rejected,
            state: H1State::ReadingHead {
                buf: Vec::new(),
                scanned_pos: 0,
                head_end: None,
                emit_pos: 0,
                framing: RawH1Framing::None,
                deadline: None,
            },
        }
    }

    fn fail(&mut self, status: StatusCode) -> std::io::Error {
        *self.rejected.lock().expect("rejected lock") = Some(status);
        self.state = H1State::Failed;
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("strict HTTP/1.1 framing rejected ({})", status.as_u16()),
        )
    }

    fn enter_reading_head(&mut self, leftover: Vec<u8>) {
        self.state = H1State::ReadingHead {
            buf: leftover,
            scanned_pos: 0,
            head_end: None,
            emit_pos: 0,
            framing: RawH1Framing::None,
            deadline: None,
        };
    }
}

fn take_tail(mut vec: Vec<u8>, from: usize) -> Vec<u8> {
    if from >= vec.len() {
        Vec::new()
    } else {
        vec.split_off(from)
    }
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, ()> {
    let trimmed = line.strip_suffix(b"\r\n").ok_or(())?;
    if trimmed.is_empty() {
        return Err(());
    }
    // Reject bare LF, lone CR, NUL, and non-HTAB CTLs anywhere in the line including extensions.
    if trimmed
        .iter()
        .any(|&b| matches!(b, 0x00..=0x08 | 0x0A..=0x1F | 0x7F))
    {
        return Err(());
    }
    let size_part = trimmed.split(|&b| b == b';').next().unwrap_or(b"");
    if size_part.is_empty() || !size_part.iter().all(u8::is_ascii_hexdigit) {
        return Err(());
    }
    let s = std::str::from_utf8(size_part).map_err(|_| ())?;
    u64::from_str_radix(s, 16).map_err(|_| ())
}

impl<IO: AsyncRead + Unpin> AsyncRead for StrictH1Io<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();

        loop {
            match &mut this.state {
                H1State::Failed => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "strict HTTP/1.1 framing rejected",
                    )));
                }
                H1State::ReadingHead {
                    buf,
                    scanned_pos,
                    head_end,
                    emit_pos,
                    framing,
                    deadline,
                } => {
                    if let Some(end) = *head_end {
                        let avail = &buf[*emit_pos..end];
                        let take = avail.len().min(out.remaining());
                        out.put_slice(&avail[..take]);
                        *emit_pos += take;
                        if *emit_pos == end {
                            let next_framing = *framing;
                            let leftover = take_tail(std::mem::take(buf), end);
                            match next_framing {
                                RawH1Framing::None | RawH1Framing::Fixed(0) => {
                                    this.enter_reading_head(leftover);
                                }
                                RawH1Framing::Fixed(rem) => {
                                    this.state = H1State::FixedBody {
                                        rem,
                                        buffered: leftover,
                                        offset: 0,
                                    };
                                }
                                RawH1Framing::Chunked => {
                                    this.state = H1State::ChunkedSizeLine {
                                        buf: leftover,
                                        scanned_pos: 0,
                                        line_end: None,
                                        emit_pos: 0,
                                        chunk_size: 0,
                                        deadline: None,
                                    };
                                }
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }

                    // Locate `\r\n\r\n` BEFORE scanning so request body bytes arriving in the same
                    // TCP segment are never scanned as HTTP header bytes.
                    if !buf.is_empty() {
                        if buf[0] == b'\r' || buf[0] == b'\n' {
                            return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                        }
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            if end > this.max_head_buf {
                                return Poll::Ready(Err(
                                    this.fail(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                                ));
                            }
                            match validate_raw_h1_head(&buf[..end], this.limits) {
                                Ok(f) => {
                                    *head_end = Some(end);
                                    *framing = f;
                                    *deadline = None;
                                    continue;
                                }
                                Err(err) => {
                                    return Poll::Ready(Err(this.fail(err.status_code())));
                                }
                            }
                        }
                        if let Err(err) = scan_h1_bytes_incremental(buf, scanned_pos, true) {
                            return Poll::Ready(Err(this.fail(err.status_code())));
                        }
                        if buf.len() > this.max_head_buf {
                            return Poll::Ready(Err(
                                this.fail(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                            ));
                        }
                    }

                    let mut tmp = [0u8; 2048];
                    let mut tmp_buf = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.reader).poll_read(cx, &mut tmp_buf) {
                        Poll::Pending => {
                            let sleep = deadline.get_or_insert_with(|| {
                                Box::pin(tokio::time::sleep_until(
                                    Instant::now() + this.head_timeout,
                                ))
                            });
                            if sleep.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(Err(this.fail(StatusCode::REQUEST_TIMEOUT)));
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp_buf.filled().len();
                            if n == 0 {
                                if buf.is_empty() {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                            }
                            buf.extend_from_slice(tmp_buf.filled());
                        }
                    }
                }
                H1State::FixedBody {
                    rem,
                    buffered,
                    offset,
                } => {
                    if *rem == 0 {
                        let leftover = take_tail(std::mem::take(buffered), *offset);
                        this.enter_reading_head(leftover);
                        continue;
                    }
                    if *offset < buffered.len() {
                        let avail = &buffered[*offset..];
                        let max_take = usize::try_from(*rem).unwrap_or(usize::MAX);
                        let take = avail.len().min(out.remaining()).min(max_take);
                        out.put_slice(&avail[..take]);
                        *offset += take;
                        *rem -= take as u64;
                        if *offset == buffered.len() {
                            *buffered = Vec::new();
                            *offset = 0;
                        }
                        if *rem == 0 {
                            let leftover = take_tail(std::mem::take(buffered), *offset);
                            this.enter_reading_head(leftover);
                        }
                        return Poll::Ready(Ok(()));
                    }

                    // Stream remaining fixed body directly from socket without intermediate buffering.
                    let max_take = usize::try_from(*rem).unwrap_or(usize::MAX);
                    let cap = out.remaining().min(max_take);
                    let mut limited = out.take(cap);
                    match Pin::new(&mut this.reader).poll_read(cx, &mut limited) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = limited.filled().len();
                            out.advance(n);
                            *rem -= n as u64;
                            if *rem == 0 {
                                this.enter_reading_head(Vec::new());
                            }
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                H1State::ChunkedSizeLine {
                    buf,
                    scanned_pos,
                    line_end,
                    emit_pos,
                    chunk_size,
                    deadline,
                } => {
                    if let Some(end) = *line_end {
                        let avail = &buf[*emit_pos..end];
                        let take = avail.len().min(out.remaining());
                        out.put_slice(&avail[..take]);
                        *emit_pos += take;
                        if *emit_pos == end {
                            let sz = *chunk_size;
                            let leftover = take_tail(std::mem::take(buf), end);
                            if sz == 0 {
                                this.state = H1State::ChunkedTrailers {
                                    buf: leftover,
                                    scanned_pos: 0,
                                    end_pos: None,
                                    emit_pos: 0,
                                    deadline: None,
                                };
                            } else {
                                this.state = H1State::ChunkedData {
                                    rem: sz,
                                    buffered: leftover,
                                    offset: 0,
                                    crlf_rem: 2,
                                    crlf_buf: [0; 2],
                                };
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }

                    if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                        let end = pos + 2;
                        if end > 1024 {
                            return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                        }
                        match parse_chunk_size_line(&buf[..end]) {
                            Ok(sz) => {
                                *line_end = Some(end);
                                *chunk_size = sz;
                                *deadline = None;
                                continue;
                            }
                            Err(()) => {
                                return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                            }
                        }
                    }
                    if !buf.is_empty() {
                        if let Err(err) = scan_h1_bytes_incremental(buf, scanned_pos, true) {
                            return Poll::Ready(Err(this.fail(err.status_code())));
                        }
                        if buf.len() > 1024 {
                            return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                        }
                    }

                    let mut tmp = [0u8; 512];
                    let mut tmp_buf = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.reader).poll_read(cx, &mut tmp_buf) {
                        Poll::Pending => {
                            let sleep = deadline.get_or_insert_with(|| {
                                Box::pin(tokio::time::sleep_until(
                                    Instant::now() + this.head_timeout,
                                ))
                            });
                            if sleep.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(Err(this.fail(StatusCode::REQUEST_TIMEOUT)));
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp_buf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                            }
                            buf.extend_from_slice(tmp_buf.filled());
                        }
                    }
                }
                H1State::ChunkedData {
                    rem,
                    buffered,
                    offset,
                    crlf_rem,
                    crlf_buf,
                } => {
                    if *rem > 0 {
                        if *offset < buffered.len() {
                            let avail = &buffered[*offset..];
                            let max_take = usize::try_from(*rem).unwrap_or(usize::MAX);
                            let take = avail.len().min(out.remaining()).min(max_take);
                            out.put_slice(&avail[..take]);
                            *offset += take;
                            *rem -= take as u64;
                            if *offset == buffered.len() {
                                *buffered = Vec::new();
                                *offset = 0;
                            }
                            return Poll::Ready(Ok(()));
                        }
                        let max_take = usize::try_from(*rem).unwrap_or(usize::MAX);
                        let cap = out.remaining().min(max_take);
                        let mut limited = out.take(cap);
                        match Pin::new(&mut this.reader).poll_read(cx, &mut limited) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = limited.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                                }
                                out.advance(n);
                                *rem -= n as u64;
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }

                    // Consume and validate trailing `\r\n` after chunk payload.
                    if *crlf_rem > 0 {
                        let start_idx = 2 - *crlf_rem;
                        if *offset < buffered.len() {
                            let avail = &buffered[*offset..];
                            let take = avail.len().min(out.remaining()).min(*crlf_rem);
                            crlf_buf[start_idx..start_idx + take].copy_from_slice(&avail[..take]);
                            out.put_slice(&avail[..take]);
                            *offset += take;
                            *crlf_rem -= take;
                            if *crlf_rem == 0 {
                                if *crlf_buf != *b"\r\n" {
                                    return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                                }
                                let leftover = take_tail(std::mem::take(buffered), *offset);
                                this.state = H1State::ChunkedSizeLine {
                                    buf: leftover,
                                    scanned_pos: 0,
                                    line_end: None,
                                    emit_pos: 0,
                                    chunk_size: 0,
                                    deadline: None,
                                };
                            }
                            return Poll::Ready(Ok(()));
                        }
                        let cap = out.remaining().min(*crlf_rem);
                        let mut tmp = [0u8; 2];
                        let mut tmp_buf = ReadBuf::new(&mut tmp[..cap]);
                        match Pin::new(&mut this.reader).poll_read(cx, &mut tmp_buf) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let filled = tmp_buf.filled();
                                if filled.is_empty() {
                                    return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                                }
                                let take = filled.len();
                                crlf_buf[start_idx..start_idx + take].copy_from_slice(filled);
                                out.put_slice(filled);
                                *crlf_rem -= take;
                                if *crlf_rem == 0 {
                                    if *crlf_buf != *b"\r\n" {
                                        return Poll::Ready(
                                            Err(this.fail(StatusCode::BAD_REQUEST)),
                                        );
                                    }
                                    this.state = H1State::ChunkedSizeLine {
                                        buf: Vec::new(),
                                        scanned_pos: 0,
                                        line_end: None,
                                        emit_pos: 0,
                                        chunk_size: 0,
                                        deadline: None,
                                    };
                                }
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                }
                H1State::ChunkedTrailers {
                    buf,
                    scanned_pos,
                    end_pos,
                    emit_pos,
                    deadline,
                } => {
                    if let Some(end) = *end_pos {
                        let avail = &buf[*emit_pos..end];
                        let take = avail.len().min(out.remaining());
                        out.put_slice(&avail[..take]);
                        *emit_pos += take;
                        if *emit_pos == end {
                            let leftover = take_tail(std::mem::take(buf), end);
                            this.enter_reading_head(leftover);
                        }
                        return Poll::Ready(Ok(()));
                    }

                    if buf.starts_with(b"\r\n") {
                        *end_pos = Some(2);
                        *deadline = None;
                        continue;
                    }
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let end = pos + 4;
                        if end > this.max_head_buf {
                            return Poll::Ready(Err(
                                this.fail(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                            ));
                        }
                        match validate_raw_h1_trailers(&buf[..end], this.limits) {
                            Ok(()) => {
                                *end_pos = Some(end);
                                *deadline = None;
                                continue;
                            }
                            Err(err) => {
                                return Poll::Ready(Err(this.fail(err.status_code())));
                            }
                        }
                    }
                    if !buf.is_empty() {
                        let reject_leading = buf.len() >= 2;
                        if let Err(err) =
                            scan_h1_bytes_incremental(buf, scanned_pos, reject_leading)
                        {
                            return Poll::Ready(Err(this.fail(err.status_code())));
                        }
                        if buf.len() > this.max_head_buf {
                            return Poll::Ready(Err(
                                this.fail(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                            ));
                        }
                    }

                    let mut tmp = [0u8; 512];
                    let mut tmp_buf = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut this.reader).poll_read(cx, &mut tmp_buf) {
                        Poll::Pending => {
                            let sleep = deadline.get_or_insert_with(|| {
                                Box::pin(tokio::time::sleep_until(
                                    Instant::now() + this.head_timeout,
                                ))
                            });
                            if sleep.as_mut().poll(cx).is_ready() {
                                return Poll::Ready(Err(this.fail(StatusCode::REQUEST_TIMEOUT)));
                            }
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = tmp_buf.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                            }
                            buf.extend_from_slice(tmp_buf.filled());
                        }
                    }
                }
            }
        }
    }
}

// Single-owner sequencing invariant: `serve_strict_h1` only locks `shared_writer` AFTER
// `conn` completes, so `try_lock()` here is never contended during active HTTP/1.1 serving.
impl<IO: AsyncWrite + Unpin> AsyncWrite for StrictH1Io<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let Ok(mut guard) = self.writer.try_lock() else {
            return Poll::Pending;
        };
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let Ok(mut guard) = self.writer.try_lock() else {
            return Poll::Pending;
        };
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Defer socket shutdown when a strict framing rejection is pending so `serve_strict_h1`
        // can write the 400/431/408 response before closing the TCP write half.
        if self.rejected.lock().expect("rejected lock").is_some() {
            return Poll::Ready(Ok(()));
        }
        let Ok(mut guard) = self.writer.try_lock() else {
            return Poll::Pending;
        };
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}
