//! Strict RFC 9110 / 9112 / 9113 HTTP framing validation, `StrictH1Io`, and header hygiene.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use ossyra_domain::ListenerLimits;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf, ReadHalf, WriteHalf};
use tokio::time::{Instant, Sleep};

/// Headers that must never be stripped via client `Connection` nomination.
const PROTECTED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "authorization",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
];

/// Standard RFC 9110 hop-by-hop headers (excluding `te`, which has an H2 `trailers` exception).
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// Untrusted client-supplied forwarding headers stripped under zero-trust default.
const UNTRUSTED_FORWARDED_HEADERS: &[&str] = &[
    "forwarded",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
];

/// Header names forbidden in HTTP/1.1 chunked trailers (RFC 9110 §6.5.1 + proxy/routing/auth headers).
const FORBIDDEN_TRAILER_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "upgrade",
    "te",
    "trailer",
    "authorization",
    "forwarded",
    "x-real-ip",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
];

/// Validated body framing determined from a raw HTTP/1.1 request head.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RawH1Framing {
    None,
    Fixed(u64),
    Chunked,
}

/// Fail-closed validation rejection returned before any upstream dispatch.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum HygieneError {
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("method not allowed: {0}")]
    MethodNotAllowed(&'static str),
    #[error("request header fields too large: {0}")]
    HeadersTooLarge(&'static str),
}

impl HygieneError {
    /// Maps this rejection to its HTTP status code.
    #[must_use]
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::MethodNotAllowed(_) => StatusCode::METHOD_NOT_ALLOWED,
            Self::HeadersTooLarge(_) => StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        }
    }
}

/// Validates framing/limits, strips hop-by-hop headers while protecting canonical headers,
/// strips untrusted client forwarding headers when `strip_forwarded_headers` is true, and sets
/// canonical `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For`.
///
/// Returns the validated effective host string.
pub fn validate_and_sanitize_request<B>(
    req: &mut Request<B>,
    is_tls: bool,
    client_ip: Option<IpAddr>,
    strip_forwarded_headers: bool,
    limits: ListenerLimits,
) -> Result<String, HygieneError> {
    if req.method() == Method::CONNECT || req.method() == Method::TRACE {
        return Err(HygieneError::MethodNotAllowed(
            "CONNECT and TRACE are not allowed",
        ));
    }

    if req.uri() == "*" {
        return Err(HygieneError::BadRequest("asterisk-form URI is not allowed"));
    }

    validate_header_limits_and_bytes(req.version(), req.headers(), limits)?;

    if req.headers().contains_key(header::UPGRADE) {
        return Err(HygieneError::BadRequest("unsolicited Upgrade header"));
    }

    validate_framing_headers(req.version(), req.headers())?;
    let validated_host = validate_uri_and_host(req)?;

    let version = req.version();
    strip_hop_by_hop(req.headers_mut(), version == Version::HTTP_2);

    if strip_forwarded_headers {
        for &name in UNTRUSTED_FORWARDED_HEADERS {
            req.headers_mut().remove(name);
        }
    } else {
        // Always strip non-authoritative forwarding headers before upstream even for trusted peers.
        req.headers_mut().remove("forwarded");
        req.headers_mut().remove("x-real-ip");
    }

    let proto = if is_tls { "https" } else { "http" };
    req.headers_mut().insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(proto),
    );

    let host_val = HeaderValue::from_str(&validated_host)
        .map_err(|_| HygieneError::BadRequest("invalid canonical Host header value"))?;
    req.headers_mut()
        .insert(HeaderName::from_static("x-forwarded-host"), host_val);

    if let Some(ip) = client_ip {
        let xff_val = HeaderValue::from_str(&ip.to_string())
            .map_err(|_| HygieneError::BadRequest("invalid client IP header value"))?;
        req.headers_mut()
            .insert(HeaderName::from_static("x-forwarded-for"), xff_val);
    }

    Ok(validated_host)
}

/// Strips RFC 9110 hop-by-hop headers from an upstream response before sending downstream.
pub fn sanitize_response_headers(headers: &mut HeaderMap, downstream_version: Version) {
    strip_hop_by_hop(headers, downstream_version == Version::HTTP_2);
}

/// Scans newly appended bytes of a raw HTTP/1.1 head or trailer buffer in O(N) using
/// `scanned_pos`, rejecting bare `\n`, lone `\r`, `\0`, non-HTAB CTLs, and (optionally)
/// leading `\r`/`\n`.
pub fn scan_h1_bytes_incremental(
    buf: &[u8],
    scanned_pos: &mut usize,
    reject_leading_crlf: bool,
) -> Result<(), HygieneError> {
    if reject_leading_crlf
        && let Some(&first) = buf.first()
        && (first == b'\r' || first == b'\n')
    {
        return Err(HygieneError::BadRequest(
            "leading CR/LF before HTTP/1.1 request line",
        ));
    }

    let start = (*scanned_pos).saturating_sub(1);
    for idx in start..buf.len() {
        match buf[idx] {
            b'\n' => {
                if idx == 0 || buf[idx - 1] != b'\r' {
                    return Err(HygieneError::BadRequest("bare LF in HTTP/1.1 framing"));
                }
            }
            b'\r' => {
                if let Some(&next) = buf.get(idx + 1)
                    && next != b'\n'
                {
                    return Err(HygieneError::BadRequest("lone CR in HTTP/1.1 framing"));
                }
            }
            0x00..=0x08 | 0x0B..=0x0C | 0x0E..=0x1F | 0x7F => {
                return Err(HygieneError::BadRequest(
                    "control character in HTTP/1.1 framing",
                ));
            }
            _ => {}
        }
    }

    *scanned_pos = buf.len();
    Ok(())
}

/// Validates a complete HTTP/1.1 chunked trailer block (`\r\n` or `<trailers>\r\n\r\n`).
pub fn validate_raw_h1_trailers(
    trailers: &[u8],
    limits: ListenerLimits,
) -> Result<(), HygieneError> {
    if trailers == b"\r\n" {
        return Ok(());
    }

    let mut pos = 0;
    scan_h1_bytes_incremental(trailers, &mut pos, true)?;

    let trimmed = trailers
        .strip_suffix(b"\r\n\r\n")
        .ok_or(HygieneError::BadRequest("unterminated chunked trailers"))?;
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| HygieneError::BadRequest("non-UTF8 bytes in chunked trailers"))?;

    let mut count = 0usize;
    let mut total_bytes = 0usize;
    for line in text.split("\r\n") {
        if line.is_empty() {
            return Err(HygieneError::BadRequest(
                "unexpected empty line in chunked trailers",
            ));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HygieneError::BadRequest("obs-fold in chunked trailers"));
        }
        let (name, raw_val) = line
            .split_once(':')
            .ok_or(HygieneError::BadRequest("malformed chunked trailer line"))?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(HygieneError::BadRequest("invalid chunked trailer name"));
        }
        if FORBIDDEN_TRAILER_HEADERS
            .iter()
            .any(|&f| f.eq_ignore_ascii_case(name))
        {
            return Err(HygieneError::BadRequest("forbidden chunked trailer header"));
        }

        count += 1;
        if count > limits.max_header_count {
            return Err(HygieneError::HeadersTooLarge("too many chunked trailers"));
        }
        let raw_entry_len = name.len().saturating_add(raw_val.len());
        if raw_entry_len > limits.max_single_header_bytes {
            return Err(HygieneError::HeadersTooLarge("chunked trailer too large"));
        }
        total_bytes = total_bytes.saturating_add(raw_entry_len);
        if total_bytes > limits.max_total_header_bytes {
            return Err(HygieneError::HeadersTooLarge(
                "total chunked trailers too large",
            ));
        }
    }

    Ok(())
}

/// Pre-parses a complete raw HTTP/1.1 request head (`request-line\r\nheaders\r\n\r\n`) on the wire.
pub fn validate_raw_h1_head(
    head: &[u8],
    limits: ListenerLimits,
) -> Result<RawH1Framing, HygieneError> {
    let mut pos = 0;
    scan_h1_bytes_incremental(head, &mut pos, true)?;

    if head.last() == Some(&b'\r') {
        return Err(HygieneError::BadRequest("trailing lone CR in request head"));
    }

    let trimmed = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(HygieneError::BadRequest(
            "unterminated HTTP/1.1 request head",
        ))?;
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| HygieneError::BadRequest("non-UTF8 bytes in HTTP/1.1 request head"))?;
    let mut lines = text.split("\r\n");

    let request_line = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or(HygieneError::BadRequest("empty HTTP/1.1 request line"))?;
    if request_line.starts_with("PRI ") || request_line.ends_with("HTTP/2.0") {
        return Err(HygieneError::BadRequest("h2c prior knowledge forbidden"));
    }
    let is_http10 = request_line.ends_with(" HTTP/1.0");

    let mut header_count = 0usize;
    let mut total_bytes = 0usize;
    let mut cl_value: Option<u64> = None;
    let mut cl_count = 0usize;
    let mut te_count = 0usize;

    for line in lines {
        if line.is_empty() {
            return Err(HygieneError::BadRequest("unexpected empty line in headers"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HygieneError::BadRequest("obs-fold header continuation"));
        }
        let (name, raw_val) = line
            .split_once(':')
            .ok_or(HygieneError::BadRequest("malformed header line"))?;
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(HygieneError::BadRequest("invalid header name token"));
        }

        header_count += 1;
        if header_count > limits.max_header_count {
            return Err(HygieneError::HeadersTooLarge("too many headers"));
        }
        let raw_entry_len = name.len().saturating_add(raw_val.len());
        if raw_entry_len > limits.max_single_header_bytes {
            return Err(HygieneError::HeadersTooLarge("single header too large"));
        }
        total_bytes = total_bytes.saturating_add(raw_entry_len);
        if total_bytes > limits.max_total_header_bytes {
            return Err(HygieneError::HeadersTooLarge("total headers too large"));
        }

        let val = raw_val.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            cl_count += 1;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HygieneError::BadRequest("invalid Content-Length"));
            }
            let parsed = val
                .parse::<u64>()
                .map_err(|_| HygieneError::BadRequest("Content-Length overflow"))?;
            cl_value = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if is_http10 {
                return Err(HygieneError::BadRequest(
                    "Transfer-Encoding forbidden on HTTP/1.0",
                ));
            }
            te_count += 1;
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(HygieneError::BadRequest(
                    "unsupported or obfuscated Transfer-Encoding",
                ));
            }
        }
    }

    if cl_count > 0 && te_count > 0 {
        return Err(HygieneError::BadRequest(
            "conflicting Content-Length and Transfer-Encoding",
        ));
    }
    if cl_count > 1 {
        return Err(HygieneError::BadRequest("duplicate Content-Length header"));
    }
    if te_count > 1 {
        return Err(HygieneError::BadRequest(
            "duplicate Transfer-Encoding header",
        ));
    }

    if te_count == 1 {
        Ok(RawH1Framing::Chunked)
    } else if let Some(len) = cl_value {
        Ok(RawH1Framing::Fixed(len))
    } else {
        Ok(RawH1Framing::None)
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_disallowed_value_ctl(b: u8) -> bool {
    matches!(b, 0x00..=0x08 | 0x0A..=0x1F | 0x7F)
}

fn validate_header_limits_and_bytes(
    version: Version,
    headers: &HeaderMap,
    limits: ListenerLimits,
) -> Result<(), HygieneError> {
    if headers.len() > limits.max_header_count {
        return Err(HygieneError::HeadersTooLarge("too many headers"));
    }

    let mut total_bytes = 0usize;
    for (name, value) in headers {
        let bytes = value.as_bytes();
        if bytes.iter().any(|&b| is_disallowed_value_ctl(b)) {
            return Err(HygieneError::BadRequest(
                "control character in header value",
            ));
        }
        if version == Version::HTTP_2
            && let (Some(&first), Some(&last)) = (bytes.first(), bytes.last())
            && (first == b' ' || first == b'\t' || last == b' ' || last == b'\t')
        {
            return Err(HygieneError::BadRequest(
                "HTTP/2 header value has leading or trailing whitespace",
            ));
        }

        let entry_len = name.as_str().len().saturating_add(bytes.len());
        if entry_len > limits.max_single_header_bytes {
            return Err(HygieneError::HeadersTooLarge("single header too large"));
        }
        total_bytes = total_bytes.saturating_add(entry_len);
        if total_bytes > limits.max_total_header_bytes {
            return Err(HygieneError::HeadersTooLarge("total headers too large"));
        }
    }

    Ok(())
}

fn validate_framing_headers(version: Version, headers: &HeaderMap) -> Result<(), HygieneError> {
    let cl_values: Vec<&HeaderValue> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    let te_values: Vec<&HeaderValue> = headers.get_all(header::TRANSFER_ENCODING).iter().collect();

    if version == Version::HTTP_2 {
        for &forbidden in HOP_BY_HOP_HEADERS {
            if headers.contains_key(forbidden) {
                return Err(HygieneError::BadRequest(
                    "connection-specific header forbidden in HTTP/2",
                ));
            }
        }
        for te_val in headers.get_all(header::TE) {
            let s = te_val
                .to_str()
                .map_err(|_| HygieneError::BadRequest("non-UTF8 TE header in HTTP/2"))?;
            if s != "trailers" {
                return Err(HygieneError::BadRequest(
                    "HTTP/2 TE header must only be 'trailers'",
                ));
            }
        }
    }

    if !cl_values.is_empty() && !te_values.is_empty() {
        return Err(HygieneError::BadRequest(
            "conflicting Content-Length and Transfer-Encoding",
        ));
    }
    if cl_values.len() > 1 {
        return Err(HygieneError::BadRequest("duplicate Content-Length header"));
    }
    if let Some(cl) = cl_values.first() {
        let s = cl
            .to_str()
            .map_err(|_| HygieneError::BadRequest("invalid Content-Length"))?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<u64>().is_err() {
            return Err(HygieneError::BadRequest("invalid Content-Length"));
        }
    }
    if te_values.len() > 1 {
        return Err(HygieneError::BadRequest(
            "duplicate Transfer-Encoding header",
        ));
    }
    if let Some(te) = te_values.first() {
        if version == Version::HTTP_10 {
            return Err(HygieneError::BadRequest(
                "Transfer-Encoding forbidden on HTTP/1.0",
            ));
        }
        let s = te
            .to_str()
            .map_err(|_| HygieneError::BadRequest("invalid Transfer-Encoding"))?;
        if !s.trim_matches([' ', '\t']).eq_ignore_ascii_case("chunked") {
            return Err(HygieneError::BadRequest(
                "unsupported or obfuscated Transfer-Encoding",
            ));
        }
    }

    Ok(())
}

fn validate_uri_and_host<B>(req: &Request<B>) -> Result<String, HygieneError> {
    let host_headers: Vec<&HeaderValue> = req.headers().get_all(header::HOST).iter().collect();
    if host_headers.len() > 1 {
        return Err(HygieneError::BadRequest("duplicate Host header"));
    }

    match req.version() {
        Version::HTTP_10 | Version::HTTP_11 => {
            if req.uri().scheme().is_some() || req.uri().authority().is_some() {
                return Err(HygieneError::BadRequest(
                    "absolute-form URI is not allowed on HTTP/1.x origin requests",
                ));
            }
            let host_val = host_headers
                .first()
                .ok_or(HygieneError::BadRequest("missing Host header"))?
                .to_str()
                .map_err(|_| HygieneError::BadRequest("non-UTF8 Host header"))?
                .trim();
            if host_val.is_empty() || host_val.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(HygieneError::BadRequest("invalid Host header"));
            }
            Ok(host_val.to_owned())
        }
        Version::HTTP_2 => {
            let authority = req
                .uri()
                .authority()
                .map(http::uri::Authority::as_str)
                .ok_or(HygieneError::BadRequest("missing HTTP/2 :authority"))?;
            if let Some(host_hdr) = host_headers.first() {
                let host_str = host_hdr
                    .to_str()
                    .map_err(|_| HygieneError::BadRequest("non-UTF8 Host header"))?;
                if !host_str.eq_ignore_ascii_case(authority) {
                    return Err(HygieneError::BadRequest(
                        "HTTP/2 :authority and Host header mismatch",
                    ));
                }
            }
            Ok(authority.to_owned())
        }
        _ => Err(HygieneError::BadRequest("unsupported HTTP version")),
    }
}

fn strip_hop_by_hop(headers: &mut HeaderMap, is_h2: bool) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for conn_val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = conn_val.to_str() {
            for token in s.split(',') {
                let name = token.trim().to_ascii_lowercase();
                if name.is_empty() || PROTECTED_HEADERS.iter().any(|&p| p == name) {
                    continue;
                }
                if let Ok(hdr_name) = HeaderName::from_bytes(name.as_bytes()) {
                    nominated.push(hdr_name);
                }
            }
        }
    }

    for &h in HOP_BY_HOP_HEADERS {
        headers.remove(h);
    }
    if !is_h2 {
        headers.remove(header::TE);
    }
    for name in nominated {
        headers.remove(name);
    }
}

/// Wire-level HTTP/1.1 framing validator wrapping an async stream before `hyper`.
///
/// Enforces O(N) incremental scanning (delimiter searches begin at `scanned_pos.saturating_sub(...)`)
/// and validates chunked `\r\n` terminators BEFORE copying bytes into `out`.
pub struct StrictH1Io<IO> {
    reader: ReadHalf<IO>,
    writer: Arc<tokio::sync::Mutex<WriteHalf<IO>>>,
    limits: ListenerLimits,
    max_head_buf: usize,
    head_timeout: Duration,
    keepalive_idle_timeout: Duration,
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
        deadline_is_idle: bool,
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
    #[must_use]
    pub fn new(
        reader: ReadHalf<IO>,
        writer: Arc<tokio::sync::Mutex<WriteHalf<IO>>>,
        limits: ListenerLimits,
        head_timeout: Duration,
        keepalive_idle_timeout: Duration,
        rejected: Arc<Mutex<Option<StatusCode>>>,
    ) -> Self {
        let max_head_buf = limits.max_total_header_bytes.saturating_add(8 * 1024);
        Self {
            reader,
            writer,
            limits,
            max_head_buf,
            head_timeout,
            keepalive_idle_timeout,
            rejected,
            state: H1State::ReadingHead {
                buf: Vec::new(),
                scanned_pos: 0,
                head_end: None,
                emit_pos: 0,
                framing: RawH1Framing::None,
                deadline: None,
                deadline_is_idle: false,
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
            deadline_is_idle: false,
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

/// Reads at most `max_take` bytes from `reader` into `out` without using `ReadBuf::take` +
/// `out.advance` (which panics when `out`'s initialized cursor trails `limited`'s filled cursor).
fn poll_read_capped<R: AsyncRead>(
    reader: Pin<&mut R>,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
    max_take: usize,
) -> Poll<std::io::Result<usize>> {
    let cap = out.remaining().min(max_take);
    if cap == 0 {
        return Poll::Ready(Ok(0));
    }
    if cap == out.remaining() {
        let before = out.filled().len();
        match reader.poll_read(cx, out) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(out.filled().len() - before)),
        }
    } else {
        let mut tmp = [0u8; 8192];
        let chunk_cap = cap.min(tmp.len());
        let mut sub = ReadBuf::new(&mut tmp[..chunk_cap]);
        match reader.poll_read(cx, &mut sub) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let n = sub.filled().len();
                out.put_slice(sub.filled());
                Poll::Ready(Ok(n))
            }
        }
    }
}

fn find_delimiter(buf: &[u8], start_hint: usize, needle: &[u8]) -> Option<usize> {
    if buf.len() < needle.len() {
        return None;
    }
    let start = start_hint.min(buf.len().saturating_sub(needle.len()));
    buf[start..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|rel| start + rel)
}

fn parse_chunk_size_line(line: &[u8]) -> Result<u64, ()> {
    let trimmed = line.strip_suffix(b"\r\n").ok_or(())?;
    if trimmed.is_empty() {
        return Err(());
    }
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
                    deadline_is_idle,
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

                    if !buf.is_empty() {
                        if buf[0] == b'\r' || buf[0] == b'\n' {
                            return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                        }
                        // Strict O(N) delimiter search starting at `scanned_pos.saturating_sub(3)`.
                        let search_start = (*scanned_pos).saturating_sub(3);
                        if let Some(pos) = find_delimiter(buf, search_start, b"\r\n\r\n") {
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
                            let is_idle = buf.is_empty();
                            if deadline.is_none() || *deadline_is_idle != is_idle {
                                let dur = if is_idle {
                                    this.keepalive_idle_timeout
                                } else {
                                    this.head_timeout
                                };
                                *deadline =
                                    Some(Box::pin(tokio::time::sleep_until(Instant::now() + dur)));
                                *deadline_is_idle = is_idle;
                            }
                            if let Some(sleep) = deadline.as_mut()
                                && sleep.as_mut().poll(cx).is_ready()
                            {
                                if *deadline_is_idle {
                                    // 0 bytes received on idle keep-alive -> clean EOF, no unsolicited 408.
                                    return Poll::Ready(Ok(()));
                                }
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
                            if *deadline_is_idle {
                                *deadline = None;
                                *deadline_is_idle = false;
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

                    let max_take = usize::try_from(*rem).unwrap_or(usize::MAX);
                    match poll_read_capped(Pin::new(&mut this.reader), cx, out, max_take) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(n)) => {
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
                                };
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }

                    let search_start = (*scanned_pos).saturating_sub(1);
                    if let Some(pos) = find_delimiter(buf, search_start, b"\r\n") {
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
                        match poll_read_capped(Pin::new(&mut this.reader), cx, out, max_take) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(n)) => {
                                if n == 0 {
                                    return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                                }
                                *rem -= n as u64;
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }

                    // Validate trailing `\r\n` bytes BEFORE copying into `out`.
                    if *crlf_rem > 0 {
                        let start_idx = 2 - *crlf_rem;
                        let expected = &b"\r\n"[start_idx..];
                        if *offset < buffered.len() {
                            let avail = &buffered[*offset..];
                            let take = avail.len().min(out.remaining()).min(*crlf_rem);
                            if avail[..take] != expected[..take] {
                                return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                            }
                            out.put_slice(&avail[..take]);
                            *offset += take;
                            *crlf_rem -= take;
                            if *crlf_rem == 0 {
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
                                if filled != &expected[..take] {
                                    return Poll::Ready(Err(this.fail(StatusCode::BAD_REQUEST)));
                                }
                                out.put_slice(filled);
                                *crlf_rem -= take;
                                if *crlf_rem == 0 {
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

                    if buf.len() >= 2 && &buf[..2] == b"\r\n" {
                        *end_pos = Some(2);
                        *deadline = None;
                        continue;
                    }
                    let search_start = (*scanned_pos).saturating_sub(3);
                    if let Some(pos) = find_delimiter(buf, search_start, b"\r\n\r\n") {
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
                        let reject_leading = !(buf[0] == b'\r' && buf.len() == 1);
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

                    let mut tmp = [0u8; 1024];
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

impl<IO: AsyncWrite + Unpin> AsyncWrite for StrictH1Io<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut guard = match self.writer.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        Pin::new(&mut *guard).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut guard = match self.writer.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        Pin::new(&mut *guard).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        // Defer underlying stream shutdown when `StrictH1Io` rejected the request so
        // `serve_strict_h1` can still write the 400/431/408 error response over TLS/TCP.
        if self.rejected.lock().expect("rejected lock").is_some() {
            return Poll::Ready(Ok(()));
        }
        let mut guard = match self.writer.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        Pin::new(&mut *guard).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn strict_h1_rejects_bad_chunk_terminator_before_copying_into_out() {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(
                b"POST /up HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndataXX0\r\n\r\n",
            )
            .await
            .unwrap();
        drop(client);

        let (r, w) = tokio::io::split(server);
        let rejected = Arc::new(Mutex::new(None));
        let mut strict = StrictH1Io::new(
            r,
            Arc::new(tokio::sync::Mutex::new(w)),
            ListenerLimits::default(),
            Duration::from_secs(2),
            Duration::from_secs(5),
            Arc::clone(&rejected),
        );

        let mut received = Vec::new();
        let mut buf = [0u8; 64];
        loop {
            match strict.read(&mut buf).await {
                Ok(0) => panic!("expected invalid chunk terminator error"),
                Ok(n) => received.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        assert_eq!(*rejected.lock().unwrap(), Some(StatusCode::BAD_REQUEST));
        assert!(
            !received.windows(2).any(|w| w == b"XX"),
            "invalid chunk terminator bytes must never be copied into output buffer"
        );
    }

    #[tokio::test]
    async fn strict_h1_idle_keepalive_returns_clean_eof_without_408() {
        let (_client, server) = tokio::io::duplex(256);
        let (r, w) = tokio::io::split(server);
        let rejected = Arc::new(Mutex::new(None));
        let mut strict = StrictH1Io::new(
            r,
            Arc::new(tokio::sync::Mutex::new(w)),
            ListenerLimits::default(),
            Duration::from_secs(5),
            Duration::from_millis(40),
            Arc::clone(&rejected),
        );

        let mut buf = [0u8; 32];
        let n = strict
            .read(&mut buf)
            .await
            .expect("idle keep-alive must return clean Ok(0) EOF");
        assert_eq!(n, 0);
        assert_eq!(*rejected.lock().unwrap(), None);
    }
}
