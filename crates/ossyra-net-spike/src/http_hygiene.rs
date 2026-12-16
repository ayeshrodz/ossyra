//! Strict RFC 9110 / 9112 / 9113 HTTP framing validation and hop-by-hop header hygiene.

use std::net::IpAddr;

use http::header::{self, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, StatusCode, Version};
use thiserror::Error;

use crate::config::HeaderLimits;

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
/// strips untrusted client forwarding headers under zero-trust default, and sets canonical
/// `X-Forwarded-Proto`, `X-Forwarded-Host`, and `X-Forwarded-For`.
pub fn validate_and_sanitize_request<B>(
    req: &mut Request<B>,
    is_tls: bool,
    peer_ip: Option<IpAddr>,
    limits: HeaderLimits,
) -> Result<(), HygieneError> {
    // Stage 1: Validate method, URI, framing, H2 connection rules, Host/:authority, and bounds.
    if req.method() == Method::CONNECT {
        return Err(HygieneError::MethodNotAllowed("CONNECT is not allowed"));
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

    // Stage 2: Strip RFC 9110 hop-by-hop headers while preserving protected headers.
    let version = req.version();
    strip_hop_by_hop(req.headers_mut(), version == Version::HTTP_2);

    // Stage 3: Zero-trust default — strip all untrusted client forwarding headers before
    // inserting canonical proxy-derived values.
    for &name in UNTRUSTED_FORWARDED_HEADERS {
        req.headers_mut().remove(name);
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

    if let Some(ip) = peer_ip {
        let xff_val = HeaderValue::from_str(&ip.to_string())
            .map_err(|_| HygieneError::BadRequest("invalid peer IP header value"))?;
        req.headers_mut()
            .insert(HeaderName::from_static("x-forwarded-for"), xff_val);
    }

    Ok(())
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

    // Re-check one byte before `scanned_pos` so a `\r` split across two reads is verified
    // against the newly arrived next byte.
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

/// Scans a raw HTTP/1.1 head buffer (possibly incomplete) for fail-fast syntax violations:
/// leading `\r`/`\n`, bare `\n`, lone `\r`, NUL, and non-HTAB control bytes.
pub fn scan_h1_head_prefix(buf: &[u8]) -> Result<(), HygieneError> {
    let mut pos = 0;
    scan_h1_bytes_incremental(buf, &mut pos, true)
}

/// Validates a complete HTTP/1.1 chunked trailer block (either `\r\n` when empty, or
/// `<trailers>\r\n\r\n`) against syntax, `HeaderLimits`, and forbidden trailer names.
pub fn validate_raw_h1_trailers(trailers: &[u8], limits: HeaderLimits) -> Result<(), HygieneError> {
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

/// Pre-parses a complete raw HTTP/1.1 request head (`request-line\r\nheaders\r\n\r\n`) on the
/// wire before `hyper` can silently normalize smuggling patterns such as `Content-Length` +
/// `Transfer-Encoding`, duplicate identical `Content-Length`, leading `\r\n`, bare LF, or obs-fold.
pub fn validate_raw_h1_head(
    head: &[u8],
    limits: HeaderLimits,
) -> Result<RawH1Framing, HygieneError> {
    scan_h1_head_prefix(head)?;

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

        // Measure pre-trim raw header bytes so whitespace-padded bombs cannot evade 431.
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

        // RFC 9110 OWS is strictly ASCII SP and HTAB.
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

/// Strips RFC 9110 hop-by-hop headers from an upstream response before sending downstream.
pub fn sanitize_response_headers(headers: &mut HeaderMap, downstream_version: Version) {
    strip_hop_by_hop(headers, downstream_version == Version::HTTP_2);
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
    limits: HeaderLimits,
) -> Result<(), HygieneError> {
    if headers.len() > limits.max_header_count {
        return Err(HygieneError::HeadersTooLarge("too many headers"));
    }

    let mut total_bytes = 0usize;
    for (name, value) in headers {
        let bytes = value.as_bytes();
        if bytes.iter().any(|&b| is_disallowed_value_ctl(b)) {
            return Err(HygieneError::BadRequest("malformed header value bytes"));
        }
        if version == Version::HTTP_2
            && (bytes.first().is_some_and(|&b| b == b' ' || b == b'\t')
                || bytes.last().is_some_and(|&b| b == b' ' || b == b'\t'))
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
    if version == Version::HTTP_2 {
        for forbidden in ["connection", "keep-alive", "proxy-connection"] {
            if headers.contains_key(forbidden) {
                return Err(HygieneError::BadRequest(
                    "connection-specific header forbidden on HTTP/2",
                ));
            }
        }
        for te_val in headers.get_all(header::TE) {
            let valid_trailers = te_val
                .to_str()
                .is_ok_and(|s| s.eq_ignore_ascii_case("trailers"));
            if !valid_trailers {
                return Err(HygieneError::BadRequest(
                    "HTTP/2 TE header must only contain trailers",
                ));
            }
        }
    }

    let cl_values: Vec<&HeaderValue> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    let te_values: Vec<&HeaderValue> = headers.get_all(header::TRANSFER_ENCODING).iter().collect();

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
            .map_err(|_| HygieneError::BadRequest("non-ASCII Content-Length"))?;
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<u64>().is_err() {
            return Err(HygieneError::BadRequest("invalid Content-Length"));
        }
    }

    if !te_values.is_empty() {
        if version == Version::HTTP_2 {
            return Err(HygieneError::BadRequest(
                "Transfer-Encoding forbidden on HTTP/2",
            ));
        }
        if version == Version::HTTP_10 {
            return Err(HygieneError::BadRequest(
                "Transfer-Encoding forbidden on HTTP/1.0",
            ));
        }
        if te_values.len() > 1 {
            return Err(HygieneError::BadRequest(
                "duplicate Transfer-Encoding header",
            ));
        }
        let te = te_values[0]
            .to_str()
            .map_err(|_| HygieneError::BadRequest("non-ASCII Transfer-Encoding"))?
            .trim();
        if !te.eq_ignore_ascii_case("chunked") {
            return Err(HygieneError::BadRequest(
                "unsupported or obfuscated Transfer-Encoding",
            ));
        }
    }

    Ok(())
}

fn validate_uri_and_host<B>(req: &Request<B>) -> Result<String, HygieneError> {
    let host_values: Vec<&HeaderValue> = req.headers().get_all(header::HOST).iter().collect();
    if host_values.len() > 1 {
        return Err(HygieneError::BadRequest("duplicate Host header"));
    }

    let host_hdr = match host_values.first() {
        Some(val) => {
            let s = val
                .to_str()
                .map_err(|_| HygieneError::BadRequest("non-ASCII Host header"))?
                .trim();
            if s.is_empty()
                || s.bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(HygieneError::BadRequest("malformed Host header"));
            }
            Some(s.to_owned())
        }
        None => None,
    };

    if req.version() == Version::HTTP_2 {
        let authority = req.uri().authority().map(|a| a.as_str().to_owned());
        match (authority, host_hdr) {
            (Some(auth), Some(host)) => {
                if !auth.eq_ignore_ascii_case(&host) {
                    return Err(HygieneError::BadRequest(
                        "HTTP/2 :authority and Host mismatch",
                    ));
                }
                Ok(auth)
            }
            (Some(auth), None) => Ok(auth),
            (None, Some(host)) => Ok(host),
            (None, None) => Err(HygieneError::BadRequest("missing :authority and Host")),
        }
    } else {
        if req.uri().scheme().is_some() || req.uri().authority().is_some() {
            return Err(HygieneError::BadRequest(
                "absolute-form URI not allowed on HTTP/1.1",
            ));
        }
        host_hdr.ok_or(HygieneError::BadRequest("missing Host header"))
    }
}

fn strip_hop_by_hop(headers: &mut HeaderMap, allow_h2_te_trailers: bool) {
    let mut nominated: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim();
                if trimmed.is_empty() || is_protected(trimmed) {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    nominated.push(name);
                }
            }
        }
    }

    for name in nominated {
        headers.remove(&name);
    }

    for &name in HOP_BY_HOP_HEADERS {
        headers.remove(name);
    }

    if allow_h2_te_trailers {
        let keep_trailers = headers.get_all(header::TE).iter().all(|v| {
            v.to_str()
                .is_ok_and(|s| s.trim().eq_ignore_ascii_case("trailers"))
        });
        if !keep_trailers {
            headers.remove(header::TE);
        }
    } else {
        headers.remove(header::TE);
    }
}

fn is_protected(header_name: &str) -> bool {
    PROTECTED_HEADERS
        .iter()
        .any(|&protected| protected.eq_ignore_ascii_case(header_name))
}

#[cfg(test)]
mod tests {
    use http::{HeaderValue, Method, Request, Version};

    use super::*;

    fn h1_req(uri: &str) -> Request<()> {
        Request::builder()
            .version(Version::HTTP_11)
            .method(Method::GET)
            .uri(uri)
            .header("host", "api.ossyra.test")
            .body(())
            .expect("valid request")
    }

    #[test]
    fn rejects_conflicting_content_length_and_transfer_encoding() {
        let mut req = h1_req("/upload");
        req.headers_mut()
            .insert("content-length", HeaderValue::from_static("5"));
        req.headers_mut()
            .insert("transfer-encoding", HeaderValue::from_static("chunked"));

        let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
            .expect_err("CL + TE must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_duplicate_identical_content_length() {
        let mut req = h1_req("/upload");
        req.headers_mut()
            .append("content-length", HeaderValue::from_static("5"));
        req.headers_mut()
            .append("content-length", HeaderValue::from_static("5"));

        let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
            .expect_err("duplicate identical CL must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_duplicate_differing_content_length() {
        let mut req = h1_req("/upload");
        req.headers_mut()
            .append("content-length", HeaderValue::from_static("5"));
        req.headers_mut()
            .append("content-length", HeaderValue::from_static("10"));

        let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
            .expect_err("duplicate differing CL must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_obfuscated_transfer_encoding() {
        for val in ["xchunked", "chunked, chunked", "gzip, chunked", "identity"] {
            let mut req = h1_req("/upload");
            req.headers_mut()
                .insert("transfer-encoding", HeaderValue::from_static(val));

            let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
                .expect_err("obfuscated TE must be rejected");
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn rejects_missing_and_duplicate_host() {
        let mut missing = Request::builder()
            .version(Version::HTTP_11)
            .uri("/no-host")
            .body(())
            .expect("valid request");
        assert_eq!(
            validate_and_sanitize_request(&mut missing, false, None, HeaderLimits::default())
                .expect_err("missing Host must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );

        let mut dup = h1_req("/dup-host");
        dup.headers_mut()
            .append("host", HeaderValue::from_static("other.ossyra.test"));
        assert_eq!(
            validate_and_sanitize_request(&mut dup, false, None, HeaderLimits::default())
                .expect_err("duplicate Host must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn rejects_h2_authority_host_mismatch() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://alpha.ossyra.test/path")
            .header("host", "beta.ossyra.test")
            .body(())
            .expect("valid request");
        let err = validate_and_sanitize_request(&mut req, true, None, HeaderLimits::default())
            .expect_err("H2 :authority != Host must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_absolute_form_http1_uri() {
        let mut req = h1_req("http://api.ossyra.test/path");
        let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
            .expect_err("absolute-form HTTP/1.1 URI must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_unsolicited_connect_and_upgrade() {
        let mut connect = Request::builder()
            .version(Version::HTTP_11)
            .method(Method::CONNECT)
            .uri("example.com:443")
            .header("host", "example.com:443")
            .body(())
            .expect("valid request");
        assert_eq!(
            validate_and_sanitize_request(&mut connect, false, None, HeaderLimits::default())
                .expect_err("CONNECT must be rejected")
                .status_code(),
            StatusCode::METHOD_NOT_ALLOWED
        );

        let mut upgrade = h1_req("/ws");
        upgrade
            .headers_mut()
            .insert("upgrade", HeaderValue::from_static("websocket"));
        upgrade
            .headers_mut()
            .insert("connection", HeaderValue::from_static("Upgrade"));
        assert_eq!(
            validate_and_sanitize_request(&mut upgrade, false, None, HeaderLimits::default())
                .expect_err("Upgrade must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn rejects_oversized_headers_with_431() {
        let limits = HeaderLimits {
            max_header_count: 4,
            max_single_header_bytes: 64,
            max_total_header_bytes: 128,
        };

        let mut too_big = h1_req("/big");
        too_big.headers_mut().insert(
            "x-big",
            HeaderValue::from_str(&"a".repeat(80)).expect("valid value"),
        );
        assert_eq!(
            validate_and_sanitize_request(&mut too_big, false, None, limits)
                .expect_err("oversized header must return 431")
                .status_code(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );
    }

    #[test]
    fn strips_hop_by_hop_and_protects_non_strippable_headers() {
        let mut req = h1_req("/data");
        req.headers_mut().insert(
            "connection",
            HeaderValue::from_static(
                "keep-alive, x-custom-hop, authorization, x-forwarded-for, x-forwarded-proto, x-forwarded-host",
            ),
        );
        req.headers_mut()
            .insert("keep-alive", HeaderValue::from_static("timeout=5"));
        req.headers_mut()
            .insert("x-custom-hop", HeaderValue::from_static("strip-me"));
        req.headers_mut()
            .insert("proxy-authorization", HeaderValue::from_static("Basic abc"));
        req.headers_mut()
            .insert("authorization", HeaderValue::from_static("Bearer secret"));
        req.headers_mut()
            .insert("x-end-to-end", HeaderValue::from_static("keep-me"));

        validate_and_sanitize_request(
            &mut req,
            true,
            Some("127.0.0.1".parse().expect("ip")),
            HeaderLimits::default(),
        )
        .expect("valid request must pass");

        assert!(!req.headers().contains_key("connection"));
        assert!(!req.headers().contains_key("keep-alive"));
        assert!(!req.headers().contains_key("x-custom-hop"));
        assert!(!req.headers().contains_key("proxy-authorization"));
        assert_eq!(
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer secret")
        );
        assert_eq!(
            req.headers()
                .get("x-end-to-end")
                .and_then(|v| v.to_str().ok()),
            Some("keep-me")
        );
        assert_eq!(
            req.headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
            Some("https")
        );
        assert_eq!(
            req.headers()
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok()),
            Some("api.ossyra.test")
        );
    }

    #[test]
    fn strips_response_hop_by_hop_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "connection",
            HeaderValue::from_static("keep-alive, x-upstream-hop"),
        );
        headers.insert("keep-alive", HeaderValue::from_static("timeout=10"));
        headers.insert("x-upstream-hop", HeaderValue::from_static("gone"));
        headers.insert("proxy-authenticate", HeaderValue::from_static("Basic"));
        headers.insert("x-upstream-e2e", HeaderValue::from_static("kept"));

        sanitize_response_headers(&mut headers, Version::HTTP_11);

        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("x-upstream-hop"));
        assert!(!headers.contains_key("proxy-authenticate"));
        assert_eq!(
            headers.get("x-upstream-e2e").and_then(|v| v.to_str().ok()),
            Some("kept")
        );
    }

    #[test]
    fn rejects_leading_crlf_and_empty_request_line() {
        let head = b"\r\n\r\nGET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let err = validate_raw_h1_head(head, HeaderLimits::default())
            .expect_err("leading CRLF must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_bare_lf_line2_lone_cr_nul_and_invalid_tchar() {
        let bare_lf_line2 = b"GET / HTTP/1.1\r\nHost: a.test\n\n";
        assert_eq!(
            validate_raw_h1_head(bare_lf_line2, HeaderLimits::default())
                .expect_err("bare LF on line 2 must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );

        let lone_cr = b"GET / HTTP/1.1\r\nHost: a.test\rX-Foo: bar\r\n\r\n";
        assert_eq!(
            validate_raw_h1_head(lone_cr, HeaderLimits::default())
                .expect_err("lone CR must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );

        let nul_byte = b"GET / HTTP/1.1\r\nHost: a.test\r\nX-Nul: a\0b\r\n\r\n";
        assert_eq!(
            validate_raw_h1_head(nul_byte, HeaderLimits::default())
                .expect_err("NUL byte must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );

        let bad_tchar = b"GET / HTTP/1.1\r\nHost: a.test\r\nBad(Name): val\r\n\r\n";
        assert_eq!(
            validate_raw_h1_head(bad_tchar, HeaderLimits::default())
                .expect_err("non-tchar header name must be rejected")
                .status_code(),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn rejects_whitespace_padded_oversized_raw_header() {
        let limits = HeaderLimits {
            max_header_count: 8,
            max_single_header_bytes: 32,
            max_total_header_bytes: 128,
        };
        let padded = format!(
            "GET / HTTP/1.1\r\nHost: a.test\r\nX-Pad: {}v\r\n\r\n",
            " ".repeat(48)
        );
        let err = validate_raw_h1_head(padded.as_bytes(), limits)
            .expect_err("whitespace-padded header exceeding pre-trim limit must return 431");
        assert_eq!(
            err.status_code(),
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
        );
    }

    #[test]
    fn rejects_asterisk_form_uri() {
        let mut req = h1_req("*");
        let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
            .expect_err("asterisk-form URI on GET must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_h2_forbidden_connection_headers_and_whitespace_values() {
        for (k, v) in [
            ("connection", "keep-alive"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("te", "gzip"),
        ] {
            let mut req = Request::builder()
                .version(Version::HTTP_2)
                .uri("https://localhost/h2")
                .header(k, v)
                .body(())
                .expect("valid request");
            let err = validate_and_sanitize_request(&mut req, true, None, HeaderLimits::default())
                .expect_err("H2 forbidden connection header must be rejected");
            assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn rejects_h2_leading_or_trailing_whitespace_header_value() {
        let mut req = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://localhost/h2")
            .header("x-space", HeaderValue::from_static(" leading"))
            .body(())
            .expect("valid request");
        let err = validate_and_sanitize_request(&mut req, true, None, HeaderLimits::default())
            .expect_err("H2 leading space in header value must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rejects_http10_transfer_encoding() {
        let mut req = Request::builder()
            .version(Version::HTTP_10)
            .uri("/old")
            .header("host", "a.test")
            .header("transfer-encoding", "chunked")
            .body(())
            .expect("valid request");
        let err = validate_and_sanitize_request(&mut req, false, None, HeaderLimits::default())
            .expect_err("HTTP/1.0 Transfer-Encoding must be rejected");
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn strips_untrusted_forwarded_headers_under_zero_trust_default() {
        let mut req = h1_req("/zt");
        req.headers_mut()
            .insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        req.headers_mut()
            .insert("forwarded", HeaderValue::from_static("for=1.2.3.4"));
        req.headers_mut()
            .insert("x-real-ip", HeaderValue::from_static("1.2.3.4"));

        validate_and_sanitize_request(
            &mut req,
            false,
            Some("127.0.0.1".parse().expect("ip")),
            HeaderLimits::default(),
        )
        .expect("valid request must pass");

        assert_eq!(
            req.headers()
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok()),
            Some("127.0.0.1")
        );
        assert!(!req.headers().contains_key("forwarded"));
        assert!(!req.headers().contains_key("x-real-ip"));
    }
}
