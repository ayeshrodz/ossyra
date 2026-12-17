//! Raw wire-level HTTP client over `TcpStream` or `TlsStream`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Parsed wire-level HTTP/1.x response returned by [`RawHttpClient`].
#[derive(Clone, Debug)]
pub struct RawHttpResponse {
    pub raw: Vec<u8>,
    pub status_line: String,
    pub status_code: Option<u16>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub closed_by_peer: bool,
}

impl RawHttpResponse {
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

/// Raw wire HTTP client sending verbatim bytes without client-side normalization.
pub struct RawHttpClient;

impl RawHttpClient {
    /// Sends `payload` over plaintext TCP to `addr` and reads until EOF or `read_timeout`.
    pub async fn send_tcp(
        addr: SocketAddr,
        payload: &[u8],
        read_timeout: Duration,
    ) -> std::io::Result<RawHttpResponse> {
        let stream = TcpStream::connect(addr).await?;
        Self::exchange(stream, payload, read_timeout).await
    }

    /// Sends `payload` over TLS to `addr` using `sni` and `client_config`, reading until EOF or `read_timeout`.
    pub async fn send_tls(
        addr: SocketAddr,
        sni: &str,
        client_config: Arc<ClientConfig>,
        payload: &[u8],
        read_timeout: Duration,
    ) -> std::io::Result<RawHttpResponse> {
        let tcp = TcpStream::connect(addr).await?;
        let server_name = ServerName::try_from(sni.to_owned())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let connector = TlsConnector::from(client_config);
        let tls = connector.connect(server_name, tcp).await?;
        Self::exchange(tls, payload, read_timeout).await
    }

    async fn exchange<S>(
        mut stream: S,
        payload: &[u8],
        read_timeout: Duration,
    ) -> std::io::Result<RawHttpResponse>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        stream.write_all(payload).await?;
        stream.flush().await?;

        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let mut closed_by_peer = false;

        loop {
            if response_framing_complete(&raw) {
                // If response has `Connection: close`, wait briefly for peer FIN so tests
                // asserting `closed_by_peer` observe the close without stalling on keep-alive.
                if response_expects_close(&raw) {
                    match tokio::time::timeout(read_timeout, stream.read(&mut buf)).await {
                        Ok(Ok(0)) => closed_by_peer = true,
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                            closed_by_peer = true;
                        }
                        _ => {}
                    }
                }
                break;
            }
            match tokio::time::timeout(read_timeout, stream.read(&mut buf)).await {
                Ok(Ok(0)) => {
                    closed_by_peer = true;
                    break;
                }
                Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
                Ok(Err(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    closed_by_peer = true;
                    break;
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }

        Ok(parse_raw_response(raw, closed_by_peer))
    }
}

fn response_expects_close(raw: &[u8]) -> bool {
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..pos]);
    head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("connection")
                && v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
    })
}

fn response_framing_complete(raw: &[u8]) -> bool {
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..pos]);
    let body = &raw[pos + 4..];

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            let val = v.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.eq_ignore_ascii_case("chunked")
            {
                is_chunked = true;
            }
        }
    }

    if let Some(len) = content_length {
        return body.len() >= len;
    }
    if is_chunked {
        return body.ends_with(b"0\r\n\r\n");
    }
    false
}

fn parse_raw_response(raw: Vec<u8>, closed_by_peer: bool) -> RawHttpResponse {
    let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head_bytes, body) = match split_pos {
        Some(pos) => (&raw[..pos], raw[pos + 4..].to_vec()),
        None => (&raw[..], Vec::new()),
    };

    let head_str = String::from_utf8_lossy(head_bytes);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or_default().to_owned();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok());

    let mut headers = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_owned(), value.trim().to_owned()));
        }
    }

    RawHttpResponse {
        raw,
        status_line,
        status_code,
        headers,
        body,
        closed_by_peer,
    }
}
