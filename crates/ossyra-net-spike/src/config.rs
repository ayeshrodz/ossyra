//! Configuration types for the networking spike proxy.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use rustls::{ClientConfig, ServerConfig};

use crate::ssrf::{DnsResolver, SsrfPolicy};

/// Bounds enforced on inbound HTTP request headers.
#[derive(Clone, Copy, Debug)]
pub struct HeaderLimits {
    pub max_header_count: usize,
    pub max_single_header_bytes: usize,
    pub max_total_header_bytes: usize,
}

impl Default for HeaderLimits {
    fn default() -> Self {
        Self {
            max_header_count: 64,
            max_single_header_bytes: 8 * 1024,
            max_total_header_bytes: 32 * 1024,
        }
    }
}

/// Downstream listener transport mode.
#[derive(Clone)]
pub enum ListenerMode {
    /// Plaintext HTTP/1.1 only (`h2c` prior knowledge is strictly forbidden).
    PlaintextHttp1,
    /// TLS with ALPN negotiation (`h2` and `http/1.1`), backed by lock-free cert swap.
    TlsAlpn(Arc<ArcSwap<ServerConfig>>),
}

impl ListenerMode {
    /// Returns `true` if this listener terminates TLS.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::TlsAlpn(_))
    }
}

/// Upstream connection target and protocol configuration.
#[derive(Clone)]
pub enum UpstreamTarget {
    /// Plaintext HTTP/1.1 upstream at a loopback or resolved socket address.
    Http1(SocketAddr),
    /// HTTPS upstream supporting ALPN (`h2` / `http/1.1`) dialing `addr` directly while
    /// verifying TLS SNI/SAN against `server_name`.
    HttpsAlpn {
        addr: SocketAddr,
        server_name: String,
        client_config: Arc<ClientConfig>,
    },
    /// HTTPS upstream using a single-lookup DNS-pinned validating connector enforcing D-01 SSRF
    /// policy before dialing TCP, with TLS SNI/SAN validated against `tls_server_name`.
    HttpsDnsPinned {
        host: String,
        port: u16,
        tls_server_name: String,
        client_config: Arc<ClientConfig>,
        resolver: Arc<dyn DnsResolver>,
        ssrf_policy: Arc<SsrfPolicy>,
    },
}

/// Top-level configuration for [`crate::SpikeProxy`].
#[derive(Clone)]
pub struct ProxyConfig {
    pub listener: ListenerMode,
    pub upstream: UpstreamTarget,
    pub header_limits: HeaderLimits,
    pub tls_handshake_timeout: Duration,
    pub h1_head_read_timeout: Duration,
    pub h2_max_concurrent_streams: u32,
    pub require_sni: bool,
    pub connect_timeout: Duration,
    pub upstream_tls_handshake_timeout: Duration,
    pub upstream_response_header_timeout: Duration,
    pub body_idle_timeout: Duration,
    pub shutdown_drain_timeout: Duration,
}

impl ProxyConfig {
    /// Creates a proxy configuration with default header limits and timeouts.
    #[must_use]
    pub fn new(listener: ListenerMode, upstream: UpstreamTarget) -> Self {
        Self {
            listener,
            upstream,
            header_limits: HeaderLimits::default(),
            tls_handshake_timeout: Duration::from_secs(5),
            h1_head_read_timeout: Duration::from_secs(5),
            h2_max_concurrent_streams: 128,
            require_sni: true,
            connect_timeout: Duration::from_secs(5),
            upstream_tls_handshake_timeout: Duration::from_secs(5),
            upstream_response_header_timeout: Duration::from_secs(30),
            body_idle_timeout: Duration::from_secs(30),
            shutdown_drain_timeout: Duration::from_secs(10),
        }
    }
}
