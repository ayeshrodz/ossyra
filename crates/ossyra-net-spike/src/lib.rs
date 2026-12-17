//! Isolated Phase 0 networking technical spike (ADR-0001).

pub mod config;
pub mod http_hygiene;
pub mod proxy;
pub mod ssrf;
pub mod tls;
pub mod transport;

pub use config::{HeaderLimits, ListenerMode, ProxyConfig, UpstreamTarget};
pub use http_hygiene::{HygieneError, sanitize_response_headers, validate_and_sanitize_request};
pub use proxy::{ShutdownOutcome, SpikeProxy, SpikeProxyHandle};
pub use ssrf::{
    ConfigOrigin, DnsResolver, IpCidr, SsrfError, SsrfPolicy, SystemDnsResolver, canonicalize_ip,
    validate_dns_resolved_ips, validate_literal_target,
};
pub use tls::{
    ConnectionContext, TlsCertStore, canonicalize_hostname, certified_key_from_der,
    rotate_server_config, validate_sni_host_match,
};
pub use transport::{
    BoxBody, BoxError, HyperUpstreamTransport, TransportError, UpstreamTimeouts, UpstreamTransport,
};
