//! Production edge data plane for Ossyra.
//!
//! Compile-time boundary invariant (ADR-0002): this crate intentionally has ZERO dependencies on
//! `ossyra-storage`, `ossyra-controlplane`, `ossyra-admin`, `rusqlite`, or `axum`.

#![forbid(unsafe_code)]

pub mod http_hygiene;
pub mod rate_limit;
pub mod server;
pub mod tls;
pub mod transport;
pub mod upstream_pool;

pub use http_hygiene::{
    HygieneError, RawH1Framing, StrictH1Io, sanitize_response_headers, scan_h1_bytes_incremental,
    validate_and_sanitize_request, validate_raw_h1_head, validate_raw_h1_trailers,
};
pub use rate_limit::{RateLimitDecision, RateLimitRequestContext, RateLimiter};
pub use server::{
    DataPlaneConfig, DataPlaneHandle, DataPlaneServer, ListenerTlsMode, ShutdownOutcome,
};
pub use tls::{
    ConnectionContext, DataPlaneTlsReloader, TlsCertStore, canonicalize_hostname,
    certified_key_from_der, rotate_server_config, validate_sni_host_match,
};
pub use transport::{
    BodyIdleTimeoutError, BoxBody, BoxError, ConnectorTimeoutError, DnsPinnedConnector,
    DnsResolver, HyperUpstreamTransport, IdleTimeoutBody, IdleTimeoutKind, SystemDnsResolver,
    TransportError, UpstreamEndpoint, UpstreamTimeouts, UpstreamTransport, UpstreamTransportPool,
};
pub use upstream_pool::{TargetLease, UpstreamPoolError, UpstreamPoolManager};
