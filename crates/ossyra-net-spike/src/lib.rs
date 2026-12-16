//! Isolated Phase 0 networking technical spike (ADR-0001).

pub mod config;
pub mod http_hygiene;
pub mod proxy;
pub mod transport;

pub use config::{HeaderLimits, ListenerMode, ProxyConfig, UpstreamTarget};
pub use http_hygiene::{HygieneError, sanitize_response_headers, validate_and_sanitize_request};
pub use proxy::{SpikeProxy, SpikeProxyHandle};
pub use transport::{BoxBody, HyperUpstreamTransport, TransportError, UpstreamTransport};
