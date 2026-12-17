//! Reusable in-process loopback test harness for Ossyra networking tests.

pub mod dns;
pub mod pki;
pub mod raw_client;
pub mod upstream;

pub use dns::MockDnsResolver;
pub use pki::{CertBundle, TestTlsPki};
pub use raw_client::{RawHttpClient, RawHttpResponse};
pub use upstream::{
    AsyncGate, CapturedRequest, Fault, Protocol, StreamMode, TestUpstream, TestUpstreamConfig,
};
