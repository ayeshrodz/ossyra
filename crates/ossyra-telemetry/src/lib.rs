#![forbid(unsafe_code)]

//! Bounded non-blocking dual-lane telemetry, default secret/query redaction, lock-free
//! Prometheus metrics, and read-only data-plane health views for Ossyra.
//!
//! # Example
//! ```
//! use std::sync::Arc;
//! use ossyra_telemetry::{
//!     DataPlaneHealthView, RedactionRules, TelemetryConfig, TelemetryDropCounters,
//!     TelemetryMetrics, telemetry_channel_with_counters,
//! };
//!
//! let rules = RedactionRules::default();
//! assert_eq!(
//!     rules.redact_path_and_query("/v1/items?token=secret"),
//!     "/v1/items?token=[REDACTED]"
//! );
//!
//! let drops = Arc::new(TelemetryDropCounters::new());
//! let (_emitter, _consumer) =
//!     telemetry_channel_with_counters(TelemetryConfig::default(), Arc::clone(&drops)).unwrap();
//! let metrics = Arc::new(TelemetryMetrics::new(drops));
//! let health = DataPlaneHealthView::new(metrics);
//! health.set_snapshot_generation(1);
//! assert_eq!(health.active_snapshot_generation(), 1);
//! ```

pub mod lanes;
pub mod metrics;
pub mod redaction;

pub use lanes::{
    DEFAULT_SECURITY_LANE_CAPACITY, DEFAULT_TRAFFIC_LANE_CAPACITY, DropReason, SecurityConsumer,
    SecurityEvent, TelemetryConfig, TelemetryConsumer, TelemetryDropCounters, TelemetryEmitError,
    TelemetryEmitter, TelemetryError, TelemetryLane, TrafficConsumer, TrafficEvent,
    telemetry_channel, telemetry_channel_with_counters,
};
pub use metrics::{
    DataPlaneHealthSnapshot, DataPlaneHealthView, MetricMethod, PolicyDecisionAction,
    RateLimitScope, StatusClass, TelemetryMetrics, UpstreamErrorReason,
};
pub use redaction::{DEFAULT_SENSITIVE_HEADERS, REDACTED_PLACEHOLDER, RedactionRules};
