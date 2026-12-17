#![forbid(unsafe_code)]

//! Control plane for Ossyra: configuration precedence loader, atomic snapshot compiler with
//! two-phase TLS reload coordination, audited CRUD and policy lifecycle service, D-09
//! intelligence egress guard, and background telemetry consumer.
//!
//! # Compile-Time Boundary Invariant (ADR-0002)
//! This crate intentionally has ZERO dependency on `ossyra-dataplane`, `hyper`, `rustls`,
//! or `axum`. TLS reloads are triggered solely through `ossyra_domain::TlsReloader`.
//!
//! # Example
//! ```
//! use std::sync::Arc;
//! use ossyra_controlplane::{ControlPlaneService, StaticProxyConfig};
//! use ossyra_domain::BootstrapConfig;
//! use ossyra_storage::SqliteStorage;
//! use ossyra_telemetry::{DataPlaneHealthView, TelemetryMetrics};
//!
//! let storage = SqliteStorage::open_in_memory().unwrap();
//! let health = DataPlaneHealthView::new(Arc::new(TelemetryMetrics::default()));
//! let svc = ControlPlaneService::bootstrap(
//!     BootstrapConfig::default(),
//!     StaticProxyConfig::default(),
//!     storage,
//!     None,
//!     health,
//! ).unwrap();
//! assert_eq!(svc.status().unwrap().snapshot_generation, 1);
//! ```

pub mod compiler;
pub mod config_loader;
pub mod service;

pub use compiler::{
    CompileAndPublishRequest, CompilerError, ControlPlaneCompiler, compile_and_publish_with_tls,
};
pub use config_loader::{
    ConfigError, ResolvedInventory, StaticProxyConfig, check_external_intelligence_egress,
    load_bootstrap_file, load_bootstrap_toml, load_static_config_file, load_static_config_toml,
    validate_and_merge_config, validate_intelligence_egress_mutation,
};
pub use service::{
    ControlPlaneError, ControlPlaneService, ControlPlaneStatus, InventoryCounts,
    TelemetryAggregationCounters, TelemetryConsumerHandle, TelemetryIngestedSnapshot,
};
