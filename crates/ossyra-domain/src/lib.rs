//! Pure domain core for Ossyra: strongly typed identifiers, validating value primitives,
//! provenance, SSRF policy, declarative policy specifications, and configuration entities.
//!
//! This crate intentionally has zero HTTP, TLS, async runtime, or database dependencies.
//! Sealed compilation proof types (`EnforceableProvenance`, `CompiledEnforcedAction`) live
//! strictly in `ossyra-policy`.

pub mod config;
pub mod http;
pub mod ids;
pub mod path;
pub mod policy_spec;
pub mod provenance;
pub mod secret;
pub mod ssrf;

pub use config::{
    Application, AuditRecord, BootstrapConfig, CircuitBreakerConfig, ConnectionPoolLimits,
    ForwardedHeaderPolicy, ForwardedHeaderStrategy, HeaderPolicy, HealthCheckConfig,
    IntelligenceEgressMode, ListenerBootstrapConfig, ListenerConfig, ListenerLimits,
    ListenerProtocols, ListenerRuntimePolicy, ListenerTimeouts, ListenerTlsConfig,
    LoadBalancingStrategy, PathMatcher, PathRewrite, ResourceSensitivity, RetryPolicy, Route,
    StagedTlsBundle, TelemetryDropSummary, TlsReloader, TrustedProxy, Upstream,
    UpstreamHealthSnapshot, UpstreamHost, UpstreamPool, UpstreamResponseLimits, UpstreamScheme,
    UpstreamTarget, UpstreamTimeouts, UpstreamTlsConfig,
};
pub use http::{HostPattern, HttpError, HttpMethod, ValidatedHttpToken};
pub use ids::{
    ApplicationId, AuditRecordId, IdError, IncidentId, ListenerId, PolicyDeploymentId,
    PolicyVersionId, RouteId, SecurityEventId, SecurityPolicyId, SimulationReportId, SnapshotId,
    TrustedProxyId, UpstreamId,
};
pub use path::{NormalizedPath, PathError};
pub use policy_spec::{
    AdvisoryAction, ApprovalRecord, EvidenceRef, HardEnforcementActionSpec, InspectionMatcher,
    InspectionRule, InspectionTarget, MAX_BODY_INSPECT_BYTES, MAX_INSPECTION_LENGTH_LIMIT,
    MAX_INSPECTION_PATTERN_BYTES, PolicyActionSpec, PolicyCondition, PolicyLifecycleState,
    PolicyRuntimeFailureMode, PolicyScope, PolicySpecError, PolicyVersion, RateLimitKey,
    RateLimitOverflowPolicy, RiskClass, SecurityEventCategory, SecurityPolicy, Severity,
};
pub use provenance::{ActorRef, ConfigOrigin, Provenance, Sha256Digest, Timestamp};
pub use secret::{SecretBytes, SecretError, SecretReader, SecretRef, SecretScope, SecretWriter};
pub use ssrf::{
    IpCidr, SsrfError, SsrfPolicy, canonicalize_ip, validate_dns_resolved_ips,
    validate_literal_target,
};
