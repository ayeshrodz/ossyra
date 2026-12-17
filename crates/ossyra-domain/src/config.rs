//! Pure domain configuration entities, audit record, telemetry summary, and TLS reload seam.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::http::{HostPattern, HttpMethod};
use crate::ids::{ApplicationId, AuditRecordId, ListenerId, RouteId, TrustedProxyId, UpstreamId};
use crate::path::NormalizedPath;
use crate::provenance::{ActorRef, ConfigOrigin, Provenance, Sha256Digest, Timestamp};
use crate::secret::SecretRef;
use crate::ssrf::IpCidr;

/// External intelligence egress posture (Decision D-09: disabled by default).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntelligenceEgressMode {
    #[default]
    Disabled,
    LocalOnly,
    RemoteAllowed,
}

/// Restart-required bootstrap configuration (Domain 1).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfig {
    pub intelligence_egress: IntelligenceEgressMode,
    pub max_listener_header_bytes_ceiling: usize,
    pub max_listener_header_count_ceiling: usize,
    pub allow_private_dns_targets_ceiling: bool,
    pub bootstrap_allowed_private_dns_cidrs: Vec<IpCidr>,
    pub bootstrap_allowed_link_local_cidrs: Vec<IpCidr>,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            intelligence_egress: IntelligenceEgressMode::Disabled,
            max_listener_header_bytes_ceiling: 32 * 1024,
            max_listener_header_count_ceiling: 64,
            allow_private_dns_targets_ceiling: false,
            bootstrap_allowed_private_dns_cidrs: Vec::new(),
            bootstrap_allowed_link_local_cidrs: Vec::new(),
        }
    }
}

/// Protocol modes permitted on a listener.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ListenerProtocols {
    #[default]
    Http1Only,
    Http1AndHttp2,
}

/// Restart-required listener socket configuration (Domain 1).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerBootstrapConfig {
    pub id: ListenerId,
    pub name: String,
    pub bind_addr: SocketAddr,
    pub protocols: ListenerProtocols,
}

/// Hot-reloadable TLS termination settings for a listener.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerTlsConfig {
    pub cert_ref: SecretRef,
    pub key_ref: SecretRef,
    pub require_sni: bool,
}

/// Bounded request/connection limits for a listener.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerLimits {
    pub max_header_count: usize,
    pub max_single_header_bytes: usize,
    pub max_total_header_bytes: usize,
    pub h2_max_concurrent_streams: u32,
}

impl Default for ListenerLimits {
    fn default() -> Self {
        Self {
            max_header_count: 64,
            max_single_header_bytes: 8 * 1024,
            max_total_header_bytes: 32 * 1024,
            h2_max_concurrent_streams: 128,
        }
    }
}

/// Listener timeout bounds in milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerTimeouts {
    pub tls_handshake_ms: u64,
    pub header_read_ms: u64,
    pub body_stall_ms: u64,
    pub keepalive_idle_ms: u64,
}

impl Default for ListenerTimeouts {
    fn default() -> Self {
        Self {
            tls_handshake_ms: 5_000,
            header_read_ms: 5_000,
            body_stall_ms: 30_000,
            keepalive_idle_ms: 60_000,
        }
    }
}

/// Forwarded-header extraction strategy when trusted proxies are configured.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ForwardedHeaderStrategy {
    Rfc7239Forwarded,
    #[default]
    XForwardedFor,
}

/// Forwarded-header trust and stripping policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForwardedHeaderPolicy {
    pub header_strategy: ForwardedHeaderStrategy,
    pub max_hops: u8,
    /// Defaults to `true` (zero-trust: untrusted forwarded headers are stripped even when
    /// `trusted_proxy_ids` is empty).
    pub strip_untrusted_forwarded_headers: bool,
}

impl Default for ForwardedHeaderPolicy {
    fn default() -> Self {
        Self {
            header_strategy: ForwardedHeaderStrategy::XForwardedFor,
            max_hops: 1,
            strip_untrusted_forwarded_headers: true,
        }
    }
}

/// Hot-reloadable listener runtime policy (Domain 2 static-only; `DynamicApi` forbidden).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerRuntimePolicy {
    pub listener_id: ListenerId,
    pub tls: Option<ListenerTlsConfig>,
    pub limits: ListenerLimits,
    pub timeouts: ListenerTimeouts,
    pub forwarded_header_policy: ForwardedHeaderPolicy,
    pub trusted_proxy_ids: Vec<TrustedProxyId>,
}

/// Complete listener configuration combining bootstrap and runtime policy.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerConfig {
    pub bootstrap: ListenerBootstrapConfig,
    pub runtime: ListenerRuntimePolicy,
}

/// Named trusted downstream proxy CIDR group (Domain 2 static-only).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedProxy {
    pub id: TrustedProxyId,
    pub name: String,
    pub cidrs: Vec<IpCidr>,
    pub source_path: String,
}

/// Registered or discovered backend application protected by Ossyra.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Application {
    pub id: ApplicationId,
    pub slug: String,
    pub display_name: String,
    pub description: Option<String>,
    pub hosts: Vec<HostPattern>,
    pub default_upstream_id: Option<UpstreamId>,
    pub metadata: BTreeMap<String, String>,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Deterministic path matcher on a [`Route`].
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PathMatcher {
    Exact(NormalizedPath),
    Prefix(NormalizedPath),
}

/// Validated path rewrite applied after policy evaluation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRewrite {
    pub replace_prefix: NormalizedPath,
}

/// Per-route header mutation policy.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderPolicy {
    pub add_request_headers: BTreeMap<String, String>,
    pub remove_request_headers: Vec<String>,
    pub add_response_headers: BTreeMap<String, String>,
    pub remove_response_headers: Vec<String>,
}

/// Per-route retry policy (non-idempotent retries disabled by default).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryPolicy {
    pub max_retries: u8,
    pub allow_non_idempotent: bool,
}

/// Resource sensitivity tier for inspection and policy defaults.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ResourceSensitivity {
    Public,
    #[default]
    Standard,
    Sensitive,
    Critical,
}

/// Deterministic ingress route binding host/path/methods to an allowlisted [`Upstream`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub id: RouteId,
    pub application_id: ApplicationId,
    pub name: String,
    pub hosts: Vec<HostPattern>,
    pub path_matcher: PathMatcher,
    pub methods: BTreeSet<HttpMethod>,
    pub upstream_id: UpstreamId,
    pub path_rewrite: Option<PathRewrite>,
    pub allow_encoded_slashes: bool,
    pub header_policy: HeaderPolicy,
    pub timeouts: Option<UpstreamTimeouts>,
    pub retry_policy: RetryPolicy,
    pub sensitivity: ResourceSensitivity,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
    pub enabled: bool,
}

/// Upstream transport scheme.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum UpstreamScheme {
    Http,
    Https,
}

/// Upstream target address (literal IP or DNS hostname).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum UpstreamHost {
    LiteralIp(IpAddr),
    Hostname(String),
}

/// Single target endpoint in an [`Upstream`] pool.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTarget {
    pub host: UpstreamHost,
    pub port: u16,
    pub scheme: UpstreamScheme,
    pub tls_server_name: Option<String>,
    pub weight: u16,
}

/// Upstream load-balancing algorithm.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum LoadBalancingStrategy {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
}

/// Active/passive upstream health-check configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheckConfig {
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            interval_ms: 10_000,
            timeout_ms: 2_000,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        }
    }
}

/// Upstream circuit-breaker thresholds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreakerConfig {
    pub consecutive_failures: u32,
    pub open_duration_ms: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failures: 5,
            open_duration_ms: 30_000,
        }
    }
}

/// Layered upstream timeouts in milliseconds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTimeouts {
    pub connect_ms: u64,
    pub tls_handshake_ms: u64,
    pub response_header_ms: u64,
    pub body_idle_ms: u64,
    pub pool_idle_ms: u64,
    pub total_request_ms: Option<u64>,
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect_ms: 5_000,
            tls_handshake_ms: 5_000,
            response_header_ms: 30_000,
            body_idle_ms: 30_000,
            pool_idle_ms: 90_000,
            total_request_ms: None,
        }
    }
}

/// Bounded upstream response limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamResponseLimits {
    pub max_response_header_bytes: usize,
    pub max_response_header_count: usize,
    pub max_response_body_bytes: Option<u64>,
}

impl Default for UpstreamResponseLimits {
    fn default() -> Self {
        Self {
            max_response_header_bytes: 32 * 1024,
            max_response_header_count: 100,
            max_response_body_bytes: None,
        }
    }
}

/// Upstream connection-pool capacity bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionPoolLimits {
    pub max_idle_per_host: usize,
    pub max_in_flight: usize,
}

impl Default for ConnectionPoolLimits {
    fn default() -> Self {
        Self {
            max_idle_per_host: 64,
            max_in_flight: 1_024,
        }
    }
}

/// Upstream TLS client verification configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTlsConfig {
    pub verify_server_cert: bool,
    pub ca_bundle_ref: Option<SecretRef>,
}

impl Default for UpstreamTlsConfig {
    fn default() -> Self {
        Self {
            verify_server_cert: true,
            ca_bundle_ref: None,
        }
    }
}

/// Allowlisted backend upstream definition.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub id: UpstreamId,
    pub name: String,
    pub targets: Vec<UpstreamTarget>,
    pub allow_private_dns_targets: bool,
    pub load_balancing: LoadBalancingStrategy,
    pub health_check: HealthCheckConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub timeouts: UpstreamTimeouts,
    pub response_limits: UpstreamResponseLimits,
    pub pool_limits: ConnectionPoolLimits,
    pub tls_client_config: Option<UpstreamTlsConfig>,
    pub origin: ConfigOrigin,
    pub provenance: Provenance,
}

/// Pool identity keying runtime connection pools to `(UpstreamId, config_digest)`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamPool {
    pub upstream_id: UpstreamId,
    pub config_digest: Sha256Digest,
}

/// Point-in-time upstream health summary.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamHealthSnapshot {
    pub upstream_id: UpstreamId,
    pub healthy_targets: usize,
    pub total_targets: usize,
    pub circuit_open: bool,
    pub observed_at: Timestamp,
}

/// Bounded drop counter summary for non-blocking data-plane telemetry rings.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryDropSummary {
    pub dropped_events: u64,
    pub dropped_observations: u64,
}

/// Hash-chained immutable audit record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditRecord {
    pub id: AuditRecordId,
    pub actor: ActorRef,
    pub action: String,
    pub target_kind: String,
    pub target_id: String,
    pub prev_digest: Option<Sha256Digest>,
    pub record_digest: Sha256Digest,
    pub created_at: Timestamp,
}

/// Opaque RAII handle wrapping a pre-validated TLS bundle staged for atomic commit.
///
/// Dropping without calling [`TlsReloader::commit`] cleanly discards the staged bundle
/// without affecting live listeners.
pub struct StagedTlsBundle(Box<dyn Any + Send>);

impl StagedTlsBundle {
    /// Wraps an implementation-defined validated TLS bundle.
    #[must_use]
    pub fn new<T: Any + Send + 'static>(bundle: T) -> Self {
        Self(Box::new(bundle))
    }

    /// Downcasts and consumes the opaque bundle inside the implementing [`TlsReloader`].
    pub fn downcast<T: Any + Send + 'static>(self) -> Result<Box<T>, Self> {
        self.0.downcast::<T>().map_err(Self)
    }
}

impl fmt::Debug for StagedTlsBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StagedTlsBundle([OPAQUE])")
    }
}

/// Error returned by [`TlsReloader`].
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("TLS reload failed: {0}")]
pub struct TlsReloadError(pub String);

/// Two-phase control-plane to data-plane seam for atomic TLS certificate rotation.
pub trait TlsReloader: Send + Sync {
    /// Loads and validates certificate/key material without mutating live listeners.
    fn stage_and_validate(
        &self,
        listener_id: ListenerId,
        cert_ref: &SecretRef,
        key_ref: &SecretRef,
    ) -> Result<StagedTlsBundle, TlsReloadError>;

    /// Atomically commits a previously staged bundle (infallible swap).
    fn commit(&self, staged: StagedTlsBundle);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_defaults_disable_intelligence_egress_and_strip_forwarded_headers() {
        let bootstrap = BootstrapConfig::default();
        assert_eq!(
            bootstrap.intelligence_egress,
            IntelligenceEgressMode::Disabled
        );
        assert!(!bootstrap.allow_private_dns_targets_ceiling);
        assert_eq!(
            serde_json::to_string(&IntelligenceEgressMode::RemoteAllowed).unwrap(),
            "\"remote_allowed\""
        );

        let fwd = ForwardedHeaderPolicy::default();
        assert!(fwd.strip_untrusted_forwarded_headers);
    }

    #[test]
    fn config_structs_reject_unknown_fields() {
        let bad = r#"{"intelligence_egress":"disabled","max_listener_header_bytes_ceiling":32768,"max_listener_header_count_ceiling":64,"allow_private_dns_targets_ceiling":false,"bootstrap_allowed_private_dns_cidrs":[],"bootstrap_allowed_link_local_cidrs":[],"bogus":1}"#;
        assert!(serde_json::from_str::<BootstrapConfig>(bad).is_err());
    }
}
