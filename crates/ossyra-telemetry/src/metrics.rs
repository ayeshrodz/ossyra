//! Lock-free atomic metrics, Prometheus text exposition, and read-only data-plane health view.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use ossyra_domain::{HttpMethod, TelemetryDropSummary};
use serde::{Deserialize, Serialize};

use crate::lanes::{DropReason, TelemetryDropCounters, TelemetryLane};

/// Bounded HTTP status class label for `ossyra_requests_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(usize)]
pub enum StatusClass {
    Informational = 0,
    Success = 1,
    Redirection = 2,
    ClientError = 3,
    ServerError = 4,
    Other = 5,
}

impl StatusClass {
    /// All status class variants in deterministic exposition order.
    pub const ALL: [Self; 6] = [
        Self::Informational,
        Self::Success,
        Self::Redirection,
        Self::ClientError,
        Self::ServerError,
        Self::Other,
    ];

    /// Maps an HTTP status code to its bounded status class.
    #[must_use]
    pub const fn from_status_code(status_code: u16) -> Self {
        match status_code {
            100..=199 => Self::Informational,
            200..=299 => Self::Success,
            300..=399 => Self::Redirection,
            400..=499 => Self::ClientError,
            500..=599 => Self::ServerError,
            _ => Self::Other,
        }
    }

    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Informational => "1xx",
            Self::Success => "2xx",
            Self::Redirection => "3xx",
            Self::ClientError => "4xx",
            Self::ServerError => "5xx",
            Self::Other => "other",
        }
    }
}

/// Bounded HTTP method label for `ossyra_requests_total` (prevents unbounded label cardinality).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(usize)]
pub enum MetricMethod {
    Get = 0,
    Post = 1,
    Put = 2,
    Patch = 3,
    Delete = 4,
    Head = 5,
    Options = 6,
    Other = 7,
}

impl MetricMethod {
    /// All method variants in deterministic exposition order.
    pub const ALL: [Self; 8] = [
        Self::Get,
        Self::Post,
        Self::Put,
        Self::Patch,
        Self::Delete,
        Self::Head,
        Self::Options,
        Self::Other,
    ];

    /// Maps a domain [`HttpMethod`] to a bounded Prometheus label.
    #[must_use]
    pub const fn from_http_method(method: &HttpMethod) -> Self {
        match method {
            HttpMethod::Get => Self::Get,
            HttpMethod::Post => Self::Post,
            HttpMethod::Put => Self::Put,
            HttpMethod::Patch => Self::Patch,
            HttpMethod::Delete => Self::Delete,
            HttpMethod::Head => Self::Head,
            HttpMethod::Options => Self::Options,
            HttpMethod::Custom(_) => Self::Other,
        }
    }

    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Other => "OTHER",
        }
    }
}

/// Bounded upstream error reason label for `ossyra_upstream_errors_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(usize)]
pub enum UpstreamErrorReason {
    Connect = 0,
    Tls = 1,
    Timeout = 2,
    Reset = 3,
    Protocol = 4,
    CircuitOpen = 5,
    SsrfBlocked = 6,
    Other = 7,
}

impl UpstreamErrorReason {
    /// All upstream error reasons in deterministic exposition order.
    pub const ALL: [Self; 8] = [
        Self::Connect,
        Self::Tls,
        Self::Timeout,
        Self::Reset,
        Self::Protocol,
        Self::CircuitOpen,
        Self::SsrfBlocked,
        Self::Other,
    ];

    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Timeout => "timeout",
            Self::Reset => "reset",
            Self::Protocol => "protocol",
            Self::CircuitOpen => "circuit_open",
            Self::SsrfBlocked => "ssrf_blocked",
            Self::Other => "other",
        }
    }
}

/// Bounded policy decision action label for `ossyra_policy_decisions_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(usize)]
pub enum PolicyDecisionAction {
    Allow = 0,
    Deny = 1,
    RateLimit = 2,
    TemporaryRestriction = 3,
    Reroute = 4,
    Advisory = 5,
}

impl PolicyDecisionAction {
    /// All policy decision actions in deterministic exposition order.
    pub const ALL: [Self; 6] = [
        Self::Allow,
        Self::Deny,
        Self::RateLimit,
        Self::TemporaryRestriction,
        Self::Reroute,
        Self::Advisory,
    ];

    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::RateLimit => "rate_limit",
            Self::TemporaryRestriction => "temporary_restriction",
            Self::Reroute => "reroute",
            Self::Advisory => "advisory",
        }
    }
}

/// Bounded rate-limit rejection scope label for `ossyra_rate_limit_rejections_total`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(usize)]
pub enum RateLimitScope {
    Global = 0,
    Application = 1,
    Route = 2,
    ClientIp = 3,
    Identity = 4,
    Tenant = 5,
    CustomHeader = 6,
    Overflow = 7,
}

impl RateLimitScope {
    /// All rate-limit scopes in deterministic exposition order.
    pub const ALL: [Self; 8] = [
        Self::Global,
        Self::Application,
        Self::Route,
        Self::ClientIp,
        Self::Identity,
        Self::Tenant,
        Self::CustomHeader,
        Self::Overflow,
    ];

    /// Canonical Prometheus label value.
    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Application => "application",
            Self::Route => "route",
            Self::ClientIp => "client_ip",
            Self::Identity => "identity",
            Self::Tenant => "tenant",
            Self::CustomHeader => "custom_header",
            Self::Overflow => "overflow",
        }
    }
}

/// Lock-free atomic metrics registry for the Ossyra data plane.
#[derive(Debug)]
pub struct TelemetryMetrics {
    requests: [AtomicU64; StatusClass::ALL.len() * MetricMethod::ALL.len()],
    upstream_errors: [AtomicU64; UpstreamErrorReason::ALL.len()],
    policy_decisions: [AtomicU64; PolicyDecisionAction::ALL.len()],
    rate_limit_rejections: [AtomicU64; RateLimitScope::ALL.len()],
    active_connections: AtomicU64,
    snapshot_generation: AtomicU64,
    /// Upstream id to (healthy, total) targets, written by the health prober.
    upstream_health: Mutex<BTreeMap<String, (usize, usize)>>,
    drop_counters: Arc<TelemetryDropCounters>,
}

impl Default for TelemetryMetrics {
    fn default() -> Self {
        Self::new(Arc::new(TelemetryDropCounters::new()))
    }
}

impl TelemetryMetrics {
    /// Creates a new lock-free metrics registry linked to shared `drop_counters`.
    #[must_use]
    pub fn new(drop_counters: Arc<TelemetryDropCounters>) -> Self {
        Self {
            requests: std::array::from_fn(|_| AtomicU64::new(0)),
            upstream_errors: std::array::from_fn(|_| AtomicU64::new(0)),
            policy_decisions: std::array::from_fn(|_| AtomicU64::new(0)),
            rate_limit_rejections: std::array::from_fn(|_| AtomicU64::new(0)),
            active_connections: AtomicU64::new(0),
            snapshot_generation: AtomicU64::new(0),
            upstream_health: Mutex::default(),
            drop_counters,
        }
    }

    #[inline]
    const fn request_index(status_class: StatusClass, method: MetricMethod) -> usize {
        (status_class as usize) * MetricMethod::ALL.len() + (method as usize)
    }

    /// Records a completed HTTP request by status code and method.
    pub fn record_request(&self, status_code: u16, method: &HttpMethod) {
        let idx = Self::request_index(
            StatusClass::from_status_code(status_code),
            MetricMethod::from_http_method(method),
        );
        self.requests[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Records an upstream error by reason.
    pub fn record_upstream_error(&self, reason: UpstreamErrorReason) {
        self.upstream_errors[reason as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Records a policy decision by action.
    pub fn record_policy_decision(&self, action: PolicyDecisionAction) {
        self.policy_decisions[action as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Records a rate-limit rejection by scope.
    pub fn record_rate_limit_rejection(&self, scope: RateLimitScope) {
        self.rate_limit_rejections[scope as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Increments `ossyra_active_connections` and returns the new value.
    pub fn inc_active_connections(&self) -> u64 {
        self.active_connections
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    /// Decrements `ossyra_active_connections` saturating at `0` and returns the new value.
    pub fn dec_active_connections(&self) -> u64 {
        let mut current = self.active_connections.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_sub(1);
            match self.active_connections.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return next,
                Err(observed) => current = observed,
            }
        }
    }

    /// Returns the current `ossyra_active_connections` gauge.
    #[must_use]
    pub fn active_connections(&self) -> u64 {
        self.active_connections.load(Ordering::Relaxed)
    }

    /// Updates the active compiled runtime snapshot generation.
    pub fn set_snapshot_generation(&self, generation: u64) {
        self.snapshot_generation
            .store(generation, Ordering::Release);
    }

    /// Returns the active compiled runtime snapshot generation.
    #[must_use]
    pub fn snapshot_generation(&self) -> u64 {
        self.snapshot_generation.load(Ordering::Acquire)
    }

    /// Returns the shared drop counters.
    #[must_use]
    pub fn drop_counters(&self) -> &Arc<TelemetryDropCounters> {
        &self.drop_counters
    }

    /// Records the latest (healthy, total) target counts for one upstream.
    pub fn set_upstream_health(&self, upstream: String, healthy: usize, total: usize) {
        if let Ok(mut map) = self.upstream_health.lock() {
            map.insert(upstream, (healthy, total));
        }
    }

    /// Drops upstreams that are no longer configured.
    pub fn retain_upstream_health(&self, keep: impl Fn(&str) -> bool) {
        if let Ok(mut map) = self.upstream_health.lock() {
            map.retain(|id, _| keep(id));
        }
    }

    /// Returns (upstream id, healthy targets, total targets) for every probed upstream.
    #[must_use]
    pub fn upstream_health(&self) -> Vec<(String, usize, usize)> {
        self.upstream_health.lock().map_or_else(
            |_| Vec::new(),
            |map| map.iter().map(|(k, v)| (k.clone(), v.0, v.1)).collect(),
        )
    }

    /// Renders all metrics in Prometheus text exposition format (version 0.0.4).
    #[must_use]
    pub fn render_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(2048);

        let _ = writeln!(
            out,
            "# HELP ossyra_requests_total Total number of HTTP requests processed by the data plane."
        );
        let _ = writeln!(out, "# TYPE ossyra_requests_total counter");
        for status in StatusClass::ALL {
            for method in MetricMethod::ALL {
                let value =
                    self.requests[Self::request_index(status, method)].load(Ordering::Relaxed);
                if value > 0 {
                    let _ = writeln!(
                        out,
                        "ossyra_requests_total{{status_class=\"{}\",method=\"{}\"}} {value}",
                        status.as_label(),
                        method.as_label()
                    );
                }
            }
        }

        let _ = writeln!(
            out,
            "# HELP ossyra_upstream_errors_total Total number of upstream transport or routing errors."
        );
        let _ = writeln!(out, "# TYPE ossyra_upstream_errors_total counter");
        for reason in UpstreamErrorReason::ALL {
            let value = self.upstream_errors[reason as usize].load(Ordering::Relaxed);
            if value > 0 {
                let _ = writeln!(
                    out,
                    "ossyra_upstream_errors_total{{reason=\"{}\"}} {value}",
                    reason.as_label()
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP ossyra_policy_decisions_total Total number of security policy decisions evaluated."
        );
        let _ = writeln!(out, "# TYPE ossyra_policy_decisions_total counter");
        for action in PolicyDecisionAction::ALL {
            let value = self.policy_decisions[action as usize].load(Ordering::Relaxed);
            if value > 0 {
                let _ = writeln!(
                    out,
                    "ossyra_policy_decisions_total{{action=\"{}\"}} {value}",
                    action.as_label()
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP ossyra_rate_limit_rejections_total Total number of requests rejected by rate limiters."
        );
        let _ = writeln!(out, "# TYPE ossyra_rate_limit_rejections_total counter");
        for scope in RateLimitScope::ALL {
            let value = self.rate_limit_rejections[scope as usize].load(Ordering::Relaxed);
            if value > 0 {
                let _ = writeln!(
                    out,
                    "ossyra_rate_limit_rejections_total{{scope=\"{}\"}} {value}",
                    scope.as_label()
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP ossyra_active_connections Current number of active downstream connections."
        );
        let _ = writeln!(out, "# TYPE ossyra_active_connections gauge");
        let _ = writeln!(
            out,
            "ossyra_active_connections {}",
            self.active_connections()
        );

        let _ = writeln!(
            out,
            "# HELP ossyra_telemetry_dropped_total Total number of telemetry events dropped on the hot path."
        );
        let _ = writeln!(out, "# TYPE ossyra_telemetry_dropped_total counter");
        for lane in [TelemetryLane::Traffic, TelemetryLane::Security] {
            for reason in [DropReason::Full, DropReason::Closed] {
                let value = self.drop_counters.count(lane, reason);
                let _ = writeln!(
                    out,
                    "ossyra_telemetry_dropped_total{{lane=\"{}\",reason=\"{}\"}} {value}",
                    lane.as_label(),
                    reason.as_label()
                );
            }
        }

        let _ = writeln!(
            out,
            "# HELP ossyra_snapshot_generation Currently active compiled runtime snapshot generation."
        );
        let _ = writeln!(out, "# TYPE ossyra_snapshot_generation gauge");
        let _ = writeln!(
            out,
            "ossyra_snapshot_generation {}",
            self.snapshot_generation()
        );

        let _ = writeln!(
            out,
            "# HELP ossyra_upstream_healthy_targets Upstream targets currently passing health checks."
        );
        let _ = writeln!(out, "# TYPE ossyra_upstream_healthy_targets gauge");
        for (upstream, healthy, _) in self.upstream_health() {
            let _ = writeln!(
                out,
                "ossyra_upstream_healthy_targets{{upstream=\"{upstream}\"}} {healthy}"
            );
        }

        out
    }
}

/// Serializable point-in-time snapshot of [`DataPlaneHealthView`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataPlaneHealthSnapshot {
    pub active_snapshot_generation: u64,
    pub active_connections: u64,
    pub telemetry_drops: TelemetryDropSummary,
}

/// Lock-free atomic health view exposing live data-plane counters and generation
/// to `ossyra-controlplane` and `ossyra-admin` `/status`.
#[derive(Clone, Debug)]
pub struct DataPlaneHealthView {
    metrics: Arc<TelemetryMetrics>,
}

impl DataPlaneHealthView {
    /// Creates a lock-free health view backed by `metrics`.
    #[must_use]
    pub fn new(metrics: Arc<TelemetryMetrics>) -> Self {
        Self { metrics }
    }

    /// Returns the currently active compiled snapshot generation.
    #[must_use]
    pub fn active_snapshot_generation(&self) -> u64 {
        self.metrics.snapshot_generation()
    }

    /// Updates the active snapshot generation atomically.
    pub fn set_snapshot_generation(&self, generation: u64) {
        self.metrics.set_snapshot_generation(generation);
    }

    /// Returns (upstream id, healthy targets, total targets) for every probed upstream.
    #[must_use]
    pub fn upstream_health(&self) -> Vec<(String, usize, usize)> {
        self.metrics.upstream_health()
    }

    /// Returns the current count of active client connections.
    #[must_use]
    pub fn active_connections(&self) -> u64 {
        self.metrics.active_connections()
    }

    /// Increments the active connection gauge atomically.
    pub fn inc_active_connections(&self) -> u64 {
        self.metrics.inc_active_connections()
    }

    /// Decrements the active connection gauge atomically (saturating at 0).
    pub fn dec_active_connections(&self) -> u64 {
        self.metrics.dec_active_connections()
    }

    /// Returns the current bounded telemetry drop summary.
    #[must_use]
    pub fn telemetry_drop_summary(&self) -> TelemetryDropSummary {
        self.metrics.drop_counters().summary()
    }

    /// Captures a serializable point-in-time health snapshot without locks.
    #[must_use]
    pub fn snapshot(&self) -> DataPlaneHealthSnapshot {
        DataPlaneHealthSnapshot {
            active_snapshot_generation: self.active_snapshot_generation(),
            active_connections: self.active_connections(),
            telemetry_drops: self.telemetry_drop_summary(),
        }
    }

    /// Returns the underlying shared metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Arc<TelemetryMetrics> {
        &self.metrics
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lanes::{DropReason, TelemetryLane};

    #[test]
    fn status_class_and_method_mapping_bounds_cardinality() {
        assert_eq!(
            StatusClass::from_status_code(101),
            StatusClass::Informational
        );
        assert_eq!(StatusClass::from_status_code(200), StatusClass::Success);
        assert_eq!(StatusClass::from_status_code(302), StatusClass::Redirection);
        assert_eq!(StatusClass::from_status_code(404), StatusClass::ClientError);
        assert_eq!(StatusClass::from_status_code(503), StatusClass::ServerError);
        assert_eq!(StatusClass::from_status_code(99), StatusClass::Other);
        assert_eq!(StatusClass::from_status_code(600), StatusClass::Other);

        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Get),
            MetricMethod::Get
        );
        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Post),
            MetricMethod::Post
        );
        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Put),
            MetricMethod::Put
        );
        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Patch),
            MetricMethod::Patch
        );
        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Delete),
            MetricMethod::Delete
        );
        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Head),
            MetricMethod::Head
        );
        assert_eq!(
            MetricMethod::from_http_method(&HttpMethod::Options),
            MetricMethod::Options
        );
        let custom = HttpMethod::parse("PROPFIND").unwrap();
        assert_eq!(MetricMethod::from_http_method(&custom), MetricMethod::Other);
    }

    #[test]
    fn active_connections_dec_saturates_at_zero() {
        let metrics = TelemetryMetrics::default();
        assert_eq!(metrics.active_connections(), 0);
        assert_eq!(metrics.dec_active_connections(), 0);
        assert_eq!(metrics.inc_active_connections(), 1);
        assert_eq!(metrics.inc_active_connections(), 2);
        assert_eq!(metrics.dec_active_connections(), 1);
        assert_eq!(metrics.dec_active_connections(), 0);
        assert_eq!(metrics.dec_active_connections(), 0);
    }

    #[test]
    fn records_all_metric_families_and_renders_valid_prometheus_text() {
        let drops = Arc::new(TelemetryDropCounters::new());
        drops.record_drop(TelemetryLane::Traffic, DropReason::Full);
        drops.record_drop(TelemetryLane::Traffic, DropReason::Full);
        drops.record_drop(TelemetryLane::Security, DropReason::Closed);

        let metrics = TelemetryMetrics::new(Arc::clone(&drops));
        metrics.record_request(200, &HttpMethod::Get);
        metrics.record_request(204, &HttpMethod::Get);
        metrics.record_request(429, &HttpMethod::Post);
        metrics.record_upstream_error(UpstreamErrorReason::Timeout);
        metrics.record_upstream_error(UpstreamErrorReason::SsrfBlocked);
        metrics.record_policy_decision(PolicyDecisionAction::Allow);
        metrics.record_policy_decision(PolicyDecisionAction::Deny);
        metrics.record_rate_limit_rejection(RateLimitScope::ClientIp);
        metrics.inc_active_connections();
        metrics.inc_active_connections();
        metrics.set_snapshot_generation(7);

        let text = metrics.render_prometheus_text();
        assert!(text.ends_with('\n'));

        for expected in [
            "# TYPE ossyra_requests_total counter",
            "ossyra_requests_total{status_class=\"2xx\",method=\"GET\"} 2",
            "ossyra_requests_total{status_class=\"4xx\",method=\"POST\"} 1",
            "# TYPE ossyra_upstream_errors_total counter",
            "ossyra_upstream_errors_total{reason=\"timeout\"} 1",
            "ossyra_upstream_errors_total{reason=\"ssrf_blocked\"} 1",
            "# TYPE ossyra_policy_decisions_total counter",
            "ossyra_policy_decisions_total{action=\"allow\"} 1",
            "ossyra_policy_decisions_total{action=\"deny\"} 1",
            "# TYPE ossyra_rate_limit_rejections_total counter",
            "ossyra_rate_limit_rejections_total{scope=\"client_ip\"} 1",
            "# TYPE ossyra_active_connections gauge",
            "ossyra_active_connections 2",
            "# TYPE ossyra_telemetry_dropped_total counter",
            "ossyra_telemetry_dropped_total{lane=\"traffic\",reason=\"full\"} 2",
            "ossyra_telemetry_dropped_total{lane=\"traffic\",reason=\"closed\"} 0",
            "ossyra_telemetry_dropped_total{lane=\"security\",reason=\"full\"} 0",
            "ossyra_telemetry_dropped_total{lane=\"security\",reason=\"closed\"} 1",
            "# TYPE ossyra_snapshot_generation gauge",
            "ossyra_snapshot_generation 7",
        ] {
            assert!(
                text.lines().any(|line| line == expected),
                "missing expected Prometheus line: {expected}\n--- full output ---\n{text}"
            );
        }

        // Validate every non-empty line conforms to Prometheus text format syntax.
        for line in text.lines() {
            if line.is_empty() || line.starts_with("# HELP ") || line.starts_with("# TYPE ") {
                continue;
            }
            let (metric_part, value_part) = line
                .rsplit_once(' ')
                .unwrap_or_else(|| panic!("invalid Prometheus sample line: {line}"));
            assert!(
                value_part.parse::<u64>().is_ok(),
                "sample value must be integer: {line}"
            );
            assert!(
                metric_part.starts_with("ossyra_"),
                "metric name must use ossyra_ prefix: {line}"
            );
        }
    }

    #[test]
    fn data_plane_health_view_exposes_live_atomics_without_locks() {
        let drops = Arc::new(TelemetryDropCounters::new());
        let metrics = Arc::new(TelemetryMetrics::new(Arc::clone(&drops)));
        let view = DataPlaneHealthView::new(Arc::clone(&metrics));

        view.set_snapshot_generation(12);
        view.inc_active_connections();
        view.inc_active_connections();
        view.inc_active_connections();
        view.dec_active_connections();
        drops.record_drop(TelemetryLane::Traffic, DropReason::Full);
        drops.record_drop(TelemetryLane::Security, DropReason::Full);

        assert_eq!(view.active_snapshot_generation(), 12);
        assert_eq!(view.active_connections(), 2);
        assert_eq!(
            view.telemetry_drop_summary(),
            TelemetryDropSummary {
                dropped_events: 1,
                dropped_observations: 1,
            }
        );

        let snap = view.snapshot();
        assert_eq!(snap.active_snapshot_generation, 12);
        assert_eq!(snap.active_connections, 2);
        assert_eq!(snap.telemetry_drops.dropped_events, 1);
        assert_eq!(snap.telemetry_drops.dropped_observations, 1);

        let json = serde_json::to_string(&snap).unwrap();
        assert_eq!(
            serde_json::from_str::<DataPlaneHealthSnapshot>(&json).unwrap(),
            snap
        );
    }
}
