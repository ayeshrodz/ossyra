//! Configuration loader, Bootstrap > StaticFile > DynamicApi precedence resolver,
//! conflict detector, and D-09 intelligence egress guard.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use ossyra_domain::{
    Application, BootstrapConfig, ConfigOrigin, IntelligenceEgressMode, ListenerConfig, Route,
    SsrfPolicy, TrustedProxy, Upstream, UpstreamHost, UpstreamScheme, validate_literal_target,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Declarative static proxy configuration loaded from `ossyra.toml` (`ConfigOrigin::StaticFile`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticProxyConfig {
    #[serde(default)]
    pub listeners: Vec<ListenerConfig>,
    #[serde(default)]
    pub trusted_proxies: Vec<TrustedProxy>,
    #[serde(default)]
    pub applications: Vec<Application>,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    /// Optional explicit declaration of `intelligence_egress`; changing it at runtime
    /// relative to `BootstrapConfig` is rejected as `RestartRequired` (Decision D-09).
    #[serde(default)]
    pub intelligence_egress: Option<IntelligenceEgressMode>,
}

/// Validated, conflict-free merged inventory ready for snapshot compilation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResolvedInventory {
    pub listeners: Vec<ListenerConfig>,
    pub trusted_proxies: Vec<TrustedProxy>,
    pub applications: Vec<Application>,
    pub routes: Vec<Route>,
    pub upstreams: Vec<Upstream>,
}

/// Errors returned by configuration loading, precedence resolution, and D-09 guards.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error(
        "configuration field '{field}' ({configured}) exceeds bootstrap hard ceiling ({ceiling}); never silently clamped"
    )]
    ExceedsBootstrapCeiling {
        field: &'static str,
        configured: String,
        ceiling: String,
    },
    #[error("static/dynamic configuration conflict on {kind} '{identifier}': {reason}")]
    StaticDynamicConflict {
        kind: &'static str,
        identifier: String,
        reason: &'static str,
    },
    #[error("invalid configuration origin for {kind} '{identifier}': {reason}")]
    InvalidOrigin {
        kind: &'static str,
        identifier: String,
        reason: &'static str,
    },
    #[error("upstream '{upstream_name}' failed SSRF validation: {detail}")]
    SsrfViolation {
        upstream_name: String,
        detail: String,
    },
    #[error("duplicate {kind} '{identifier}' within static configuration")]
    DuplicateEntity {
        kind: &'static str,
        identifier: String,
    },
    #[error("invalid listener '{listener_id}': {reason}")]
    InvalidListener {
        listener_id: String,
        reason: &'static str,
    },
    #[error("invalid upstream '{upstream_name}': {reason}")]
    InvalidUpstream {
        upstream_name: String,
        reason: &'static str,
    },
    #[error("changing '{field}' requires a full restart (bootstrap-only): {detail}")]
    RestartRequired { field: &'static str, detail: String },
    #[error(
        "external intelligence egress is blocked under bootstrap mode {mode:?} (Decision D-09)"
    )]
    IntelligenceEgressBlocked { mode: IntelligenceEgressMode },
}

/// Parses a [`BootstrapConfig`] from TOML (`#[serde(deny_unknown_fields)]`).
pub fn load_bootstrap_toml(raw: &str) -> Result<BootstrapConfig, ConfigError> {
    Ok(toml::from_str(raw)?)
}

/// Loads a [`BootstrapConfig`] from a TOML file on disk.
pub fn load_bootstrap_file(path: &Path) -> Result<BootstrapConfig, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    load_bootstrap_toml(&raw)
}

/// Parses a [`StaticProxyConfig`] from TOML (`#[serde(deny_unknown_fields)]`).
pub fn load_static_config_toml(raw: &str) -> Result<StaticProxyConfig, ConfigError> {
    Ok(toml::from_str(raw)?)
}

/// Loads a [`StaticProxyConfig`] from a TOML file on disk.
pub fn load_static_config_file(path: &Path) -> Result<StaticProxyConfig, ConfigError> {
    let raw = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.display().to_string(),
        source,
    })?;
    load_static_config_toml(&raw)
}

/// Enforces Decision D-09: runtime mutation of `intelligence.egress` is forbidden and requires restart.
pub fn validate_intelligence_egress_mutation(
    bootstrap: &BootstrapConfig,
    requested: IntelligenceEgressMode,
) -> Result<(), ConfigError> {
    if requested != bootstrap.intelligence_egress {
        return Err(ConfigError::RestartRequired {
            field: "intelligence.egress",
            detail: format!(
                "cannot change intelligence.egress from {:?} to {:?} at runtime",
                bootstrap.intelligence_egress, requested
            ),
        });
    }
    Ok(())
}

/// Enforces ADR-0002 §4 / ADR-0003 §2: listener bootstrap definitions (bind addresses, IDs,
/// names, protocols, and the set of listeners) are restart-only and cannot change on hot reload.
pub fn validate_listener_bootstrap_immutability(
    current: &[ListenerConfig],
    candidate: &[ListenerConfig],
) -> Result<(), ConfigError> {
    let current_map: BTreeMap<_, _> = current
        .iter()
        .map(|l| (l.bootstrap.id, &l.bootstrap))
        .collect();
    let candidate_map: BTreeMap<_, _> = candidate
        .iter()
        .map(|l| (l.bootstrap.id, &l.bootstrap))
        .collect();

    if current_map.len() != candidate_map.len() {
        return Err(ConfigError::RestartRequired {
            field: "listener.bootstrap",
            detail: format!(
                "cannot add or remove listeners on hot reload (current={}, candidate={})",
                current_map.len(),
                candidate_map.len()
            ),
        });
    }

    for (id, cur_boot) in &current_map {
        let Some(cand_boot) = candidate_map.get(id) else {
            return Err(ConfigError::RestartRequired {
                field: "listener.bootstrap",
                detail: format!("listener '{id}' was removed or replaced on hot reload"),
            });
        };
        if cur_boot != cand_boot {
            return Err(ConfigError::RestartRequired {
                field: "listener.bootstrap",
                detail: format!(
                    "listener '{id}' bootstrap fields (name/bind_addr/protocols) cannot change on hot reload"
                ),
            });
        }
    }

    Ok(())
}

/// Enforces Decision D-09: blocks any external intelligence egress unless `RemoteAllowed`.
pub fn check_external_intelligence_egress(bootstrap: &BootstrapConfig) -> Result<(), ConfigError> {
    match bootstrap.intelligence_egress {
        IntelligenceEgressMode::RemoteAllowed => Ok(()),
        mode @ (IntelligenceEgressMode::Disabled | IntelligenceEgressMode::LocalOnly) => {
            Err(ConfigError::IntelligenceEgressBlocked { mode })
        }
    }
}

/// Validates Bootstrap hard ceilings (rejecting, never clamping), SSRF rules, origin boundaries,
/// and StaticFile vs DynamicApi conflicts, returning a merged [`ResolvedInventory`].
pub fn validate_and_merge_config(
    bootstrap: &BootstrapConfig,
    static_cfg: &StaticProxyConfig,
    dynamic_applications: &[Application],
    dynamic_routes: &[Route],
    dynamic_upstreams: &[Upstream],
) -> Result<ResolvedInventory, ConfigError> {
    // 1. D-09 restart-only guard if static config attempts to change intelligence.egress.
    if let Some(requested_egress) = static_cfg.intelligence_egress {
        validate_intelligence_egress_mutation(bootstrap, requested_egress)?;
    }

    // 2. Enforce listener structural invariants & Bootstrap hard ceilings (REJECT, NEVER silently clamp).
    let mut seen_listener_ids = BTreeSet::new();
    let mut seen_bind_addrs = BTreeSet::new();
    let mut self_listeners = Vec::with_capacity(static_cfg.listeners.len());
    for listener in &static_cfg.listeners {
        if listener.bootstrap.id != listener.runtime.listener_id {
            return Err(ConfigError::InvalidListener {
                listener_id: listener.bootstrap.id.to_string(),
                reason: "listener.bootstrap.id must equal listener.runtime.listener_id",
            });
        }
        if !seen_listener_ids.insert(listener.bootstrap.id) {
            return Err(ConfigError::InvalidListener {
                listener_id: listener.bootstrap.id.to_string(),
                reason: "duplicate listener id",
            });
        }
        if !seen_bind_addrs.insert(listener.bootstrap.bind_addr) {
            return Err(ConfigError::InvalidListener {
                listener_id: listener.bootstrap.id.to_string(),
                reason: "duplicate listener bind_addr",
            });
        }
        if listener.runtime.limits.max_total_header_bytes
            > bootstrap.max_listener_header_bytes_ceiling
        {
            return Err(ConfigError::ExceedsBootstrapCeiling {
                field: "max_total_header_bytes",
                configured: listener.runtime.limits.max_total_header_bytes.to_string(),
                ceiling: bootstrap.max_listener_header_bytes_ceiling.to_string(),
            });
        }
        if listener.runtime.limits.max_single_header_bytes
            > bootstrap.max_listener_header_bytes_ceiling
        {
            return Err(ConfigError::ExceedsBootstrapCeiling {
                field: "max_single_header_bytes",
                configured: listener.runtime.limits.max_single_header_bytes.to_string(),
                ceiling: bootstrap.max_listener_header_bytes_ceiling.to_string(),
            });
        }
        if listener.runtime.limits.max_header_count > bootstrap.max_listener_header_count_ceiling {
            return Err(ConfigError::ExceedsBootstrapCeiling {
                field: "max_header_count",
                configured: listener.runtime.limits.max_header_count.to_string(),
                ceiling: bootstrap.max_listener_header_count_ceiling.to_string(),
            });
        }
        self_listeners.push(listener.bootstrap.bind_addr);
    }

    // 3. Validate origin boundaries & collect static identifiers for intra-static & cross-origin conflict detection.
    let mut static_app_ids = BTreeSet::new();
    let mut static_app_slugs = BTreeSet::new();
    for app in &static_cfg.applications {
        if !matches!(app.origin, ConfigOrigin::StaticFile { .. }) {
            return Err(ConfigError::InvalidOrigin {
                kind: "application",
                identifier: app.slug.clone(),
                reason: "static config applications must have ConfigOrigin::StaticFile",
            });
        }
        if !static_app_ids.insert(app.id) {
            return Err(ConfigError::DuplicateEntity {
                kind: "application",
                identifier: app.id.to_string(),
            });
        }
        if !static_app_slugs.insert(app.slug.clone()) {
            return Err(ConfigError::DuplicateEntity {
                kind: "application",
                identifier: app.slug.clone(),
            });
        }
    }

    let mut static_upstream_ids = BTreeSet::new();
    let mut static_upstream_names = BTreeSet::new();
    for up in &static_cfg.upstreams {
        if !matches!(up.origin, ConfigOrigin::StaticFile { .. }) {
            return Err(ConfigError::InvalidOrigin {
                kind: "upstream",
                identifier: up.name.clone(),
                reason: "static config upstreams must have ConfigOrigin::StaticFile",
            });
        }
        if !static_upstream_ids.insert(up.id) {
            return Err(ConfigError::DuplicateEntity {
                kind: "upstream",
                identifier: up.id.to_string(),
            });
        }
        if !static_upstream_names.insert(up.name.clone()) {
            return Err(ConfigError::DuplicateEntity {
                kind: "upstream",
                identifier: up.name.clone(),
            });
        }
        validate_upstream_against_bootstrap(bootstrap, up, &self_listeners)?;
    }

    let mut static_route_ids = BTreeSet::new();
    for route in &static_cfg.routes {
        if !matches!(route.origin, ConfigOrigin::StaticFile { .. }) {
            return Err(ConfigError::InvalidOrigin {
                kind: "route",
                identifier: route.id.to_string(),
                reason: "static config routes must have ConfigOrigin::StaticFile",
            });
        }
        if !static_route_ids.insert(route.id) {
            return Err(ConfigError::DuplicateEntity {
                kind: "route",
                identifier: route.id.to_string(),
            });
        }
    }

    // 4. Validate dynamic entities against origin, Bootstrap ceilings, SSRF, and static conflicts.
    for app in dynamic_applications {
        if !matches!(app.origin, ConfigOrigin::DynamicApi) {
            return Err(ConfigError::InvalidOrigin {
                kind: "application",
                identifier: app.slug.clone(),
                reason: "dynamic applications must have ConfigOrigin::DynamicApi",
            });
        }
        if static_app_ids.contains(&app.id) {
            return Err(ConfigError::StaticDynamicConflict {
                kind: "application",
                identifier: app.id.to_string(),
                reason: "dynamic application ID collides with static application",
            });
        }
        if static_app_slugs.contains(&app.slug) {
            return Err(ConfigError::StaticDynamicConflict {
                kind: "application",
                identifier: app.slug.clone(),
                reason: "dynamic application slug collides with static application",
            });
        }
    }

    for up in dynamic_upstreams {
        if !matches!(up.origin, ConfigOrigin::DynamicApi) {
            return Err(ConfigError::InvalidOrigin {
                kind: "upstream",
                identifier: up.name.clone(),
                reason: "dynamic upstreams must have ConfigOrigin::DynamicApi",
            });
        }
        if static_upstream_ids.contains(&up.id) {
            return Err(ConfigError::StaticDynamicConflict {
                kind: "upstream",
                identifier: up.id.to_string(),
                reason: "dynamic upstream ID collides with static upstream",
            });
        }
        if static_upstream_names.contains(&up.name) {
            return Err(ConfigError::StaticDynamicConflict {
                kind: "upstream",
                identifier: up.name.clone(),
                reason: "dynamic upstream name collides with static upstream",
            });
        }
        validate_upstream_against_bootstrap(bootstrap, up, &self_listeners)?;
    }

    for route in dynamic_routes {
        if !matches!(route.origin, ConfigOrigin::DynamicApi) {
            return Err(ConfigError::InvalidOrigin {
                kind: "route",
                identifier: route.id.to_string(),
                reason: "dynamic routes must have ConfigOrigin::DynamicApi",
            });
        }
        if static_route_ids.contains(&route.id) {
            return Err(ConfigError::StaticDynamicConflict {
                kind: "route",
                identifier: route.id.to_string(),
                reason: "dynamic route ID collides with static route",
            });
        }
    }

    // 5. Merge validated static + dynamic inventory.
    let mut applications =
        Vec::with_capacity(static_cfg.applications.len() + dynamic_applications.len());
    applications.extend(static_cfg.applications.iter().cloned());
    applications.extend(dynamic_applications.iter().cloned());

    let mut upstreams = Vec::with_capacity(static_cfg.upstreams.len() + dynamic_upstreams.len());
    upstreams.extend(static_cfg.upstreams.iter().cloned());
    upstreams.extend(dynamic_upstreams.iter().cloned());

    let mut routes = Vec::with_capacity(static_cfg.routes.len() + dynamic_routes.len());
    routes.extend(static_cfg.routes.iter().cloned());
    routes.extend(dynamic_routes.iter().cloned());

    Ok(ResolvedInventory {
        listeners: static_cfg.listeners.clone(),
        trusted_proxies: static_cfg.trusted_proxies.clone(),
        applications,
        routes,
        upstreams,
    })
}

fn validate_upstream_against_bootstrap(
    bootstrap: &BootstrapConfig,
    upstream: &Upstream,
    self_listeners: &[SocketAddr],
) -> Result<(), ConfigError> {
    if upstream.targets.is_empty() {
        return Err(ConfigError::InvalidUpstream {
            upstream_name: upstream.name.clone(),
            reason: "upstream must define at least one target",
        });
    }

    if upstream.allow_private_dns_targets && !bootstrap.allow_private_dns_targets_ceiling {
        return Err(ConfigError::ExceedsBootstrapCeiling {
            field: "allow_private_dns_targets",
            configured: "true".to_owned(),
            ceiling: "false".to_owned(),
        });
    }

    let ssrf_policy = SsrfPolicy {
        self_listeners: self_listeners.to_vec(),
        allow_private_dns_targets: upstream.allow_private_dns_targets,
        bootstrap_allowed_private_dns_cidrs: bootstrap.bootstrap_allowed_private_dns_cidrs.clone(),
        bootstrap_allowed_link_local_cidrs: bootstrap.bootstrap_allowed_link_local_cidrs.clone(),
        ..SsrfPolicy::default()
    };

    for target in &upstream.targets {
        if target.weight == 0 {
            return Err(ConfigError::InvalidUpstream {
                upstream_name: upstream.name.clone(),
                reason: "upstream target weight must be greater than zero",
            });
        }
        match &target.host {
            UpstreamHost::LiteralIp(ip) => {
                if target.scheme == UpstreamScheme::Https
                    && target
                        .tls_server_name
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .is_empty()
                {
                    return Err(ConfigError::InvalidUpstream {
                        upstream_name: upstream.name.clone(),
                        reason: "HTTPS literal-IP upstream target requires non-empty tls_server_name",
                    });
                }
                let addr = SocketAddr::new(*ip, target.port);
                validate_literal_target(addr, &upstream.origin, &ssrf_policy).map_err(|e| {
                    ConfigError::SsrfViolation {
                        upstream_name: upstream.name.clone(),
                        detail: e.to_string(),
                    }
                })?;
            }
            UpstreamHost::Hostname(raw_host) => {
                validate_upstream_hostname(&upstream.name, raw_host)?;
            }
        }
    }

    Ok(())
}

fn validate_upstream_hostname(upstream_name: &str, raw_host: &str) -> Result<(), ConfigError> {
    if raw_host.is_empty()
        || !raw_host.is_ascii()
        || raw_host.bytes().any(|b| b <= 0x20 || b == 0x7F)
    {
        return Err(ConfigError::InvalidUpstream {
            upstream_name: upstream_name.to_owned(),
            reason: "upstream hostname must be non-empty ASCII without whitespace or control characters",
        });
    }

    let unwrapped = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    if unwrapped.parse::<IpAddr>().is_ok() {
        return Err(ConfigError::InvalidUpstream {
            upstream_name: upstream_name.to_owned(),
            reason: "IP literal is forbidden inside UpstreamHost::Hostname; use UpstreamHost::LiteralIp",
        });
    }

    // Strip at most one optional trailing DNS root dot.
    let trimmed = raw_host.strip_suffix('.').unwrap_or(raw_host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(ConfigError::InvalidUpstream {
            upstream_name: upstream_name.to_owned(),
            reason: "upstream hostname must be 1..=253 ASCII bytes",
        });
    }

    let mut last_label = "";
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(ConfigError::InvalidUpstream {
                upstream_name: upstream_name.to_owned(),
                reason: "upstream hostname contains invalid RFC 1123 DNS label",
            });
        }
        // Reject POSIX inet_aton / hex-numeric labels such as 0x7f000001.
        if label.len() >= 3
            && (label.starts_with("0x") || label.starts_with("0X"))
            && label[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ConfigError::InvalidUpstream {
                upstream_name: upstream_name.to_owned(),
                reason: "hex-numeric IP label is forbidden inside UpstreamHost::Hostname",
            });
        }
        last_label = label;
    }

    // Reject all-numeric final label (blocks trailing-dot IPv4, decimal/octal/shortened inet_aton IPv4).
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::InvalidUpstream {
            upstream_name: upstream_name.to_owned(),
            reason: "numeric-only final label / obfuscated IP literal is forbidden inside UpstreamHost::Hostname",
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ossyra_domain::{
        ApplicationId, CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits,
        ForwardedHeaderPolicy, HealthCheckConfig, HostPattern, HttpMethod, ListenerBootstrapConfig,
        ListenerId, ListenerLimits, ListenerProtocols, ListenerRuntimePolicy, ListenerTimeouts,
        LoadBalancingStrategy, NormalizedPath, PathMatcher, Provenance, ResourceSensitivity,
        RetryPolicy, RouteId, Timestamp, UpstreamHost, UpstreamId, UpstreamResponseLimits,
        UpstreamScheme, UpstreamTarget, UpstreamTimeouts,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn sample_listener(max_total_header_bytes: usize, max_header_count: usize) -> ListenerConfig {
        let id = ListenerId::new();
        ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id,
                name: "public-http".to_owned(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080),
                protocols: ListenerProtocols::Http1Only,
            },
            runtime: ListenerRuntimePolicy {
                listener_id: id,
                tls: None,
                limits: ListenerLimits {
                    max_header_count,
                    max_single_header_bytes: 8 * 1024,
                    max_total_header_bytes,
                    h2_max_concurrent_streams: 128,
                },
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        }
    }

    fn sample_upstream(
        name: &str,
        origin: ConfigOrigin,
        allow_private_dns_targets: bool,
    ) -> Upstream {
        Upstream {
            id: UpstreamId::new(),
            name: name.to_owned(),
            targets: vec![UpstreamTarget {
                host: UpstreamHost::Hostname("backend.example.com".to_owned()),
                port: 8443,
                scheme: UpstreamScheme::Https,
                tls_server_name: Some("backend.example.com".to_owned()),
                weight: 1,
            }],
            allow_private_dns_targets,
            load_balancing: LoadBalancingStrategy::RoundRobin,
            health_check: HealthCheckConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            timeouts: UpstreamTimeouts::default(),
            response_limits: UpstreamResponseLimits::default(),
            pool_limits: ConnectionPoolLimits::default(),
            tls_client_config: None,
            origin,
            provenance: Provenance::Declared,
        }
    }

    fn sample_app(slug: &str, origin: ConfigOrigin) -> Application {
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        Application {
            id: ApplicationId::new(),
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            description: None,
            hosts: vec![HostPattern::parse("api.example.com").unwrap()],
            default_upstream_id: None,
            metadata: BTreeMap::new(),
            origin,
            provenance: Provenance::Declared,
            created_at: now,
            updated_at: now,
        }
    }

    fn sample_route(app_id: ApplicationId, upstream_id: UpstreamId, origin: ConfigOrigin) -> Route {
        Route {
            id: RouteId::new(),
            application_id: app_id,
            name: "r1".to_owned(),
            hosts: vec![HostPattern::parse("api.example.com").unwrap()],
            path_matcher: PathMatcher::Prefix(NormalizedPath::parse("/v1").unwrap()),
            methods: BTreeSet::from([HttpMethod::Get]),
            upstream_id,
            path_rewrite: None,
            allow_encoded_slashes: false,
            header_policy: Default::default(),
            timeouts: None,
            retry_policy: RetryPolicy::default(),
            sensitivity: ResourceSensitivity::Standard,
            origin,
            provenance: Provenance::Declared,
            enabled: true,
        }
    }

    #[test]
    fn bootstrap_defaults_disable_intelligence_egress_and_reject_unknown_fields() {
        let minimal = r#"
            intelligence_egress = "disabled"
            max_listener_header_bytes_ceiling = 32768
            max_listener_header_count_ceiling = 64
            allow_private_dns_targets_ceiling = false
            bootstrap_allowed_private_dns_cidrs = []
            bootstrap_allowed_link_local_cidrs = []
        "#;
        let cfg = load_bootstrap_toml(minimal).expect("valid bootstrap toml");
        assert_eq!(cfg.intelligence_egress, IntelligenceEgressMode::Disabled);

        let with_unknown = format!("{minimal}\nextra_unknown = true\n");
        assert!(matches!(
            load_bootstrap_toml(&with_unknown),
            Err(ConfigError::TomlParse(_))
        ));

        assert!(matches!(
            load_static_config_toml("unknown_static_field = 123\n"),
            Err(ConfigError::TomlParse(_))
        ));
    }

    #[test]
    fn bootstrap_ceiling_rejection_never_silently_clamps() {
        let bootstrap = BootstrapConfig::default();
        // Exceeds max_listener_header_bytes_ceiling (32 KiB)
        let static_over_bytes = StaticProxyConfig {
            listeners: vec![sample_listener(64 * 1024, 32)],
            ..Default::default()
        };
        let err =
            validate_and_merge_config(&bootstrap, &static_over_bytes, &[], &[], &[]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::ExceedsBootstrapCeiling {
                field: "max_total_header_bytes",
                ..
            }
        ));

        // Exceeds max_listener_header_count_ceiling (64)
        let static_over_count = StaticProxyConfig {
            listeners: vec![sample_listener(16 * 1024, 128)],
            ..Default::default()
        };
        let err =
            validate_and_merge_config(&bootstrap, &static_over_count, &[], &[], &[]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::ExceedsBootstrapCeiling {
                field: "max_header_count",
                ..
            }
        ));

        // Upstream sets allow_private_dns_targets = true when bootstrap ceiling is false
        let dyn_up = sample_upstream("priv", ConfigOrigin::DynamicApi, true);
        let err = validate_and_merge_config(
            &bootstrap,
            &StaticProxyConfig::default(),
            &[],
            &[],
            &[dyn_up],
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::ExceedsBootstrapCeiling {
                field: "allow_private_dns_targets",
                ..
            }
        ));
    }

    #[test]
    fn static_and_dynamic_conflicts_are_explicitly_rejected() {
        let bootstrap = BootstrapConfig::default();
        let static_origin = ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        };

        let static_app = sample_app("payments", static_origin.clone());
        let dyn_app_same_slug = sample_app("payments", ConfigOrigin::DynamicApi);
        let static_cfg = StaticProxyConfig {
            applications: vec![static_app.clone()],
            ..Default::default()
        };

        let err =
            validate_and_merge_config(&bootstrap, &static_cfg, &[dyn_app_same_slug], &[], &[])
                .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::StaticDynamicConflict {
                kind: "application",
                ..
            }
        ));

        // Same route ID across static and dynamic
        let up = sample_upstream("backend", static_origin.clone(), false);
        let static_route = sample_route(static_app.id, up.id, static_origin);
        let mut dyn_route = static_route.clone();
        dyn_route.origin = ConfigOrigin::DynamicApi;
        let static_cfg = StaticProxyConfig {
            applications: vec![static_app],
            upstreams: vec![up],
            routes: vec![static_route],
            ..Default::default()
        };
        let err =
            validate_and_merge_config(&bootstrap, &static_cfg, &[], &[dyn_route], &[]).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::StaticDynamicConflict { kind: "route", .. }
        ));
    }

    #[test]
    fn d09_intelligence_egress_blocks_external_unless_remote_allowed_and_rejects_runtime_mutation()
    {
        let disabled = BootstrapConfig::default();
        assert!(matches!(
            check_external_intelligence_egress(&disabled),
            Err(ConfigError::IntelligenceEgressBlocked {
                mode: IntelligenceEgressMode::Disabled
            })
        ));
        assert!(matches!(
            validate_intelligence_egress_mutation(&disabled, IntelligenceEgressMode::RemoteAllowed),
            Err(ConfigError::RestartRequired {
                field: "intelligence.egress",
                ..
            })
        ));
        assert!(
            validate_intelligence_egress_mutation(&disabled, IntelligenceEgressMode::Disabled)
                .is_ok()
        );

        let local_only = BootstrapConfig {
            intelligence_egress: IntelligenceEgressMode::LocalOnly,
            ..Default::default()
        };
        assert!(matches!(
            check_external_intelligence_egress(&local_only),
            Err(ConfigError::IntelligenceEgressBlocked {
                mode: IntelligenceEgressMode::LocalOnly
            })
        ));

        let remote = BootstrapConfig {
            intelligence_egress: IntelligenceEgressMode::RemoteAllowed,
            ..Default::default()
        };
        assert!(check_external_intelligence_egress(&remote).is_ok());
    }

    #[test]
    fn listener_bootstrap_immutability_and_structural_validation() {
        let bootstrap = BootstrapConfig::default();

        // Mismatched bootstrap.id vs runtime.listener_id
        let mut mismatched = sample_listener(16 * 1024, 32);
        mismatched.runtime.listener_id = ListenerId::new();
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    listeners: vec![mismatched],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::InvalidListener { .. })
        ));

        // Duplicate listener bind_addr
        let l1 = sample_listener(16 * 1024, 32);
        let l2 = sample_listener(16 * 1024, 32); // same 127.0.0.1:8080
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    listeners: vec![l1.clone(), l2],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::InvalidListener { .. })
        ));

        // Hot reload: adding/removing/changing bootstrap fields -> RestartRequired
        assert!(matches!(
            validate_listener_bootstrap_immutability(&[], std::slice::from_ref(&l1)),
            Err(ConfigError::RestartRequired {
                field: "listener.bootstrap",
                ..
            })
        ));
        let mut changed_port = l1.clone();
        changed_port.bootstrap.bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090);
        assert!(matches!(
            validate_listener_bootstrap_immutability(std::slice::from_ref(&l1), &[changed_port]),
            Err(ConfigError::RestartRequired {
                field: "listener.bootstrap",
                ..
            })
        ));
        // Changing only runtime limits is allowed on hot reload
        let mut runtime_only = l1.clone();
        runtime_only.runtime.limits.max_header_count = 16;
        assert!(validate_listener_bootstrap_immutability(&[l1], &[runtime_only]).is_ok());
    }

    #[test]
    fn intra_static_duplicates_and_invalid_upstream_targets_are_rejected() {
        let bootstrap = BootstrapConfig::default();
        let static_origin = ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        };

        // Duplicate static application slug
        let a1 = sample_app("dup-slug", static_origin.clone());
        let a2 = sample_app("dup-slug", static_origin.clone());
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    applications: vec![a1, a2],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::DuplicateEntity {
                kind: "application",
                ..
            })
        ));

        // Duplicate static upstream name
        let u1 = sample_upstream("dup-up", static_origin.clone(), false);
        let u2 = sample_upstream("dup-up", static_origin.clone(), false);
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    upstreams: vec![u1, u2],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::DuplicateEntity {
                kind: "upstream",
                ..
            })
        ));

        // Empty targets
        let mut empty_targets = sample_upstream("empty", static_origin.clone(), false);
        empty_targets.targets.clear();
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    upstreams: vec![empty_targets],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::InvalidUpstream { .. })
        ));

        // Zero weight
        let mut zero_weight = sample_upstream("zero-w", static_origin.clone(), false);
        zero_weight.targets[0].weight = 0;
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    upstreams: vec![zero_weight],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::InvalidUpstream { .. })
        ));

        // HTTPS literal-IP target missing tls_server_name
        let mut https_ip_no_sni = sample_upstream("no-sni", static_origin, false);
        https_ip_no_sni.targets[0] = UpstreamTarget {
            host: UpstreamHost::LiteralIp(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            port: 8443,
            scheme: UpstreamScheme::Https,
            tls_server_name: None,
            weight: 1,
        };
        assert!(matches!(
            validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig {
                    upstreams: vec![https_ip_no_sni],
                    ..Default::default()
                },
                &[],
                &[],
                &[]
            ),
            Err(ConfigError::InvalidUpstream { .. })
        ));
    }

    #[test]
    fn eager_ssrf_rejects_empty_whitespace_control_and_ip_literals_in_hostname() {
        let bootstrap = BootstrapConfig::default();
        let origin = ConfigOrigin::DynamicApi;

        let long_label = format!("{}.example.com", "a".repeat(64));
        let long_host = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        for bad_host in [
            "",
            "   ",
            ".",
            "..",
            "bad host.example.com",
            "bad\r\nhost.example.com",
            "169.254.169.254",
            "169.254.169.254.",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "2852039166",
            "2130706433",
            "0x7f000001",
            "0x7f.0.0.1",
            "::1",
            "[::ffff:127.0.0.1]",
            "[::1]",
            "api.example.com?q=1",
            "api.example.com#frag",
            "api.example.com%20",
            "*.example.com",
            "a..b.example.com",
            "-leading.example.com",
            "trailing-.example.com",
            long_label.as_str(),
            long_host.as_str(),
        ] {
            let mut up = sample_upstream("bad-host-up", origin.clone(), false);
            up.targets[0].host = UpstreamHost::Hostname(bad_host.to_owned());
            let res = validate_and_merge_config(
                &bootstrap,
                &StaticProxyConfig::default(),
                &[],
                &[],
                &[up],
            );
            assert!(
                res.is_err(),
                "UpstreamHost::Hostname('{bad_host}') must be rejected eagerly at registration"
            );
        }

        // Valid RFC 1123 hostnames (including single optional trailing dot) must pass.
        for good_host in ["backend.example.com", "backend-1.internal.test."] {
            let mut up = sample_upstream("good-host-up", origin.clone(), false);
            up.targets[0].host = UpstreamHost::Hostname(good_host.to_owned());
            assert!(
                validate_and_merge_config(
                    &bootstrap,
                    &StaticProxyConfig::default(),
                    &[],
                    &[],
                    &[up],
                )
                .is_ok(),
                "valid hostname '{good_host}' should pass"
            );
        }
    }
}
