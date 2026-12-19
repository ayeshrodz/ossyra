//! Passive traffic drift detection against imported OpenAPI specs or declared routes.
//!
//! All drift findings are strictly advisory (`Provenance::Observed`) and may be converted into
//! `SecurityEvent` (`ProtocolAnomaly`) notifications — they NEVER auto-enforce or mutate routes.

use std::collections::BTreeSet;

use ossyra_domain::{
    ApplicationId, HttpMethod, NormalizedPath, PathMatcher, Provenance, Route, RouteId,
    SecurityEventCategory, SecurityEventId, Severity, Sha256Digest, Timestamp,
};
use ossyra_telemetry::SecurityEvent;
use serde::{Deserialize, Serialize};

use crate::openapi::ImportedApiSpec;

/// Observed HTTP request endpoint summary fed into [`DriftDetector`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObservedEndpoint {
    pub method: HttpMethod,
    pub path: NormalizedPath,
    pub application_id: Option<ApplicationId>,
    pub route_id: Option<RouteId>,
    pub observed_at: Timestamp,
}

/// Classification of an advisory passive traffic drift finding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DriftKind {
    /// Observed path matches no declared or imported template.
    UndocumentedPath,
    /// Observed path matches a template, but the HTTP method is undeclared.
    UndocumentedMethod {
        matched_template: String,
        allowed_methods: BTreeSet<HttpMethod>,
    },
    /// Observed request accessed an operation marked `deprecated: true`.
    DeprecatedOperationAccessed {
        matched_template: String,
        operation_id: Option<String>,
    },
}

/// Single advisory passive drift finding (`Provenance::Observed`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DriftFinding {
    pub kind: DriftKind,
    pub method: HttpMethod,
    pub path: NormalizedPath,
    pub provenance: Provenance,
    pub application_id: Option<ApplicationId>,
    pub route_id: Option<RouteId>,
    pub observed_at: Timestamp,
}

impl DriftFinding {
    /// Converts this advisory finding into a [`SecurityEvent`] (`ProtocolAnomaly`) notification.
    #[must_use]
    pub fn to_security_event(&self, snapshot_generation: u64) -> SecurityEvent {
        let (severity, reason) = match &self.kind {
            DriftKind::UndocumentedPath => (
                Severity::Medium,
                format!("undocumented path observed: {} {}", self.method, self.path),
            ),
            DriftKind::UndocumentedMethod {
                matched_template, ..
            } => (
                Severity::Medium,
                format!(
                    "undocumented method {} for template {}",
                    self.method, matched_template
                ),
            ),
            DriftKind::DeprecatedOperationAccessed {
                matched_template,
                operation_id,
            } => (
                Severity::Low,
                format!(
                    "deprecated operation accessed: {} {} (operation_id={})",
                    self.method,
                    matched_template,
                    operation_id.as_deref().unwrap_or("none")
                ),
            ),
        };

        SecurityEvent {
            id: SecurityEventId::new(),
            timestamp: self.observed_at,
            category: SecurityEventCategory::ProtocolAnomaly,
            severity,
            provenance: self.provenance,
            listener_id: None,
            application_id: self.application_id,
            route_id: self.route_id,
            policy_id: None,
            policy_version_id: None,
            action: "advisory_drift".to_owned(),
            reason,
            path: Some(self.path.as_str().to_owned()),
            snapshot_generation,
        }
    }
}

/// Advisory drift analysis summary returned by [`DriftDetector`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DriftReport {
    pub spec_digest: Option<Sha256Digest>,
    pub total_observed: usize,
    pub matched_documented: usize,
    pub findings: Vec<DriftFinding>,
}

impl DriftReport {
    /// Converts all advisory drift findings into `ProtocolAnomaly` [`SecurityEvent`] notifications.
    #[must_use]
    pub fn to_security_events(&self, snapshot_generation: u64) -> Vec<SecurityEvent> {
        self.findings
            .iter()
            .map(|f| f.to_security_event(snapshot_generation))
            .collect()
    }
}

/// Passive, regex-free traffic drift detector.
pub struct DriftDetector;

impl DriftDetector {
    /// Compares observed endpoints against an imported OpenAPI 3.x specification.
    #[must_use]
    pub fn analyze(spec: &ImportedApiSpec, observed: &[ObservedEndpoint]) -> DriftReport {
        let mut matched_documented = 0usize;
        let mut findings = Vec::new();

        for obs in observed {
            let matching_ops: Vec<_> = spec
                .operations
                .iter()
                .filter(|op| op.path.matches(&obs.path))
                .collect();

            if matching_ops.is_empty() {
                findings.push(DriftFinding {
                    kind: DriftKind::UndocumentedPath,
                    method: obs.method.clone(),
                    path: obs.path.clone(),
                    provenance: Provenance::Observed,
                    application_id: obs.application_id,
                    route_id: obs.route_id,
                    observed_at: obs.observed_at,
                });
                continue;
            }

            // Pick the highest-specificity matching template (static > more literal segments).
            let best_specificity = matching_ops
                .iter()
                .map(|op| (op.path.is_static(), op.path.literal_segment_count()))
                .max()
                .unwrap_or((false, 0));

            let best_ops: Vec<_> = matching_ops
                .into_iter()
                .filter(|op| {
                    (op.path.is_static(), op.path.literal_segment_count()) == best_specificity
                })
                .collect();

            if let Some(matched_op) = best_ops.iter().find(|op| op.method == obs.method) {
                if matched_op.deprecated {
                    findings.push(DriftFinding {
                        kind: DriftKind::DeprecatedOperationAccessed {
                            matched_template: matched_op.path.as_str().to_owned(),
                            operation_id: matched_op.operation_id.clone(),
                        },
                        method: obs.method.clone(),
                        path: obs.path.clone(),
                        provenance: Provenance::Observed,
                        application_id: obs.application_id,
                        route_id: obs.route_id,
                        observed_at: obs.observed_at,
                    });
                } else {
                    matched_documented += 1;
                }
            } else {
                let matched_template = best_ops[0].path.as_str().to_owned();
                let allowed_methods: BTreeSet<HttpMethod> = best_ops
                    .iter()
                    .filter(|op| op.path.as_str() == matched_template)
                    .map(|op| op.method.clone())
                    .collect();
                findings.push(DriftFinding {
                    kind: DriftKind::UndocumentedMethod {
                        matched_template,
                        allowed_methods,
                    },
                    method: obs.method.clone(),
                    path: obs.path.clone(),
                    provenance: Provenance::Observed,
                    application_id: obs.application_id,
                    route_id: obs.route_id,
                    observed_at: obs.observed_at,
                });
            }
        }

        DriftReport {
            spec_digest: Some(spec.spec_digest),
            total_observed: observed.len(),
            matched_documented,
            findings,
        }
    }

    /// Compares observed endpoints against declared [`Route`] inventory.
    #[must_use]
    pub fn analyze_routes(routes: &[Route], observed: &[ObservedEndpoint]) -> DriftReport {
        let mut matched_documented = 0usize;
        let mut findings = Vec::new();

        for obs in observed {
            let matching_routes: Vec<_> = routes
                .iter()
                .filter(|r| r.enabled && route_matches_path(&r.path_matcher, obs.path.as_str()))
                .collect();

            if matching_routes.is_empty() {
                findings.push(DriftFinding {
                    kind: DriftKind::UndocumentedPath,
                    method: obs.method.clone(),
                    path: obs.path.clone(),
                    provenance: Provenance::Observed,
                    application_id: obs.application_id,
                    route_id: obs.route_id,
                    observed_at: obs.observed_at,
                });
                continue;
            }

            if matching_routes
                .iter()
                .any(|r| r.methods.contains(&obs.method))
            {
                matched_documented += 1;
            } else {
                let mut allowed_methods = BTreeSet::new();
                for r in &matching_routes {
                    allowed_methods.extend(r.methods.iter().cloned());
                }
                let matched_template = match &matching_routes[0].path_matcher {
                    PathMatcher::Exact(p) | PathMatcher::Prefix(p) => p.as_str().to_owned(),
                };
                findings.push(DriftFinding {
                    kind: DriftKind::UndocumentedMethod {
                        matched_template,
                        allowed_methods,
                    },
                    method: obs.method.clone(),
                    path: obs.path.clone(),
                    provenance: Provenance::Observed,
                    application_id: obs.application_id,
                    route_id: obs.route_id,
                    observed_at: obs.observed_at,
                });
            }
        }

        DriftReport {
            spec_digest: None,
            total_observed: observed.len(),
            matched_documented,
            findings,
        }
    }
}

fn route_matches_path(matcher: &PathMatcher, path: &str) -> bool {
    match matcher {
        PathMatcher::Exact(exact) => path == exact.as_str(),
        PathMatcher::Prefix(prefix) => {
            let p = prefix.as_str();
            if p == "/" {
                return path.starts_with('/');
            }
            let trimmed = p.trim_end_matches('/');
            if !path.starts_with(trimmed) {
                return false;
            }
            let rest = &path[trimmed.len()..];
            rest.is_empty() || rest.starts_with('/')
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openapi::parse_openapi_json;

    fn sample_spec() -> ImportedApiSpec {
        let raw = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Orders API", "version": "1.0.0" },
            "paths": {
                "/v1/users/{id}/profile": {
                    "get": { "operationId": "getProfile" }
                },
                "/v1/legacy": {
                    "post": { "operationId": "legacyPost", "deprecated": true }
                }
            }
        }"#;
        parse_openapi_json(raw.as_bytes()).expect("valid spec")
    }

    fn obs(method: HttpMethod, path: &str) -> ObservedEndpoint {
        ObservedEndpoint {
            method,
            path: NormalizedPath::parse(path).unwrap(),
            application_id: None,
            route_id: None,
            observed_at: Timestamp::from_epoch_millis(1_700_000_000_000),
        }
    }

    #[test]
    fn detects_undocumented_path_method_deprecated_and_matches_template_params() {
        let spec = sample_spec();
        let observed = vec![
            obs(HttpMethod::Get, "/v1/users/42/profile"),
            obs(HttpMethod::Delete, "/v1/users/42/profile"),
            obs(HttpMethod::Get, "/v1/shadow/admin"),
            obs(HttpMethod::Post, "/v1/legacy"),
        ];

        let report = DriftDetector::analyze(&spec, &observed);
        assert_eq!(report.spec_digest, Some(spec.spec_digest));
        assert_eq!(report.total_observed, 4);
        assert_eq!(report.matched_documented, 1);
        assert_eq!(report.findings.len(), 3);

        assert!(matches!(
            &report.findings[0].kind,
            DriftKind::UndocumentedMethod {
                matched_template,
                allowed_methods,
            } if matched_template == "/v1/users/{id}/profile"
                && allowed_methods.contains(&HttpMethod::Get)
        ));
        assert_eq!(report.findings[0].provenance, Provenance::Observed);

        assert_eq!(report.findings[1].kind, DriftKind::UndocumentedPath);
        assert_eq!(report.findings[1].path.as_str(), "/v1/shadow/admin");

        assert!(matches!(
            &report.findings[2].kind,
            DriftKind::DeprecatedOperationAccessed {
                matched_template,
                operation_id,
            } if matched_template == "/v1/legacy" && operation_id.as_deref() == Some("legacyPost")
        ));

        let events = report.to_security_events(5);
        assert_eq!(events.len(), 3);
        assert!(
            events
                .iter()
                .all(|e| e.category == SecurityEventCategory::ProtocolAnomaly
                    && e.provenance == Provenance::Observed
                    && e.snapshot_generation == 5)
        );
    }

    #[test]
    fn analyze_routes_detects_undocumented_path_and_method() {
        use ossyra_domain::{
            ConfigOrigin, HostPattern, ResourceSensitivity, RetryPolicy, UpstreamId,
        };

        let route = Route {
            id: RouteId::new(),
            application_id: ApplicationId::new(),
            name: "items".to_owned(),
            hosts: vec![HostPattern::parse("api.ossyra.test").unwrap()],
            path_matcher: PathMatcher::Prefix(NormalizedPath::parse("/v1/items").unwrap()),
            methods: BTreeSet::from([HttpMethod::Get]),
            upstream_id: UpstreamId::new(),
            path_rewrite: None,
            allow_encoded_slashes: false,
            header_policy: Default::default(),
            timeouts: None,
            retry_policy: RetryPolicy::default(),
            sensitivity: ResourceSensitivity::Standard,
            origin: ConfigOrigin::DynamicApi,
            provenance: Provenance::Declared,
            enabled: true,
        };

        let observed = vec![
            obs(HttpMethod::Get, "/v1/items/123"),
            obs(HttpMethod::Post, "/v1/items/123"),
            obs(HttpMethod::Get, "/v1/other"),
        ];

        let report = DriftDetector::analyze_routes(&[route], &observed);
        assert_eq!(report.total_observed, 3);
        assert_eq!(report.matched_documented, 1);
        assert_eq!(report.findings.len(), 2);
        assert!(matches!(
            report.findings[0].kind,
            DriftKind::UndocumentedMethod { .. }
        ));
        assert_eq!(report.findings[1].kind, DriftKind::UndocumentedPath);
    }
}
