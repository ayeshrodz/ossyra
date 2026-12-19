//! Deterministic hot-path request & security-policy evaluator (ADR-0003 §2.1).

use ossyra_domain::{
    AdvisoryAction, ApplicationId, HardEnforcementActionSpec, HttpMethod, MAX_BODY_INSPECT_BYTES,
    NormalizedPath, PathError, PathMatcher, PolicyCondition, PolicyScope, PolicyVersionId,
    RateLimitKey, RateLimitOverflowPolicy, RouteId, SecurityPolicyId, Timestamp, UpstreamId,
};

use crate::inspection::{
    BodyInspectionAction, BodyInspectionPolicy, CompiledInspectionRule,
    inspect_request_metadata_raw,
};
use crate::lifecycle::{host_matches_pattern, path_matches_prefix};
use crate::provenance::CompiledAction;
use crate::router::{CompiledRouteMatch, RouteLookupResult};
use crate::snapshot::{CompiledPolicy, CompiledRuntimeSnapshot};

/// Hot-path request metadata supplied to [`evaluate`].
#[derive(Clone, Debug)]
pub struct EvaluationRequest<'a> {
    pub host: &'a str,
    pub path: &'a NormalizedPath,
    pub query: Option<&'a str>,
    pub method: &'a HttpMethod,
    pub headers: &'a [(&'a str, &'a str)],
    pub now: Timestamp,
}

/// Rate-limit rule collected for enforcement on the request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedRateLimit {
    pub policy_id: SecurityPolicyId,
    pub version_id: PolicyVersionId,
    pub scope: PolicyScope,
    pub limit: u32,
    pub window_secs: u32,
    pub burst: u32,
    pub key: RateLimitKey,
    pub max_tracked_keys: u32,
    pub overflow_policy: RateLimitOverflowPolicy,
}

/// Advisory action collected for telemetry/shadow evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedAdvisory {
    pub policy_id: SecurityPolicyId,
    pub version_id: PolicyVersionId,
    pub scope: PolicyScope,
    pub action: AdvisoryAction,
}

/// Deterministic decision returned by [`evaluate`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvaluationDecision {
    Deny {
        status_code: u16,
        reason_code: String,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        pinned_emergency: bool,
        rate_limits: Vec<AppliedRateLimit>,
        advisories: Vec<AppliedAdvisory>,
    },
    TemporaryRestriction {
        duration_secs: u64,
        reason_code: String,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        pinned_emergency: bool,
        rate_limits: Vec<AppliedRateLimit>,
        advisories: Vec<AppliedAdvisory>,
    },
    NotFound {
        rate_limits: Vec<AppliedRateLimit>,
        advisories: Vec<AppliedAdvisory>,
    },
    MethodNotAllowed {
        allowed_methods: Vec<HttpMethod>,
        rate_limits: Vec<AppliedRateLimit>,
        advisories: Vec<AppliedAdvisory>,
    },
    InvalidRewrittenPath {
        route_id: RouteId,
        error: PathError,
        advisories: Vec<AppliedAdvisory>,
    },
    Forward {
        route_id: RouteId,
        application_id: ApplicationId,
        upstream_id: UpstreamId,
        rewritten_path: NormalizedPath,
        rate_limits: Vec<AppliedRateLimit>,
        advisories: Vec<AppliedAdvisory>,
        body_inspection_rules: Vec<BodyInspectionPolicy>,
        max_body_inspect_bytes: usize,
    },
}

/// Executes the deterministic ADR-0003 §2.1 Stages 2–6 evaluation pipeline.
#[must_use]
pub fn evaluate(
    snapshot: &CompiledRuntimeSnapshot,
    req: &EvaluationRequest<'_>,
) -> EvaluationDecision {
    let host_lower = req.host.to_ascii_lowercase();
    let mut advisories = Vec::new();
    let mut rate_limits = Vec::new();
    let mut body_inspection_rules = Vec::new();

    // Stage 2: Global Pre-Routing Gate.
    collect_advisories(
        &snapshot.global_advisories,
        &host_lower,
        req,
        &mut advisories,
        &mut body_inspection_rules,
    );

    for policy in &snapshot.global_pinned_emergency {
        if policy_has_body_inspection(policy) {
            if policy_non_body_conditions_match(policy, &host_lower, req) {
                push_deferred_body_policy(policy, &mut body_inspection_rules);
            }
            continue;
        }
        if !policy_matches(policy, &host_lower, req) {
            continue;
        }
        if let CompiledAction::Enforced(enforced) = &policy.action {
            match enforced.action() {
                HardEnforcementActionSpec::Deny {
                    status_code,
                    reason_code,
                    pinned_emergency: true,
                } => {
                    return EvaluationDecision::Deny {
                        status_code: *status_code,
                        reason_code: reason_code.clone(),
                        policy_id: policy.policy_id,
                        version_id: policy.version_id,
                        pinned_emergency: true,
                        rate_limits: Vec::new(),
                        advisories,
                    };
                }
                HardEnforcementActionSpec::TemporaryRestriction {
                    duration_secs,
                    reason_code,
                    pinned_emergency: true,
                } => {
                    return EvaluationDecision::TemporaryRestriction {
                        duration_secs: *duration_secs,
                        reason_code: reason_code.clone(),
                        policy_id: policy.policy_id,
                        version_id: policy.version_id,
                        pinned_emergency: true,
                        rate_limits: Vec::new(),
                        advisories,
                    };
                }
                _ => {}
            }
        }
    }

    collect_rate_limits(
        &snapshot.global_rate_limits,
        &host_lower,
        req,
        &mut rate_limits,
    );

    // Stage 3: Deterministic Route Matching (Strict Virtual-Host Isolation).
    let matched_route = match snapshot
        .router
        .match_request(req.host, req.path, req.method)
    {
        RouteLookupResult::NotFound => {
            return EvaluationDecision::NotFound {
                rate_limits,
                advisories,
            };
        }
        RouteLookupResult::MethodNotAllowed { allowed_methods } => {
            return EvaluationDecision::MethodNotAllowed {
                allowed_methods,
                rate_limits,
                advisories,
            };
        }
        RouteLookupResult::Matched(m) => *m,
    };

    // Stage 4: Post-Routing Security Policies (Route -> Application -> non-pinned Global).
    let route_bucket = snapshot.route_policies.get(&matched_route.route_id);
    let app_bucket = snapshot.app_policies.get(&matched_route.application_id);

    if let Some(bucket) = app_bucket {
        collect_advisories(
            &bucket.advisories,
            &host_lower,
            req,
            &mut advisories,
            &mut body_inspection_rules,
        );
    }
    if let Some(bucket) = route_bucket {
        collect_advisories(
            &bucket.advisories,
            &host_lower,
            req,
            &mut advisories,
            &mut body_inspection_rules,
        );
    }

    // Evaluate terminal access decisions most-specific scope first (first-match-wins).
    // Policies containing `BoundedBodyPrefix` rules whose non-body conditions match are
    // deferred into `body_inspection_rules` in exact scope + priority order.
    let winning_terminal = route_bucket
        .and_then(|b| {
            find_first_matching_or_defer(&b.terminal, &host_lower, req, &mut body_inspection_rules)
        })
        .or_else(|| {
            app_bucket.and_then(|b| {
                find_first_matching_or_defer(
                    &b.terminal,
                    &host_lower,
                    req,
                    &mut body_inspection_rules,
                )
            })
        })
        .or_else(|| {
            find_first_matching_or_defer(
                &snapshot.global_terminal_policies,
                &host_lower,
                req,
                &mut body_inspection_rules,
            )
        });

    let mut target_upstream_id = matched_route.upstream_id;

    if let Some(policy) = winning_terminal
        && let CompiledAction::Enforced(enforced) = &policy.action
    {
        match enforced.action() {
            HardEnforcementActionSpec::Deny {
                status_code,
                reason_code,
                pinned_emergency,
            } => {
                // Terminate WITHOUT charging Application/Route RateLimit buckets.
                return EvaluationDecision::Deny {
                    status_code: *status_code,
                    reason_code: reason_code.clone(),
                    policy_id: policy.policy_id,
                    version_id: policy.version_id,
                    pinned_emergency: *pinned_emergency,
                    rate_limits,
                    advisories,
                };
            }
            HardEnforcementActionSpec::TemporaryRestriction {
                duration_secs,
                reason_code,
                pinned_emergency,
            } => {
                // Terminate WITHOUT charging Application/Route RateLimit buckets.
                return EvaluationDecision::TemporaryRestriction {
                    duration_secs: *duration_secs,
                    reason_code: reason_code.clone(),
                    policy_id: policy.policy_id,
                    version_id: policy.version_id,
                    pinned_emergency: *pinned_emergency,
                    rate_limits,
                    advisories,
                };
            }
            HardEnforcementActionSpec::RerouteToPool {
                target_upstream_id: rerouted,
            } => {
                target_upstream_id = *rerouted;
            }
            HardEnforcementActionSpec::Allow | HardEnforcementActionSpec::RateLimit { .. } => {}
        }
    }

    // Non-bypassable RateLimit collection across Application and Route tiers (Allow NEVER skips!).
    if let Some(bucket) = app_bucket {
        collect_rate_limits(&bucket.rate_limits, &host_lower, req, &mut rate_limits);
    }
    if let Some(bucket) = route_bucket {
        collect_rate_limits(&bucket.rate_limits, &host_lower, req, &mut rate_limits);
    }

    // Stage 5: Validated Path Rewrite.
    let rewritten_path = match apply_path_rewrite(&matched_route, req.path) {
        Ok(p) => p,
        Err(error) => {
            return EvaluationDecision::InvalidRewrittenPath {
                route_id: matched_route.route_id,
                error,
                advisories,
            };
        }
    };

    // Stage 6: Allowlisted UpstreamId Selection.
    let max_body_inspect_bytes = body_inspection_rules
        .iter()
        .flat_map(|p| p.body_rules.iter())
        .filter_map(CompiledInspectionRule::body_inspect_bytes)
        .max()
        .unwrap_or(0)
        .min(MAX_BODY_INSPECT_BYTES);

    EvaluationDecision::Forward {
        route_id: matched_route.route_id,
        application_id: matched_route.application_id,
        upstream_id: target_upstream_id,
        rewritten_path,
        rate_limits,
        advisories,
        body_inspection_rules,
        max_body_inspect_bytes,
    }
}

fn apply_path_rewrite(
    matched: &CompiledRouteMatch,
    request_path: &NormalizedPath,
) -> Result<NormalizedPath, PathError> {
    let Some(rewrite) = &matched.path_rewrite else {
        return if matched.allow_encoded_slashes {
            Ok(request_path.clone())
        } else {
            NormalizedPath::parse(request_path.as_str())
        };
    };

    let replacement = rewrite.replace_prefix.as_str();
    let raw_rewritten = match &matched.path_matcher {
        PathMatcher::Exact(_) => replacement.to_owned(),
        PathMatcher::Prefix(prefix) => {
            let prefix_str = prefix.as_str();
            let req_str = request_path.as_str();
            let remainder = if prefix_str == "/" {
                req_str.strip_prefix('/').unwrap_or(req_str)
            } else {
                let trimmed_prefix = prefix_str.trim_end_matches('/');
                req_str.strip_prefix(trimmed_prefix).unwrap_or("")
            };

            if remainder.is_empty() {
                replacement.to_owned()
            } else if replacement == "/" {
                if remainder.starts_with('/') {
                    remainder.to_owned()
                } else {
                    format!("/{remainder}")
                }
            } else {
                let base = replacement.trim_end_matches('/');
                if remainder.starts_with('/') {
                    format!("{base}{remainder}")
                } else {
                    format!("{base}/{remainder}")
                }
            }
        }
    };

    if matched.allow_encoded_slashes {
        NormalizedPath::parse_with_encoded_slash_opt_in(&raw_rewritten)
    } else {
        NormalizedPath::parse(&raw_rewritten)
    }
}

fn find_first_matching_or_defer<'a>(
    policies: &'a [CompiledPolicy],
    host_lower: &str,
    req: &EvaluationRequest<'_>,
    deferred: &mut Vec<BodyInspectionPolicy>,
) -> Option<&'a CompiledPolicy> {
    for policy in policies {
        if policy_has_body_inspection(policy) {
            if policy_non_body_conditions_match(policy, host_lower, req) {
                push_deferred_body_policy(policy, deferred);
            }
            continue;
        }
        if policy_matches(policy, host_lower, req) {
            return Some(policy);
        }
    }
    None
}

fn collect_rate_limits(
    policies: &[CompiledPolicy],
    host_lower: &str,
    req: &EvaluationRequest<'_>,
    out: &mut Vec<AppliedRateLimit>,
) {
    for policy in policies {
        if !policy_matches(policy, host_lower, req) {
            continue;
        }
        if let CompiledAction::Enforced(enforced) = &policy.action
            && let HardEnforcementActionSpec::RateLimit {
                limit,
                window_secs,
                burst,
                key,
                max_tracked_keys,
                overflow_policy,
            } = enforced.action()
        {
            out.push(AppliedRateLimit {
                policy_id: policy.policy_id,
                version_id: policy.version_id,
                scope: policy.scope.clone(),
                limit: *limit,
                window_secs: *window_secs,
                burst: *burst,
                key: key.clone(),
                max_tracked_keys: *max_tracked_keys,
                overflow_policy: *overflow_policy,
            });
        }
    }
}

fn collect_advisories(
    policies: &[CompiledPolicy],
    host_lower: &str,
    req: &EvaluationRequest<'_>,
    out: &mut Vec<AppliedAdvisory>,
    deferred_body: &mut Vec<BodyInspectionPolicy>,
) {
    for policy in policies {
        if policy_has_body_inspection(policy) {
            if policy_non_body_conditions_match(policy, host_lower, req) {
                push_deferred_body_policy(policy, deferred_body);
            }
            continue;
        }
        if !policy_matches(policy, host_lower, req) {
            continue;
        }
        if let CompiledAction::Advisory(action) = &policy.action {
            out.push(AppliedAdvisory {
                policy_id: policy.policy_id,
                version_id: policy.version_id,
                scope: policy.scope.clone(),
                action: action.clone(),
            });
        }
    }
}

fn policy_time_window_active(policy: &CompiledPolicy, now: Timestamp) -> bool {
    if let Some(from) = policy.effective_from
        && now < from
    {
        return false;
    }
    if let Some(until) = policy.expires_at
        && now >= until
    {
        return false;
    }
    true
}

fn condition_has_body_inspection(cond: &PolicyCondition) -> bool {
    match cond {
        PolicyCondition::All(inner) | PolicyCondition::Any(inner) => {
            inner.iter().any(condition_has_body_inspection)
        }
        PolicyCondition::Not(inner) => condition_has_body_inspection(inner),
        PolicyCondition::Inspect(rule) => rule.body_inspect_bytes().is_some(),
        _ => false,
    }
}

fn policy_has_body_inspection(policy: &CompiledPolicy) -> bool {
    policy.conditions.iter().any(condition_has_body_inspection)
}

fn collect_body_rules(cond: &PolicyCondition, out: &mut Vec<CompiledInspectionRule>) {
    match cond {
        PolicyCondition::All(inner) | PolicyCondition::Any(inner) => {
            for c in inner {
                collect_body_rules(c, out);
            }
        }
        PolicyCondition::Not(inner) => collect_body_rules(inner, out),
        PolicyCondition::Inspect(rule) if rule.body_inspect_bytes().is_some() => {
            if let Ok(compiled) = CompiledInspectionRule::compile(rule.clone()) {
                out.push(compiled);
            }
        }
        _ => {}
    }
}

fn policy_non_body_conditions_match(
    policy: &CompiledPolicy,
    host_lower: &str,
    req: &EvaluationRequest<'_>,
) -> bool {
    if !policy_time_window_active(policy, req.now) {
        return false;
    }
    policy
        .conditions
        .iter()
        .filter(|cond| !condition_has_body_inspection(cond))
        .all(|cond| eval_condition(cond, host_lower, req))
}

fn push_deferred_body_policy(policy: &CompiledPolicy, out: &mut Vec<BodyInspectionPolicy>) {
    let mut body_rules = Vec::new();
    for cond in &policy.conditions {
        collect_body_rules(cond, &mut body_rules);
    }
    if body_rules.is_empty() {
        return;
    }
    let action = match &policy.action {
        CompiledAction::Advisory(adv) => BodyInspectionAction::Advisory(adv.clone()),
        CompiledAction::Enforced(enforced) => match enforced.action() {
            HardEnforcementActionSpec::Deny {
                status_code,
                reason_code,
                pinned_emergency,
            } => BodyInspectionAction::Deny {
                status_code: *status_code,
                reason_code: reason_code.clone(),
                pinned_emergency: *pinned_emergency,
            },
            HardEnforcementActionSpec::TemporaryRestriction {
                duration_secs,
                reason_code,
                pinned_emergency,
            } => BodyInspectionAction::TemporaryRestriction {
                duration_secs: *duration_secs,
                reason_code: reason_code.clone(),
                pinned_emergency: *pinned_emergency,
            },
            HardEnforcementActionSpec::Allow
            | HardEnforcementActionSpec::RateLimit { .. }
            | HardEnforcementActionSpec::RerouteToPool { .. } => return,
        },
    };
    out.push(BodyInspectionPolicy {
        policy_id: policy.policy_id,
        version_id: policy.version_id,
        scope: policy.scope.clone(),
        priority: policy.priority,
        body_rules,
        action,
    });
}

fn policy_matches(policy: &CompiledPolicy, host_lower: &str, req: &EvaluationRequest<'_>) -> bool {
    if !policy_time_window_active(policy, req.now) {
        return false;
    }
    policy
        .conditions
        .iter()
        .all(|cond| eval_condition(cond, host_lower, req))
}

fn eval_condition(cond: &PolicyCondition, host_lower: &str, req: &EvaluationRequest<'_>) -> bool {
    match cond {
        PolicyCondition::All(inner) => inner.iter().all(|c| eval_condition(c, host_lower, req)),
        PolicyCondition::Any(inner) => inner.iter().any(|c| eval_condition(c, host_lower, req)),
        PolicyCondition::Not(inner) => !eval_condition(inner, host_lower, req),
        PolicyCondition::HostMatches(pattern) => host_matches_pattern(host_lower, pattern),
        PolicyCondition::PathExact(p) => req.path.as_str() == p.as_str(),
        PolicyCondition::PathPrefix(p) => path_matches_prefix(req.path.as_str(), p.as_str()),
        PolicyCondition::MethodIn(methods) => methods.contains(req.method),
        PolicyCondition::HeaderPresent(name) => req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name)),
        PolicyCondition::HeaderEquals { name, value } => req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case(name) && v == value),
        PolicyCondition::Inspect(rule) => {
            inspect_request_metadata_raw(rule, req.path.as_str(), req.query, req.headers)
        }
    }
}
