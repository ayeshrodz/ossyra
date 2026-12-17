//! Typed policy lifecycle transition validator, scope constraints, and same-scope conflict detector.

use std::collections::BTreeSet;

use ossyra_domain::{
    ApprovalRecord, HardEnforcementActionSpec, HostPattern, HttpMethod, NormalizedPath,
    PolicyActionSpec, PolicyCondition, PolicyLifecycleState, PolicyScope, PolicySpecError,
    PolicyVersion, Provenance, RiskClass, SecurityPolicy, SecurityPolicyId, UpstreamId,
};
use thiserror::Error;

use crate::provenance::{ProvenanceError, validate_approval_record};

/// Error returned when two active/candidate policies on the same scope conflict.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error(
    "policy conflict on scope {scope:?} at priority {priority} between {first_policy_id} and {second_policy_id}: {reason}"
)]
pub struct PolicyConflictError {
    pub scope: PolicyScope,
    pub priority: i32,
    pub first_policy_id: SecurityPolicyId,
    pub second_policy_id: SecurityPolicyId,
    pub reason: &'static str,
}

/// Error returned by lifecycle transition and policy validation checks.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum PolicyLifecycleError {
    #[error("invalid lifecycle transition {from:?} -> {to:?}: {reason}")]
    InvalidTransition {
        from: PolicyLifecycleState,
        to: PolicyLifecycleState,
        reason: &'static str,
    },
    #[error("human approval required for provenance {provenance:?} and risk class {risk_class:?}")]
    HumanApprovalRequired {
        provenance: Provenance,
        risk_class: RiskClass,
    },
    #[error(
        "automation envelope is not permitted for provenance {provenance:?} and risk class {risk_class:?}"
    )]
    AutomationEnvelopeNotPermitted {
        provenance: Provenance,
        risk_class: RiskClass,
    },
    #[error("RerouteToPool is forbidden at PolicyScope::Global (policy {policy_id})")]
    RerouteForbiddenAtGlobalScope { policy_id: SecurityPolicyId },
    #[error(
        "RerouteToPool on policy {policy_id} references unknown or unlisted upstream {upstream_id}"
    )]
    UnknownRerouteUpstream {
        policy_id: SecurityPolicyId,
        upstream_id: UpstreamId,
    },
    #[error("pinned_emergency is only permitted on Global Deny or TemporaryRestriction")]
    PinnedEmergencyForbiddenOutsideGlobal { policy_id: SecurityPolicyId },
    #[error(transparent)]
    PolicyConflict(#[from] PolicyConflictError),
    #[error(transparent)]
    SpecValidation(#[from] PolicySpecError),
    #[error(transparent)]
    Provenance(#[from] ProvenanceError),
}

/// Context supplied when validating a [`PolicyLifecycleState`] transition.
#[derive(Clone, Debug)]
pub struct TransitionContext<'a> {
    pub risk_class: RiskClass,
    pub provenance: Provenance,
    pub approval: Option<&'a ApprovalRecord>,
    pub automation_envelope_matched: bool,
    pub confirm_direct_activation: bool,
}

/// Validates a [`PolicyLifecycleState`] transition according to ADR-0003 §3.
pub fn validate_transition(
    from: PolicyLifecycleState,
    to: PolicyLifecycleState,
    ctx: &TransitionContext<'_>,
) -> Result<(), PolicyLifecycleError> {
    use PolicyLifecycleState as S;

    match (from, to) {
        (S::Proposed, S::Validating)
        | (S::Validating, S::Rejected | S::Simulating)
        | (S::Simulating, S::AwaitingApproval)
        | (S::AwaitingApproval, S::Rejected)
        | (S::Canary, S::Active | S::RolledBack | S::Paused)
        | (S::Active, S::Paused | S::RolledBack | S::Expired | S::Reassessed)
        | (S::Paused, S::Validating | S::RolledBack)
        | (S::Reassessed, S::Proposed) => Ok(()),

        (S::Simulating, S::Canary) => {
            if !ctx.automation_envelope_matched {
                return Err(PolicyLifecycleError::InvalidTransition {
                    from,
                    to,
                    reason: "Simulating -> Canary requires an operator-configured AutomationEnvelope match",
                });
            }
            if ctx.risk_class != RiskClass::Low
                || !matches!(ctx.provenance, Provenance::Declared | Provenance::Observed)
            {
                return Err(PolicyLifecycleError::AutomationEnvelopeNotPermitted {
                    provenance: ctx.provenance,
                    risk_class: ctx.risk_class,
                });
            }
            Ok(())
        }

        (S::AwaitingApproval, S::Canary) => {
            let record = ctx
                .approval
                .ok_or(PolicyLifecycleError::HumanApprovalRequired {
                    provenance: ctx.provenance,
                    risk_class: ctx.risk_class,
                })?;
            let require_human =
                matches!(ctx.provenance, Provenance::Inferred | Provenance::Imported);
            validate_approval_record(record, require_human)?;
            Ok(())
        }

        (S::AwaitingApproval, S::Active) => {
            if !ctx.confirm_direct_activation {
                return Err(PolicyLifecycleError::InvalidTransition {
                    from,
                    to,
                    reason: "AwaitingApproval -> Active requires explicit direct-activation override",
                });
            }
            let record = ctx
                .approval
                .ok_or(PolicyLifecycleError::HumanApprovalRequired {
                    provenance: ctx.provenance,
                    risk_class: ctx.risk_class,
                })?;
            let require_human =
                matches!(ctx.provenance, Provenance::Inferred | Provenance::Imported);
            validate_approval_record(record, require_human)?;
            Ok(())
        }

        (S::Rejected | S::RolledBack | S::Expired, _) => {
            Err(PolicyLifecycleError::InvalidTransition {
                from,
                to,
                reason: "terminal lifecycle state cannot transition",
            })
        }

        _ => Err(PolicyLifecycleError::InvalidTransition {
            from,
            to,
            reason: "transition is not permitted by ADR-0003 §3 state machine",
        }),
    }
}

/// Validates scope-specific policy invariants (e.g., `RerouteToPool` forbidden at `Global`,
/// allowlisted `UpstreamId` check, and structural spec checks).
pub fn validate_policy_for_scope(
    policy: &SecurityPolicy,
    version: &PolicyVersion,
    known_upstreams: &BTreeSet<UpstreamId>,
) -> Result<(), PolicyLifecycleError> {
    version.validate()?;

    let action_to_check = match &version.action_spec {
        PolicyActionSpec::Enforce(hard) => Some(hard),
        PolicyActionSpec::Advisory(ossyra_domain::AdvisoryAction::ShadowEvaluate {
            simulated_action,
        }) => Some(simulated_action.as_ref()),
        PolicyActionSpec::Advisory(_) => None,
    };

    if let Some(hard) = action_to_check {
        match hard {
            HardEnforcementActionSpec::RerouteToPool { target_upstream_id } => {
                if matches!(policy.scope, PolicyScope::Global) {
                    return Err(PolicyLifecycleError::RerouteForbiddenAtGlobalScope {
                        policy_id: policy.id,
                    });
                }
                if !known_upstreams.contains(target_upstream_id) {
                    return Err(PolicyLifecycleError::UnknownRerouteUpstream {
                        policy_id: policy.id,
                        upstream_id: *target_upstream_id,
                    });
                }
            }
            HardEnforcementActionSpec::Deny {
                pinned_emergency: true,
                ..
            }
            | HardEnforcementActionSpec::TemporaryRestriction {
                pinned_emergency: true,
                ..
            } if !matches!(policy.scope, PolicyScope::Global) => {
                return Err(
                    PolicyLifecycleError::PinnedEmergencyForbiddenOutsideGlobal {
                        policy_id: policy.id,
                    },
                );
            }
            _ => {}
        }
    }

    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TerminalCategory {
    Allow,
    DenyOrRestrict { pinned_emergency: bool },
    Reroute(UpstreamId),
}

fn terminal_category(action: &PolicyActionSpec) -> Option<TerminalCategory> {
    match action {
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow) => {
            Some(TerminalCategory::Allow)
        }
        PolicyActionSpec::Enforce(
            HardEnforcementActionSpec::Deny {
                pinned_emergency, ..
            }
            | HardEnforcementActionSpec::TemporaryRestriction {
                pinned_emergency, ..
            },
        ) => Some(TerminalCategory::DenyOrRestrict {
            pinned_emergency: *pinned_emergency,
        }),
        PolicyActionSpec::Enforce(HardEnforcementActionSpec::RerouteToPool {
            target_upstream_id,
        }) => Some(TerminalCategory::Reroute(*target_upstream_id)),
        _ => None,
    }
}

fn actions_contradict(a: TerminalCategory, b: TerminalCategory) -> bool {
    match (a, b) {
        // Stage 2 pinned emergency Global rules are in a distinct stage from Stage 4 non-pinned Global rules.
        (
            TerminalCategory::DenyOrRestrict {
                pinned_emergency: true,
            },
            _,
        )
        | (
            _,
            TerminalCategory::DenyOrRestrict {
                pinned_emergency: true,
            },
        ) => false,
        (TerminalCategory::Allow, TerminalCategory::Allow) => false,
        (
            TerminalCategory::DenyOrRestrict {
                pinned_emergency: false,
            },
            TerminalCategory::DenyOrRestrict {
                pinned_emergency: false,
            },
        ) => false,
        (TerminalCategory::Reroute(u1), TerminalCategory::Reroute(u2)) => u1 != u2,
        _ => true,
    }
}

/// Detects same-scope conflicts between candidate/active policies having overlapping conditions,
/// equal priority, and contradictory terminal actions.
pub fn detect_same_scope_conflicts(
    policies: &[(PolicyScope, &PolicyVersion)],
) -> Result<(), PolicyConflictError> {
    for (i, (scope_a, ver_a)) in policies.iter().enumerate() {
        let Some(cat_a) = terminal_category(&ver_a.action_spec) else {
            continue;
        };
        for (scope_b, ver_b) in &policies[i + 1..] {
            if scope_a != scope_b || ver_a.priority != ver_b.priority {
                continue;
            }
            let Some(cat_b) = terminal_category(&ver_b.action_spec) else {
                continue;
            };
            if !actions_contradict(cat_a, cat_b) {
                continue;
            }
            if conditions_may_overlap(&ver_a.conditions, &ver_b.conditions) {
                return Err(PolicyConflictError {
                    scope: scope_a.clone(),
                    priority: ver_a.priority,
                    first_policy_id: ver_a.policy_id,
                    second_policy_id: ver_b.policy_id,
                    reason: "contradictory terminal actions at equal priority with overlapping conditions",
                });
            }
        }
    }
    Ok(())
}

/// Conservative overlap check: returns `false` only when the two conjunction lists are provably
/// disjoint (e.g. disjoint method sets, disjoint exact paths, disjoint host patterns, or
/// contradictory exact header values). Otherwise returns `true`.
fn conditions_may_overlap(a: &[PolicyCondition], b: &[PolicyCondition]) -> bool {
    let fa = flatten_conjunction(a);
    let fb = flatten_conjunction(b);

    // 1. Disjoint MethodIn sets.
    if let (Some(ma), Some(mb)) = (intersect_methods(&fa), intersect_methods(&fb))
        && ma.is_disjoint(&mb)
    {
        return false;
    }

    // 2. Disjoint exact paths or incompatible exact vs prefix paths.
    let exact_a = exact_paths(&fa);
    let exact_b = exact_paths(&fb);
    if let (Some(pa), Some(pb)) = (exact_a.first(), exact_b.first())
        && pa != pb
    {
        return false;
    }
    for pa in &exact_a {
        for pref_b in prefix_paths(&fb) {
            if !path_matches_prefix(pa.as_str(), pref_b.as_str()) {
                return false;
            }
        }
    }
    for pb in &exact_b {
        for pref_a in prefix_paths(&fa) {
            if !path_matches_prefix(pb.as_str(), pref_a.as_str()) {
                return false;
            }
        }
    }

    // 3. Disjoint HostMatches patterns.
    for ha in host_patterns(&fa) {
        for hb in host_patterns(&fb) {
            if !host_patterns_overlap(ha, hb) {
                return false;
            }
        }
    }

    // 4. Contradictory HeaderEquals on the same header name (case-insensitive).
    for (na, va) in header_equals(&fa) {
        for (nb, vb) in header_equals(&fb) {
            if na.eq_ignore_ascii_case(nb) && va != vb {
                return false;
            }
        }
    }

    true
}

fn flatten_conjunction(conds: &[PolicyCondition]) -> Vec<&PolicyCondition> {
    let mut out = Vec::new();
    for c in conds {
        match c {
            PolicyCondition::All(inner) => out.extend(flatten_conjunction(inner)),
            other => out.push(other),
        }
    }
    out
}

fn intersect_methods(conds: &[&PolicyCondition]) -> Option<BTreeSet<HttpMethod>> {
    let mut acc: Option<BTreeSet<HttpMethod>> = None;
    for c in conds {
        if let PolicyCondition::MethodIn(methods) = c {
            let set: BTreeSet<HttpMethod> = methods.iter().cloned().collect();
            acc = Some(match acc {
                Some(existing) => existing.intersection(&set).cloned().collect(),
                None => set,
            });
        }
    }
    acc
}

fn exact_paths<'a>(conds: &[&'a PolicyCondition]) -> Vec<&'a NormalizedPath> {
    conds
        .iter()
        .filter_map(|c| match c {
            PolicyCondition::PathExact(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn prefix_paths<'a>(conds: &[&'a PolicyCondition]) -> Vec<&'a NormalizedPath> {
    conds
        .iter()
        .filter_map(|c| match c {
            PolicyCondition::PathPrefix(p) => Some(p),
            _ => None,
        })
        .collect()
}

fn host_patterns<'a>(conds: &[&'a PolicyCondition]) -> Vec<&'a HostPattern> {
    conds
        .iter()
        .filter_map(|c| match c {
            PolicyCondition::HostMatches(h) => Some(h),
            _ => None,
        })
        .collect()
}

fn header_equals<'a>(conds: &[&'a PolicyCondition]) -> Vec<(&'a str, &'a str)> {
    conds
        .iter()
        .filter_map(|c| match c {
            PolicyCondition::HeaderEquals { name, value } => Some((name.as_str(), value.as_str())),
            _ => None,
        })
        .collect()
}

pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let trimmed = prefix.trim_end_matches('/');
    if !path.starts_with(trimmed) {
        return false;
    }
    let rest = &path[trimmed.len()..];
    rest.is_empty() || rest.starts_with('/')
}

pub(crate) fn host_matches_pattern(host_lower: &str, pattern: &HostPattern) -> bool {
    let pat = pattern.as_str();
    if let Some(suffix) = pat.strip_prefix("*.") {
        host_lower.len() > suffix.len() + 1
            && host_lower.ends_with(suffix)
            && host_lower.as_bytes()[host_lower.len() - suffix.len() - 1] == b'.'
    } else {
        host_lower == pat
    }
}

fn host_patterns_overlap(a: &HostPattern, b: &HostPattern) -> bool {
    match (a.is_wildcard(), b.is_wildcard()) {
        (false, false) => a.as_str() == b.as_str(),
        (false, true) => host_matches_pattern(a.as_str(), b),
        (true, false) => host_matches_pattern(b.as_str(), a),
        (true, true) => {
            let sa = a.as_str().strip_prefix("*.").unwrap_or("");
            let sb = b.as_str().strip_prefix("*.").unwrap_or("");
            sa == sb
                || (sa.len() > sb.len()
                    && sa.ends_with(sb)
                    && sa.as_bytes()[sa.len() - sb.len() - 1] == b'.')
                || (sb.len() > sa.len()
                    && sb.ends_with(sa)
                    && sb.as_bytes()[sb.len() - sa.len() - 1] == b'.')
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paused_must_revalidate_and_terminal_states_cannot_transition() {
        let ctx = TransitionContext {
            risk_class: RiskClass::Low,
            provenance: Provenance::Declared,
            approval: None,
            automation_envelope_matched: false,
            confirm_direct_activation: false,
        };
        assert!(
            validate_transition(
                PolicyLifecycleState::Paused,
                PolicyLifecycleState::Validating,
                &ctx
            )
            .is_ok()
        );
        assert!(
            validate_transition(
                PolicyLifecycleState::Paused,
                PolicyLifecycleState::Active,
                &ctx
            )
            .is_err()
        );
        for term in [
            PolicyLifecycleState::Rejected,
            PolicyLifecycleState::RolledBack,
            PolicyLifecycleState::Expired,
        ] {
            assert!(validate_transition(term, PolicyLifecycleState::Proposed, &ctx).is_err());
        }
    }
}
