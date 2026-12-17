//! Immutable declarative policy specification types.
//!
//! Sealed runtime enforcement proof types (`EnforceableProvenance`, `CompiledEnforcedAction`)
//! are intentionally NOT defined here — they live strictly inside `ossyra-policy`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::http::{HostPattern, HttpMethod};
use crate::ids::{
    ApplicationId, AuditRecordId, PolicyVersionId, RouteId, SecurityPolicyId, SimulationReportId,
    UpstreamId,
};
use crate::path::NormalizedPath;
use crate::provenance::{ActorRef, Provenance, Sha256Digest, Timestamp};

/// Error returned when validating declarative policy specifications fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("invalid policy specification: {0}")]
pub struct PolicySpecError(&'static str);

/// Target scope of a [`SecurityPolicy`].
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PolicyScope {
    Global,
    Application(ApplicationId),
    Route(RouteId),
}

/// Policy version lifecycle state machine (ADR-0003 §3).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PolicyLifecycleState {
    Proposed,
    Validating,
    Rejected,
    Simulating,
    AwaitingApproval,
    Canary,
    Active,
    Paused,
    RolledBack,
    Expired,
    Reassessed,
}

/// Risk class assigned to a security policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum RiskClass {
    Low,
    Medium,
    High,
    Critical,
}

/// Runtime failure mode for policy evaluation (distinct from the unconditional LKG reload invariant).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum PolicyRuntimeFailureMode {
    FailClosed,
    FailOpenWithAlert,
}

/// Security event category emitted by advisory actions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SecurityEventCategory {
    RateLimit,
    ProtocolAnomaly,
    AuthAnomaly,
    PolicyViolation,
    Custom,
}

/// Security event severity level.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Advisory actions permitted under any [`Provenance`], including `Inferred` and `Imported`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum AdvisoryAction {
    ObserveOnly,
    EnhancedMonitoring {
        sample_rate_bps: u16,
    },
    ShadowEvaluate {
        simulated_action: Box<HardEnforcementActionSpec>,
    },
    EmitSecurityEvent {
        category: SecurityEventCategory,
        severity: Severity,
    },
}

/// Rate-limit key definition with bounded IPv6 prefix and header key length.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum RateLimitKey {
    Global,
    Application,
    Route,
    /// Client IP key (`ipv6_prefix_len` defaults to `64`; valid range `32..=128`).
    ClientIp {
        ipv6_prefix_len: u8,
    },
    TrustedIdentity,
    TrustedTenant,
    CustomHeader {
        name: String,
        max_key_bytes: u16,
    },
}

impl RateLimitKey {
    /// Default client IP key using `/64` IPv6 aggregation.
    #[must_use]
    pub const fn default_client_ip() -> Self {
        Self::ClientIp {
            ipv6_prefix_len: 64,
        }
    }

    /// Validates key bounds (`ipv6_prefix_len` in `32..=128`, non-empty bounded custom header).
    pub fn validate(&self) -> Result<(), PolicySpecError> {
        match self {
            Self::ClientIp { ipv6_prefix_len } if !(32..=128).contains(ipv6_prefix_len) => Err(
                PolicySpecError("ClientIp ipv6_prefix_len must be within 32..=128"),
            ),
            Self::CustomHeader {
                name,
                max_key_bytes,
            } if name.is_empty() || *max_key_bytes == 0 || *max_key_bytes > 256 => {
                Err(PolicySpecError(
                    "CustomHeader must have non-empty name and max_key_bytes in 1..=256",
                ))
            }
            _ => Ok(()),
        }
    }
}

/// Overflow behavior when rate-limit cardinality exceeds `max_tracked_keys` (Decision D-05).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum RateLimitOverflowPolicy {
    #[default]
    BoundedOverflowBucket,
    FailClosed,
    FailOpenWithAlert,
}

/// Immutable declarative hard-enforcement action stored on [`PolicyVersion`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum HardEnforcementActionSpec {
    Allow,
    Deny {
        status_code: u16,
        reason_code: String,
        pinned_emergency: bool,
    },
    RateLimit {
        limit: u32,
        window_secs: u32,
        burst: u32,
        key: RateLimitKey,
        max_tracked_keys: u32,
        overflow_policy: RateLimitOverflowPolicy,
    },
    TemporaryRestriction {
        duration_secs: u64,
        reason_code: String,
        pinned_emergency: bool,
    },
    RerouteToPool {
        target_upstream_id: UpstreamId,
    },
}

/// Declarative action specification on [`PolicyVersion`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PolicyActionSpec {
    Advisory(AdvisoryAction),
    Enforce(HardEnforcementActionSpec),
}

/// Typed predicate AST node for policy matching.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PolicyCondition {
    All(Vec<PolicyCondition>),
    Any(Vec<PolicyCondition>),
    Not(Box<PolicyCondition>),
    HostMatches(HostPattern),
    PathExact(NormalizedPath),
    PathPrefix(NormalizedPath),
    MethodIn(Vec<HttpMethod>),
    HeaderPresent(String),
    HeaderEquals { name: String, value: String },
}

/// Reference to supporting evidence for a policy proposal.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRef {
    pub kind: String,
    pub reference_id: String,
}

/// Audited human/operator approval record attached to a [`PolicyVersion`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub approved_by: ActorRef,
    pub approval_audit_id: AuditRecordId,
    pub approved_at: Timestamp,
    pub rationale: String,
}

/// Top-level logical security policy entity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityPolicy {
    pub id: SecurityPolicyId,
    pub name: String,
    pub rationale: String,
    pub scope: PolicyScope,
    pub active_version_id: Option<PolicyVersionId>,
    pub canary_version_id: Option<PolicyVersionId>,
    pub last_known_good_version_id: Option<PolicyVersionId>,
    pub risk_class: RiskClass,
    pub runtime_failure_mode: PolicyRuntimeFailureMode,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

/// Immutable versioned policy specification governed by [`PolicyLifecycleState`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyVersion {
    pub id: PolicyVersionId,
    pub policy_id: SecurityPolicyId,
    pub version: u64,
    pub schema_version: u32,
    pub lifecycle_state: PolicyLifecycleState,
    pub conditions: Vec<PolicyCondition>,
    pub action_spec: PolicyActionSpec,
    pub priority: i32,
    pub effective_from: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
    pub provenance: Provenance,
    pub evidence: Vec<EvidenceRef>,
    pub proposed_by: ActorRef,
    pub approval: Option<ApprovalRecord>,
    pub simulation_report_id: Option<SimulationReportId>,
    pub content_digest: Sha256Digest,
    pub created_at: Timestamp,
}

impl PolicyVersion {
    /// Validates basic structural invariants (`expires_at > effective_from`, rate-limit key bounds).
    pub fn validate(&self) -> Result<(), PolicySpecError> {
        if let (Some(from), Some(until)) = (self.effective_from, self.expires_at)
            && until <= from
        {
            return Err(PolicySpecError("expires_at must be after effective_from"));
        }
        if let PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit { key, .. }) =
            &self.action_spec
        {
            key.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_key_validates_ipv6_prefix_bounds() {
        assert!(RateLimitKey::default_client_ip().validate().is_ok());
        assert!(
            RateLimitKey::ClientIp {
                ipv6_prefix_len: 32
            }
            .validate()
            .is_ok()
        );
        assert!(
            RateLimitKey::ClientIp {
                ipv6_prefix_len: 128
            }
            .validate()
            .is_ok()
        );
        assert!(
            RateLimitKey::ClientIp {
                ipv6_prefix_len: 31
            }
            .validate()
            .is_err()
        );
        assert!(
            RateLimitKey::ClientIp {
                ipv6_prefix_len: 129
            }
            .validate()
            .is_err()
        );
        assert_eq!(
            RateLimitOverflowPolicy::default(),
            RateLimitOverflowPolicy::BoundedOverflowBucket
        );
    }

    #[test]
    fn policy_structs_reject_unknown_fields_and_support_expired_reassessed_states() {
        let bad = r#"{"kind":"event","reference_id":"1","extra":123}"#;
        assert!(serde_json::from_str::<EvidenceRef>(bad).is_err());

        for state in [
            PolicyLifecycleState::Expired,
            PolicyLifecycleState::Reassessed,
        ] {
            let json = serde_json::to_string(&state).unwrap();
            assert_eq!(
                serde_json::from_str::<PolicyLifecycleState>(&json).unwrap(),
                state
            );
        }
    }
}
