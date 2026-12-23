//! Immutable declarative policy specification types.
//!
//! Sealed runtime enforcement proof types (`EnforceableProvenance`, `CompiledEnforcedAction`)
//! are intentionally NOT defined here — they live strictly inside `ossyra-policy`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::http::{HostPattern, HttpMethod, ValidatedHttpToken};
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

/// Hard upper bound (64 KiB) on bounded request body prefix inspection (ADR-0001 S3 RSS bound).
pub const MAX_BODY_INSPECT_BYTES: usize = 65_536;

/// Hard upper bound (256 bytes) on deterministic inspection literal patterns.
pub const MAX_INSPECTION_PATTERN_BYTES: usize = 256;

/// Hard upper bound (1 MiB) on `MaxLengthExceeded` thresholds.
pub const MAX_INSPECTION_LENGTH_LIMIT: usize = 1_048_576;

/// Target surface inspected by a declarative [`InspectionRule`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InspectionTarget {
    /// Case-insensitive HTTP header name (validated as non-empty RFC 9110 `tchar` token).
    HeaderValue { name: String },
    /// Raw URI query string (excluding leading `?`).
    QueryString,
    /// Canonicalized request path.
    Path,
    /// Bounded streaming prefix of the request body (`1..=65_536` bytes).
    BoundedBodyPrefix { max_inspect_bytes: usize },
}

/// Deterministic, O(N), ReDoS-free matcher for [`InspectionRule`] (zero regex).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum InspectionMatcher {
    /// ASCII case-insensitive substring match (`1..=256` bytes).
    ContainsAsciiCaseInsensitive(String),
    /// Exact byte-prefix match (`1..=256` bytes).
    StartsWith(String),
    /// Matches when target byte length strictly exceeds threshold (`1..=1_048_576`).
    MaxLengthExceeded(usize),
}

/// Declarative bounded inspection rule embedded in [`PolicyCondition::Inspect`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectionRule {
    pub target: InspectionTarget,
    pub matcher: InspectionMatcher,
}

impl InspectionRule {
    /// Validates target bounds, RFC 9110 header tokens, and pattern/length ceilings fail-closed.
    pub fn validate(&self) -> Result<(), PolicySpecError> {
        match &self.target {
            InspectionTarget::HeaderValue { name } => {
                ValidatedHttpToken::parse(name).map_err(|_| {
                    PolicySpecError(
                        "InspectionTarget::HeaderValue name must be a valid RFC 9110 token",
                    )
                })?;
            }
            InspectionTarget::BoundedBodyPrefix { max_inspect_bytes }
                if *max_inspect_bytes == 0 || *max_inspect_bytes > MAX_BODY_INSPECT_BYTES =>
            {
                return Err(PolicySpecError(
                    "BoundedBodyPrefix max_inspect_bytes must be within 1..=65536",
                ));
            }
            InspectionTarget::QueryString
            | InspectionTarget::Path
            | InspectionTarget::BoundedBodyPrefix { .. } => {}
        }

        match &self.matcher {
            InspectionMatcher::ContainsAsciiCaseInsensitive(pat)
            | InspectionMatcher::StartsWith(pat)
                if pat.is_empty() || pat.len() > MAX_INSPECTION_PATTERN_BYTES =>
            {
                return Err(PolicySpecError(
                    "InspectionMatcher pattern must be 1..=256 bytes",
                ));
            }
            InspectionMatcher::MaxLengthExceeded(limit)
                if *limit == 0 || *limit > MAX_INSPECTION_LENGTH_LIMIT =>
            {
                return Err(PolicySpecError(
                    "InspectionMatcher::MaxLengthExceeded must be within 1..=1048576",
                ));
            }
            _ => {}
        }

        if let InspectionTarget::BoundedBodyPrefix { max_inspect_bytes } = self.target {
            match &self.matcher {
                InspectionMatcher::MaxLengthExceeded(limit) if *limit >= max_inspect_bytes => {
                    return Err(PolicySpecError(
                        "BoundedBodyPrefix MaxLengthExceeded limit must be strictly less than max_inspect_bytes",
                    ));
                }
                InspectionMatcher::ContainsAsciiCaseInsensitive(pat)
                | InspectionMatcher::StartsWith(pat)
                    if pat.len() > max_inspect_bytes =>
                {
                    return Err(PolicySpecError(
                        "BoundedBodyPrefix pattern length must not exceed max_inspect_bytes",
                    ));
                }
                _ => {}
            }
        }

        Ok(())
    }

    /// Returns `Some(max_inspect_bytes)` if this rule inspects a bounded body prefix.
    #[must_use]
    pub const fn body_inspect_bytes(&self) -> Option<usize> {
        match self.target {
            InspectionTarget::BoundedBodyPrefix { max_inspect_bytes } => Some(max_inspect_bytes),
            _ => None,
        }
    }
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
    Inspect(InspectionRule),
}

impl PolicyCondition {
    /// Recursively validates any embedded [`InspectionRule`] predicates.
    pub fn validate(&self) -> Result<(), PolicySpecError> {
        match self {
            Self::All(inner) | Self::Any(inner) => {
                for cond in inner {
                    cond.validate()?;
                }
                Ok(())
            }
            Self::Not(inner) => inner.validate(),
            Self::Inspect(rule) => rule.validate(),
            _ => Ok(()),
        }
    }

    /// Returns `true` if this condition tree contains any `BoundedBodyPrefix` inspection rule.
    #[must_use]
    pub fn has_body_inspection(&self) -> bool {
        match self {
            Self::All(inner) | Self::Any(inner) => inner.iter().any(Self::has_body_inspection),
            Self::Not(inner) => inner.has_body_inspection(),
            Self::Inspect(rule) => rule.body_inspect_bytes().is_some(),
            _ => false,
        }
    }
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
    /// Validates basic structural invariants (`expires_at > effective_from`, rate-limit key bounds,
    /// and bounded inspection rule ceilings).
    pub fn validate(&self) -> Result<(), PolicySpecError> {
        if let (Some(from), Some(until)) = (self.effective_from, self.expires_at)
            && until <= from
        {
            return Err(PolicySpecError("expires_at must be after effective_from"));
        }
        for cond in &self.conditions {
            cond.validate()?;
        }
        if self
            .conditions
            .iter()
            .any(PolicyCondition::has_body_inspection)
            && matches!(
                self.action_spec,
                PolicyActionSpec::Enforce(
                    HardEnforcementActionSpec::Allow
                        | HardEnforcementActionSpec::RateLimit { .. }
                        | HardEnforcementActionSpec::RerouteToPool { .. }
                )
            )
        {
            return Err(PolicySpecError(
                "BoundedBodyPrefix inspection is only supported with Deny, TemporaryRestriction, or Advisory actions",
            ));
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

    #[test]
    fn inspection_rule_validates_hard_ceilings_and_rejects_unknown_fields() {
        let valid = InspectionRule {
            target: InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: MAX_BODY_INSPECT_BYTES,
            },
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("union select".to_owned()),
        };
        assert!(valid.validate().is_ok());

        // Reject max_inspect_bytes == 0 and > 65_536.
        for bad_bytes in [0usize, MAX_BODY_INSPECT_BYTES + 1] {
            let r = InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: bad_bytes,
                },
                matcher: InspectionMatcher::StartsWith("abc".to_owned()),
            };
            assert!(
                r.validate().is_err(),
                "max_inspect_bytes={bad_bytes} must fail"
            );
        }

        // Reject empty pattern and > 256 byte pattern.
        for bad_pat in [String::new(), "a".repeat(MAX_INSPECTION_PATTERN_BYTES + 1)] {
            let r = InspectionRule {
                target: InspectionTarget::QueryString,
                matcher: InspectionMatcher::ContainsAsciiCaseInsensitive(bad_pat),
            };
            assert!(r.validate().is_err());
        }

        // Reject invalid header token name.
        let bad_hdr = InspectionRule {
            target: InspectionTarget::HeaderValue {
                name: "bad header".to_owned(),
            },
            matcher: InspectionMatcher::StartsWith("x".to_owned()),
        };
        assert!(bad_hdr.validate().is_err());

        // Reject MaxLengthExceeded 0 and > 1 MiB.
        for bad_lim in [0usize, MAX_INSPECTION_LENGTH_LIMIT + 1] {
            let r = InspectionRule {
                target: InspectionTarget::Path,
                matcher: InspectionMatcher::MaxLengthExceeded(bad_lim),
            };
            assert!(r.validate().is_err());
        }

        // Reject unreachable BoundedBodyPrefix matcher bounds.
        assert!(
            InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: 16,
                },
                matcher: InspectionMatcher::MaxLengthExceeded(16),
            }
            .validate()
            .is_err()
        );
        assert!(
            InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: 16,
                },
                matcher: InspectionMatcher::MaxLengthExceeded(32),
            }
            .validate()
            .is_err()
        );
        assert!(
            InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: 16,
                },
                matcher: InspectionMatcher::MaxLengthExceeded(15),
            }
            .validate()
            .is_ok()
        );
        assert!(
            InspectionRule {
                target: InspectionTarget::BoundedBodyPrefix {
                    max_inspect_bytes: 4,
                },
                matcher: InspectionMatcher::StartsWith("12345".to_owned()),
            }
            .validate()
            .is_err()
        );

        // Reject unknown fields via serde on InspectionRule and InspectionTarget.
        let bad_json = r#"{"target":"QueryString","matcher":{"StartsWith":"x"},"extra":true}"#;
        assert!(serde_json::from_str::<InspectionRule>(bad_json).is_err());
        let bad_target = r#"{"HeaderValue":{"name":"x-a","extra":1}}"#;
        assert!(serde_json::from_str::<InspectionTarget>(bad_target).is_err());

        // Reject BoundedBodyPrefix on unsupported enforcement actions (Allow/RateLimit/Reroute).
        for action in [
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::RateLimit {
                limit: 10,
                window_secs: 60,
                burst: 5,
                key: RateLimitKey::default_client_ip(),
                max_tracked_keys: 100,
                overflow_policy: RateLimitOverflowPolicy::default(),
            }),
            PolicyActionSpec::Enforce(HardEnforcementActionSpec::RerouteToPool {
                target_upstream_id: UpstreamId::new(),
            }),
        ] {
            let ver = PolicyVersion {
                id: PolicyVersionId::new(),
                policy_id: SecurityPolicyId::new(),
                version: 1,
                schema_version: 1,
                lifecycle_state: PolicyLifecycleState::Active,
                conditions: vec![PolicyCondition::Inspect(InspectionRule {
                    target: InspectionTarget::BoundedBodyPrefix {
                        max_inspect_bytes: 64,
                    },
                    matcher: InspectionMatcher::ContainsAsciiCaseInsensitive("bad".to_owned()),
                })],
                action_spec: action,
                priority: 10,
                effective_from: None,
                expires_at: None,
                provenance: Provenance::Declared,
                evidence: Vec::new(),
                proposed_by: ActorRef::new("operator", "alice"),
                approval: None,
                simulation_report_id: None,
                content_digest: Sha256Digest::compute("ossyra.policy.v1", b"test"),
                created_at: Timestamp::from_epoch_millis(1000),
            };
            assert!(ver.validate().is_err());
        }
    }
}
