//! Sealed enforcement provenance and compiled action witnesses.
//!
//! `EnforceableProvenance` and `CompiledEnforcedAction` have private fields, NO `pub`
//! constructors, and NO `Deserialize` implementation so no external crate can forge hard
//! enforcement authority outside `ossyra-policy`'s validated compilation pipeline.

use ossyra_domain::{
    ActorRef, AdvisoryAction, ApprovalRecord, AuditRecordId, HardEnforcementActionSpec,
    PolicyLifecycleState, PolicyVersion, Provenance, Timestamp,
};
use thiserror::Error;

/// Error returned when a policy version cannot be promoted to hard enforcement.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum ProvenanceError {
    #[error("lifecycle state {0:?} cannot compile to hard enforcement")]
    NonEnforceableLifecycleState(PolicyLifecycleState),
    #[error("provenance {provenance:?} requires an audited human ApprovalRecord to enforce")]
    ApprovalRequired { provenance: Provenance },
    #[error("approval record is invalid: {0}")]
    InvalidApprovalRecord(&'static str),
}

/// Sealed proof witness minted strictly inside `ossyra-policy`.
///
/// Intentionally has private fields, NO `pub` constructors, and NO `Deserialize` implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnforceableProvenance(EnforceableProvenanceInner);

#[derive(Clone, Debug, Eq, PartialEq)]
enum EnforceableProvenanceInner {
    Declared,
    Instrumented,
    ExplicitlyPromoted {
        original: Provenance,
        approved_by: ActorRef,
        approval_audit_id: AuditRecordId,
        approved_at: Timestamp,
    },
}

/// Validates that an [`ApprovalRecord`] represents a non-empty audited approval, and when
/// `require_human` is true (`Inferred` / `Imported`), rejects non-human automated actor kinds.
pub(crate) fn validate_approval_record(
    record: &ApprovalRecord,
    require_human: bool,
) -> Result<(), ProvenanceError> {
    if record.approved_by.kind.trim().is_empty() || record.approved_by.id.trim().is_empty() {
        return Err(ProvenanceError::InvalidApprovalRecord(
            "approved_by kind and id must be non-empty",
        ));
    }
    if record.rationale.trim().is_empty() {
        return Err(ProvenanceError::InvalidApprovalRecord(
            "approval rationale must be non-empty",
        ));
    }
    if require_human {
        let kind_lower = record.approved_by.kind.trim().to_ascii_lowercase();
        if matches!(
            kind_lower.as_str(),
            "system" | "automation" | "intelligence" | "inferred" | "bot" | "adapter"
        ) {
            return Err(ProvenanceError::InvalidApprovalRecord(
                "Inferred/Imported policies require human operator approval",
            ));
        }
    }
    Ok(())
}

impl EnforceableProvenance {
    /// Returns the original provenance tag of the policy version.
    #[must_use]
    pub fn original_provenance(&self) -> Provenance {
        match &self.0 {
            EnforceableProvenanceInner::Declared => Provenance::Declared,
            EnforceableProvenanceInner::Instrumented => Provenance::Instrumented,
            EnforceableProvenanceInner::ExplicitlyPromoted { original, .. } => *original,
        }
    }

    /// Returns the approval audit ID if this enforcement witness was explicitly promoted.
    #[must_use]
    pub fn approval_audit_id(&self) -> Option<AuditRecordId> {
        match &self.0 {
            EnforceableProvenanceInner::ExplicitlyPromoted {
                approval_audit_id, ..
            } => Some(*approval_audit_id),
            _ => None,
        }
    }

    /// Returns the approving actor if this enforcement witness was explicitly promoted.
    #[must_use]
    pub fn approved_by(&self) -> Option<&ActorRef> {
        match &self.0 {
            EnforceableProvenanceInner::ExplicitlyPromoted { approved_by, .. } => Some(approved_by),
            _ => None,
        }
    }

    /// Returns the approval timestamp if this enforcement witness was explicitly promoted.
    #[must_use]
    pub fn approved_at(&self) -> Option<Timestamp> {
        match &self.0 {
            EnforceableProvenanceInner::ExplicitlyPromoted { approved_at, .. } => {
                Some(*approved_at)
            }
            _ => None,
        }
    }

    /// Mints a sealed [`EnforceableProvenance`] witness after verifying lifecycle state,
    /// provenance rules, and audited [`ApprovalRecord`] requirements.
    pub(crate) fn mint(version: &PolicyVersion) -> Result<Self, ProvenanceError> {
        if !matches!(
            version.lifecycle_state,
            PolicyLifecycleState::Canary | PolicyLifecycleState::Active
        ) {
            return Err(ProvenanceError::NonEnforceableLifecycleState(
                version.lifecycle_state,
            ));
        }

        match version.provenance {
            Provenance::Declared => {
                if let Some(record) = &version.approval {
                    validate_approval_record(record, false)?;
                }
                Ok(Self(EnforceableProvenanceInner::Declared))
            }
            Provenance::Instrumented => {
                if let Some(record) = &version.approval {
                    validate_approval_record(record, false)?;
                }
                Ok(Self(EnforceableProvenanceInner::Instrumented))
            }
            Provenance::Observed => {
                let record =
                    version
                        .approval
                        .as_ref()
                        .ok_or(ProvenanceError::ApprovalRequired {
                            provenance: Provenance::Observed,
                        })?;
                validate_approval_record(record, false)?;
                Ok(Self(EnforceableProvenanceInner::ExplicitlyPromoted {
                    original: Provenance::Observed,
                    approved_by: record.approved_by.clone(),
                    approval_audit_id: record.approval_audit_id,
                    approved_at: record.approved_at,
                }))
            }
            prov @ (Provenance::Inferred | Provenance::Imported) => {
                let record = version
                    .approval
                    .as_ref()
                    .ok_or(ProvenanceError::ApprovalRequired { provenance: prov })?;
                validate_approval_record(record, true)?;
                Ok(Self(EnforceableProvenanceInner::ExplicitlyPromoted {
                    original: prov,
                    approved_by: record.approved_by.clone(),
                    approval_audit_id: record.approval_audit_id,
                    approved_at: record.approved_at,
                }))
            }
        }
    }
}

/// Sealed runtime enforcement token minted strictly inside `ossyra-policy`.
///
/// Intentionally has private fields, NO `pub` constructors, and NO `Deserialize` implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledEnforcedAction {
    action: HardEnforcementActionSpec,
    authority: EnforceableProvenance,
}

impl CompiledEnforcedAction {
    pub(crate) fn compile(
        version: &PolicyVersion,
        action: HardEnforcementActionSpec,
    ) -> Result<Self, ProvenanceError> {
        let authority = EnforceableProvenance::mint(version)?;
        Ok(Self { action, authority })
    }

    /// Returns the validated hard-enforcement action specification.
    #[must_use]
    pub fn action(&self) -> &HardEnforcementActionSpec {
        &self.action
    }

    /// Returns the sealed provenance authority that authorized enforcement.
    #[must_use]
    pub fn authority(&self) -> &EnforceableProvenance {
        &self.authority
    }
}

/// Compiled policy action (either advisory or sealed hard enforcement).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CompiledAction {
    Advisory(AdvisoryAction),
    Enforced(CompiledEnforcedAction),
}

#[cfg(test)]
mod tests {
    use super::*;
    use ossyra_domain::{PolicyActionSpec, PolicyVersionId, SecurityPolicyId, Sha256Digest};

    fn sample_version(
        state: PolicyLifecycleState,
        provenance: Provenance,
        approval: Option<ApprovalRecord>,
    ) -> PolicyVersion {
        PolicyVersion {
            id: PolicyVersionId::new(),
            policy_id: SecurityPolicyId::new(),
            version: 1,
            schema_version: 1,
            lifecycle_state: state,
            conditions: Vec::new(),
            action_spec: PolicyActionSpec::Enforce(HardEnforcementActionSpec::Allow),
            priority: 10,
            effective_from: None,
            expires_at: None,
            provenance,
            evidence: Vec::new(),
            proposed_by: ActorRef::new("operator", "alice"),
            approval,
            simulation_report_id: None,
            content_digest: Sha256Digest::compute("ossyra.policy.v1", b"sample"),
            created_at: Timestamp::from_epoch_millis(1_000),
        }
    }

    #[test]
    fn rejects_non_active_or_canary_lifecycle_states() {
        for state in [
            PolicyLifecycleState::Proposed,
            PolicyLifecycleState::Validating,
            PolicyLifecycleState::Rejected,
            PolicyLifecycleState::Simulating,
            PolicyLifecycleState::AwaitingApproval,
            PolicyLifecycleState::Paused,
            PolicyLifecycleState::RolledBack,
            PolicyLifecycleState::Expired,
            PolicyLifecycleState::Reassessed,
        ] {
            let ver = sample_version(state, Provenance::Declared, None);
            assert_eq!(
                EnforceableProvenance::mint(&ver),
                Err(ProvenanceError::NonEnforceableLifecycleState(state))
            );
        }
    }

    #[test]
    fn inferred_rejects_automated_approval_actor() {
        let bot_approval = ApprovalRecord {
            approved_by: ActorRef::new("intelligence", "policy-adapter"),
            approval_audit_id: AuditRecordId::new(),
            approved_at: Timestamp::from_epoch_millis(2_000),
            rationale: "auto-approved".to_owned(),
        };
        let ver = sample_version(
            PolicyLifecycleState::Active,
            Provenance::Inferred,
            Some(bot_approval),
        );
        assert!(matches!(
            EnforceableProvenance::mint(&ver),
            Err(ProvenanceError::InvalidApprovalRecord(_))
        ));
    }
}
