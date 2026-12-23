//! Security policy compiler, sealed enforcement provenance, deterministic virtual-host router,
//! immutable runtime snapshot publisher, and hot-path evaluator for Ossyra.
//!
//! This crate intentionally has zero HTTP framework, TLS, async runtime, or database dependencies.

#![forbid(unsafe_code)]

pub mod evaluator;
pub mod inspection;
pub mod lifecycle;
pub mod provenance;
pub mod router;
pub mod snapshot;

pub use evaluator::{
    AppliedAdvisory, AppliedRateLimit, EvaluationDecision, EvaluationRequest, evaluate,
};
pub use inspection::{
    BodyInspectionAction, BodyInspectionOutcome, BodyInspectionPolicy, CompiledBodyCondition,
    CompiledInspectionRule, evaluate_body_inspection_policies,
    evaluate_form_body_inspection_policies, inspect_body_prefix, inspect_request_metadata,
};
pub use lifecycle::{
    PolicyConflictError, PolicyLifecycleError, TransitionContext, detect_same_scope_conflicts,
    validate_policy_for_scope, validate_transition,
};
pub use provenance::{
    CompiledAction, CompiledEnforcedAction, EnforceableProvenance, ProvenanceError,
};
pub use router::{
    ClientIpResolution, CompiledRouteMatch, CompiledRouter, CompiledTrustedProxyMap,
    RouteLookupResult, RouterCompileError, TrustedProxyCompileError,
};
pub use snapshot::{
    CompiledPolicy, CompiledRuntimeSnapshot, SnapshotCompileError, SnapshotCompileInput,
    SnapshotCompiler, SnapshotMetadata, SnapshotPublisher, SnapshotReader, SnapshotRollbackError,
};
