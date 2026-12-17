//! Immutable compiled runtime snapshots, wait-free reader, and serialized monotonic publisher.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use ossyra_domain::{
    Application, ApplicationId, HardEnforcementActionSpec, ListenerId, ListenerRuntimePolicy,
    PolicyActionSpec, PolicyCondition, PolicyLifecycleState, PolicyScope, PolicyVersion,
    PolicyVersionId, Route, RouteId, SecurityPolicy, SecurityPolicyId, Sha256Digest, SnapshotId,
    Timestamp, TrustedProxy, TrustedProxyId, Upstream, UpstreamId,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::lifecycle::{
    PolicyLifecycleError, detect_same_scope_conflicts, validate_policy_for_scope,
};
use crate::provenance::{CompiledAction, CompiledEnforcedAction, ProvenanceError};
use crate::router::{
    CompiledRouter, CompiledTrustedProxyMap, RouterCompileError, TrustedProxyCompileError,
};

/// Metadata describing an immutable [`CompiledRuntimeSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotMetadata {
    pub snapshot_id: SnapshotId,
    pub generation: u64,
    pub digest: Sha256Digest,
    pub compiled_at: Timestamp,
    pub is_canary: bool,
    pub policy_versions: BTreeMap<SecurityPolicyId, PolicyVersionId>,
}

/// Single compiled policy entry stored inside [`CompiledRuntimeSnapshot`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledPolicy {
    pub policy_id: SecurityPolicyId,
    pub version_id: PolicyVersionId,
    pub scope: PolicyScope,
    pub priority: i32,
    pub conditions: Vec<PolicyCondition>,
    pub action: CompiledAction,
    pub effective_from: Option<Timestamp>,
    pub expires_at: Option<Timestamp>,
}

/// Policies partitioned by role within a single `ApplicationId` or `RouteId` scope.
#[derive(Clone, Debug, Default)]
pub struct ScopedCompiledPolicies {
    /// Terminal access decisions (`Allow`, `Deny`, `TemporaryRestriction`, `RerouteToPool`),
    /// sorted by `priority DESC`, then `policy_id ASC`.
    pub terminal: Vec<CompiledPolicy>,
    /// Non-bypassable `RateLimit` rules, sorted by `priority DESC`, then `policy_id ASC`.
    pub rate_limits: Vec<CompiledPolicy>,
    /// Orthogonal advisory rules, sorted by `priority DESC`, then `policy_id ASC`.
    pub advisories: Vec<CompiledPolicy>,
}

/// Immutable compiled runtime snapshot swapped atomically into the data plane.
///
/// Intentionally contains ZERO TLS private keys or secret material (decoupled per ADR-0002).
#[derive(Clone, Debug)]
pub struct CompiledRuntimeSnapshot {
    pub metadata: SnapshotMetadata,
    pub router: CompiledRouter,
    pub trusted_proxies: CompiledTrustedProxyMap,
    pub upstreams: BTreeMap<UpstreamId, Upstream>,
    pub(crate) global_pinned_emergency: Vec<CompiledPolicy>,
    pub(crate) global_rate_limits: Vec<CompiledPolicy>,
    pub(crate) global_advisories: Vec<CompiledPolicy>,
    pub(crate) global_terminal_policies: Vec<CompiledPolicy>,
    pub(crate) app_policies: BTreeMap<ApplicationId, ScopedCompiledPolicies>,
    pub(crate) route_policies: BTreeMap<RouteId, ScopedCompiledPolicies>,
}

/// Input bundle for [`SnapshotCompiler::compile`].
#[derive(Clone, Debug, Default)]
pub struct SnapshotCompileInput {
    pub listeners: Vec<ListenerRuntimePolicy>,
    pub trusted_proxies: Vec<TrustedProxy>,
    pub applications: Vec<Application>,
    pub routes: Vec<Route>,
    pub upstreams: Vec<Upstream>,
    pub policies: Vec<(SecurityPolicy, PolicyVersion)>,
    pub is_canary: bool,
}

/// Error returned when compiling a [`CompiledRuntimeSnapshot`] fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum SnapshotCompileError {
    #[error(transparent)]
    Router(#[from] RouterCompileError),
    #[error(transparent)]
    TrustedProxy(#[from] TrustedProxyCompileError),
    #[error(transparent)]
    Policy(#[from] PolicyLifecycleError),
    #[error("policy version {version_id} does not belong to policy {policy_id}")]
    PolicyVersionMismatch {
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
    },
    #[error("duplicate upstream id {0}")]
    DuplicateUpstream(UpstreamId),
    #[error("duplicate security policy id {0}")]
    DuplicatePolicy(SecurityPolicyId),
    #[error(
        "canary policy version {version_id} (policy {policy_id}) cannot be compiled into a non-canary snapshot"
    )]
    CanaryPolicyInNonCanarySnapshot {
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
    },
    #[error("canonical snapshot serialization failed: {0}")]
    Serialization(String),
}

#[derive(Serialize)]
struct CanonicalDigestInput<'a> {
    is_canary: bool,
    listeners: &'a BTreeMap<ListenerId, &'a ListenerRuntimePolicy>,
    trusted_proxies: &'a BTreeMap<TrustedProxyId, &'a TrustedProxy>,
    upstreams: &'a BTreeMap<UpstreamId, Upstream>,
    applications: &'a BTreeMap<ApplicationId, &'a Application>,
    routes: &'a BTreeMap<RouteId, &'a Route>,
    policy_versions: &'a BTreeMap<SecurityPolicyId, PolicyVersionId>,
    policy_digests: &'a BTreeMap<SecurityPolicyId, Sha256Digest>,
}

/// Compiler producing immutable [`CompiledRuntimeSnapshot`] instances.
pub struct SnapshotCompiler;

impl SnapshotCompiler {
    /// Compiles and validates a candidate runtime snapshot.
    pub fn compile(
        input: SnapshotCompileInput,
        generation: u64,
        compiled_at: Timestamp,
    ) -> Result<CompiledRuntimeSnapshot, SnapshotCompileError> {
        let mut upstreams = BTreeMap::new();
        for up in input.upstreams {
            let up_id = up.id;
            if upstreams.insert(up_id, up).is_some() {
                return Err(SnapshotCompileError::DuplicateUpstream(up_id));
            }
        }
        let known_upstreams: BTreeSet<UpstreamId> = upstreams.keys().copied().collect();

        let router = CompiledRouter::compile(&input.applications, &input.routes, &known_upstreams)?;
        let trusted_proxies =
            CompiledTrustedProxyMap::compile(&input.listeners, &input.trusted_proxies)?;

        // Validate policies, check for duplicates, and run same-scope conflict detection.
        let mut seen_policies = BTreeSet::new();
        let mut conflict_inputs: Vec<(PolicyScope, &PolicyVersion)> =
            Vec::with_capacity(input.policies.len());
        for (policy, version) in &input.policies {
            if version.policy_id != policy.id {
                return Err(SnapshotCompileError::PolicyVersionMismatch {
                    policy_id: policy.id,
                    version_id: version.id,
                });
            }
            if !seen_policies.insert(policy.id) {
                return Err(SnapshotCompileError::DuplicatePolicy(policy.id));
            }
            if !input.is_canary && version.lifecycle_state == PolicyLifecycleState::Canary {
                return Err(SnapshotCompileError::CanaryPolicyInNonCanarySnapshot {
                    policy_id: policy.id,
                    version_id: version.id,
                });
            }
            validate_policy_for_scope(policy, version, &known_upstreams)?;
            conflict_inputs.push((policy.scope.clone(), version));
        }
        detect_same_scope_conflicts(&conflict_inputs).map_err(PolicyLifecycleError::from)?;

        let mut global_pinned_emergency = Vec::new();
        let mut global_rate_limits = Vec::new();
        let mut global_advisories = Vec::new();
        let mut global_terminal_policies = Vec::new();
        let mut app_policies: BTreeMap<ApplicationId, ScopedCompiledPolicies> = BTreeMap::new();
        let mut route_policies: BTreeMap<RouteId, ScopedCompiledPolicies> = BTreeMap::new();
        let mut policy_versions = BTreeMap::new();
        let mut policy_digests = BTreeMap::new();

        for (policy, version) in input.policies {
            let compiled_action = match version.action_spec.clone() {
                PolicyActionSpec::Advisory(adv) => {
                    if !matches!(
                        version.lifecycle_state,
                        PolicyLifecycleState::Canary | PolicyLifecycleState::Active
                    ) {
                        return Err(PolicyLifecycleError::Provenance(
                            ProvenanceError::NonEnforceableLifecycleState(version.lifecycle_state),
                        )
                        .into());
                    }
                    CompiledAction::Advisory(adv)
                }
                PolicyActionSpec::Enforce(hard) => {
                    let enforced = CompiledEnforcedAction::compile(&version, hard)
                        .map_err(PolicyLifecycleError::from)?;
                    CompiledAction::Enforced(enforced)
                }
            };

            policy_versions.insert(policy.id, version.id);
            policy_digests.insert(policy.id, version.content_digest);

            let compiled = CompiledPolicy {
                policy_id: policy.id,
                version_id: version.id,
                scope: policy.scope.clone(),
                priority: version.priority,
                conditions: version.conditions,
                action: compiled_action,
                effective_from: version.effective_from,
                expires_at: version.expires_at,
            };

            match policy.scope {
                PolicyScope::Global => match &compiled.action {
                    CompiledAction::Advisory(_) => global_advisories.push(compiled),
                    CompiledAction::Enforced(enforced) => match enforced.action() {
                        HardEnforcementActionSpec::Deny {
                            pinned_emergency: true,
                            ..
                        }
                        | HardEnforcementActionSpec::TemporaryRestriction {
                            pinned_emergency: true,
                            ..
                        } => global_pinned_emergency.push(compiled),
                        HardEnforcementActionSpec::RateLimit { .. } => {
                            global_rate_limits.push(compiled);
                        }
                        HardEnforcementActionSpec::Allow
                        | HardEnforcementActionSpec::Deny {
                            pinned_emergency: false,
                            ..
                        }
                        | HardEnforcementActionSpec::TemporaryRestriction {
                            pinned_emergency: false,
                            ..
                        } => global_terminal_policies.push(compiled),
                        HardEnforcementActionSpec::RerouteToPool { .. } => {
                            // Already rejected by validate_policy_for_scope above.
                            return Err(PolicyLifecycleError::RerouteForbiddenAtGlobalScope {
                                policy_id: policy.id,
                            }
                            .into());
                        }
                    },
                },
                PolicyScope::Application(app_id) => {
                    insert_scoped(app_policies.entry(app_id).or_default(), compiled);
                }
                PolicyScope::Route(route_id) => {
                    insert_scoped(route_policies.entry(route_id).or_default(), compiled);
                }
            }
        }

        sort_policies(&mut global_pinned_emergency);
        sort_policies(&mut global_rate_limits);
        sort_policies(&mut global_advisories);
        sort_policies(&mut global_terminal_policies);
        for bucket in app_policies.values_mut() {
            sort_scoped(bucket);
        }
        for bucket in route_policies.values_mut() {
            sort_scoped(bucket);
        }

        let listener_map: BTreeMap<ListenerId, &ListenerRuntimePolicy> =
            input.listeners.iter().map(|l| (l.listener_id, l)).collect();
        let trusted_proxy_map: BTreeMap<TrustedProxyId, &TrustedProxy> =
            input.trusted_proxies.iter().map(|p| (p.id, p)).collect();
        let app_map: BTreeMap<ApplicationId, &Application> =
            input.applications.iter().map(|a| (a.id, a)).collect();
        let route_map: BTreeMap<RouteId, &Route> = input.routes.iter().map(|r| (r.id, r)).collect();

        let digest_payload = serde_json::to_vec(&CanonicalDigestInput {
            is_canary: input.is_canary,
            listeners: &listener_map,
            trusted_proxies: &trusted_proxy_map,
            upstreams: &upstreams,
            applications: &app_map,
            routes: &route_map,
            policy_versions: &policy_versions,
            policy_digests: &policy_digests,
        })
        .map_err(|e| SnapshotCompileError::Serialization(e.to_string()))?;

        let mut hasher = Sha256::new();
        hasher.update(b"ossyra.snapshot.v1\0");
        hasher.update(&digest_payload);
        let digest = Sha256Digest::from_bytes(hasher.finalize().into());

        let metadata = SnapshotMetadata {
            snapshot_id: SnapshotId::new(),
            generation,
            digest,
            compiled_at,
            is_canary: input.is_canary,
            policy_versions,
        };

        Ok(CompiledRuntimeSnapshot {
            metadata,
            router,
            trusted_proxies,
            upstreams,
            global_pinned_emergency,
            global_rate_limits,
            global_advisories,
            global_terminal_policies,
            app_policies,
            route_policies,
        })
    }
}

fn insert_scoped(bucket: &mut ScopedCompiledPolicies, compiled: CompiledPolicy) {
    match &compiled.action {
        CompiledAction::Advisory(_) => bucket.advisories.push(compiled),
        CompiledAction::Enforced(enforced) => match enforced.action() {
            HardEnforcementActionSpec::RateLimit { .. } => bucket.rate_limits.push(compiled),
            HardEnforcementActionSpec::Allow
            | HardEnforcementActionSpec::Deny { .. }
            | HardEnforcementActionSpec::TemporaryRestriction { .. }
            | HardEnforcementActionSpec::RerouteToPool { .. } => bucket.terminal.push(compiled),
        },
    }
}

fn sort_scoped(bucket: &mut ScopedCompiledPolicies) {
    sort_policies(&mut bucket.terminal);
    sort_policies(&mut bucket.rate_limits);
    sort_policies(&mut bucket.advisories);
}

fn sort_policies(list: &mut [CompiledPolicy]) {
    list.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.policy_id.cmp(&b.policy_id))
    });
}

/// Error returned by [`SnapshotPublisher`] rollback operations.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum SnapshotRollbackError {
    #[error("target snapshot {0} not found in LKG history ring")]
    SnapshotNotFound(SnapshotId),
    #[error("target snapshot {0} is a canary snapshot and cannot be used for emergency rollback")]
    CannotRollbackToCanary(SnapshotId),
    #[error("no verified non-canary LKG snapshot available for rollback")]
    NoLkgAvailable,
}

/// Wait-free data-plane snapshot reader backed by `ArcSwap`.
#[derive(Clone, Debug)]
pub struct SnapshotReader {
    live: Arc<ArcSwap<CompiledRuntimeSnapshot>>,
}

impl SnapshotReader {
    /// Wait-free snapshot load returning an owned `Arc`.
    #[must_use]
    pub fn load(&self) -> Arc<CompiledRuntimeSnapshot> {
        self.live.load_full()
    }
}

#[derive(Debug)]
struct PublisherState {
    next_generation: u64,
    /// Bounded ring buffer of *prior* verified non-canary LKG snapshots (oldest at front,
    /// most-recent at back; never evicted by canaries and never contains rolled-back snapshots).
    lkg_ring: VecDeque<Arc<CompiledRuntimeSnapshot>>,
    /// Bounded set of recent canary snapshot IDs so rollback attempts return `CannotRollbackToCanary`.
    recent_canary_ids: VecDeque<SnapshotId>,
    max_lkg_history: usize,
}

/// Serialized control-plane snapshot publisher with bounded LKG ring buffer and monotonic generations.
#[derive(Debug)]
pub struct SnapshotPublisher {
    live: Arc<ArcSwap<CompiledRuntimeSnapshot>>,
    state: Mutex<PublisherState>,
}

impl SnapshotPublisher {
    /// Creates a new publisher initialized with `initial` (assigned generation `1`).
    #[must_use]
    pub fn new(mut initial: CompiledRuntimeSnapshot, max_lkg_history: usize) -> Self {
        let cap = max_lkg_history.max(1);
        initial.metadata.generation = 1;
        let initial_arc = Arc::new(initial);
        let lkg_ring = VecDeque::with_capacity(cap);
        let mut recent_canary_ids = VecDeque::with_capacity(cap);
        if initial_arc.metadata.is_canary {
            recent_canary_ids.push_back(initial_arc.metadata.snapshot_id);
        }

        Self {
            live: Arc::new(ArcSwap::new(initial_arc)),
            state: Mutex::new(PublisherState {
                next_generation: 2,
                lkg_ring,
                recent_canary_ids,
                max_lkg_history: cap,
            }),
        }
    }

    /// Returns a wait-free [`SnapshotReader`] handle sharing the live snapshot pointer.
    #[must_use]
    pub fn reader(&self) -> SnapshotReader {
        SnapshotReader {
            live: Arc::clone(&self.live),
        }
    }

    /// Publishes a newly compiled snapshot with the next strictly monotonic generation.
    pub fn publish(&self, mut snapshot: CompiledRuntimeSnapshot) -> Arc<CompiledRuntimeSnapshot> {
        let mut guard = self.state.lock().expect("SnapshotPublisher mutex poisoned");
        let prev_live = self.live.load_full();
        if !prev_live.metadata.is_canary {
            if guard.lkg_ring.len() >= guard.max_lkg_history {
                guard.lkg_ring.pop_front();
            }
            guard.lkg_ring.push_back(prev_live);
        }

        let gen_num = guard.next_generation;
        guard.next_generation = guard.next_generation.saturating_add(1);
        snapshot.metadata.generation = gen_num;

        let arc = Arc::new(snapshot);
        if arc.metadata.is_canary {
            if guard.recent_canary_ids.len() >= guard.max_lkg_history {
                guard.recent_canary_ids.pop_front();
            }
            guard.recent_canary_ids.push_back(arc.metadata.snapshot_id);
        }
        self.live.store(Arc::clone(&arc));
        arc
    }

    /// Emergency rollback to a verified non-canary snapshot in the LKG ring, minting a new
    /// strictly monotonic generation and discarding newer failed snapshots from the rollback ring.
    pub fn emergency_rollback_to_snapshot(
        &self,
        target_snapshot_id: SnapshotId,
    ) -> Result<Arc<CompiledRuntimeSnapshot>, SnapshotRollbackError> {
        let mut guard = self.state.lock().expect("SnapshotPublisher mutex poisoned");

        if guard.recent_canary_ids.contains(&target_snapshot_id) {
            return Err(SnapshotRollbackError::CannotRollbackToCanary(
                target_snapshot_id,
            ));
        }

        let pos = guard
            .lkg_ring
            .iter()
            .rposition(|s| s.metadata.snapshot_id == target_snapshot_id)
            .ok_or(SnapshotRollbackError::SnapshotNotFound(target_snapshot_id))?;

        let target = guard.lkg_ring[pos].clone();
        // Truncate `target` and any newer snapshots after it so subsequent rollbacks only step
        // further backward and never roll forward into discarded snapshots.
        guard.lkg_ring.truncate(pos);

        let mut cloned = (*target).clone();
        let gen_num = guard.next_generation;
        guard.next_generation = guard.next_generation.saturating_add(1);
        cloned.metadata.generation = gen_num;

        let arc = Arc::new(cloned);
        self.live.store(Arc::clone(&arc));
        Ok(arc)
    }

    /// Rolls back to the most recent prior verified non-canary snapshot, minting a new
    /// strictly monotonic generation without rolling forward on repeated calls.
    pub fn rollback_to_latest_lkg(
        &self,
    ) -> Result<Arc<CompiledRuntimeSnapshot>, SnapshotRollbackError> {
        let mut guard = self.state.lock().expect("SnapshotPublisher mutex poisoned");
        let target = guard
            .lkg_ring
            .pop_back()
            .ok_or(SnapshotRollbackError::NoLkgAvailable)?;

        let mut cloned = (*target).clone();
        let gen_num = guard.next_generation;
        guard.next_generation = guard.next_generation.saturating_add(1);
        cloned.metadata.generation = gen_num;

        let arc = Arc::new(cloned);
        self.live.store(Arc::clone(&arc));
        Ok(arc)
    }

    /// Returns the number of prior verified non-canary LKG snapshots currently retained in the ring.
    #[must_use]
    pub fn lkg_len(&self) -> usize {
        self.state
            .lock()
            .expect("SnapshotPublisher mutex poisoned")
            .lkg_ring
            .len()
    }
}
