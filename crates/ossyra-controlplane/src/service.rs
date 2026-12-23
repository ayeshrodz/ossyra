//! Control-plane orchestration service owning SQLite storage, snapshot publisher,
//! optional TLS reloader, health view, policy lifecycle, and background telemetry ingestion.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use ossyra_domain::{
    ActorRef, Application, ApplicationId, ApprovalRecord, BootstrapConfig, ConfigOrigin,
    HardEnforcementActionSpec, IntelligenceEgressMode, PolicyActionSpec, PolicyLifecycleState,
    PolicyVersion, PolicyVersionId, Provenance, Route, RouteId, SecurityPolicy, SecurityPolicyId,
    TelemetryDropSummary, Timestamp, TlsReloader, Upstream, UpstreamId,
};
use ossyra_policy::{
    PolicyLifecycleError, SnapshotMetadata, SnapshotPublisher, SnapshotReader, TransitionContext,
    detect_same_scope_conflicts, validate_policy_for_scope, validate_transition,
};
use ossyra_storage::{
    AuditChainStatus, NewAuditEntry, SqliteStorage, StorageError, StoredAuditRecord,
    StoredSecurityEvent,
};
use ossyra_telemetry::{DataPlaneHealthView, SecurityEvent, TelemetryConsumer};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::compiler::{CompilerError, ControlPlaneCompiler, commit_tls_bundles, stage_tls_bundles};
use crate::config_loader::{
    ConfigError, StaticProxyConfig, check_external_intelligence_egress, validate_and_merge_config,
    validate_intelligence_egress_mutation, validate_listener_bootstrap_immutability,
};
use crate::openapi::{ImportedApiSpec, OpenApiError, parse_openapi_json};

const DEFAULT_LKG_HISTORY: usize = 8;
const TELEMETRY_BATCH_SIZE: usize = 128;

/// Unified control-plane service error.
#[derive(Debug, Error)]
pub enum ControlPlaneError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Compiler(#[from] CompilerError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    PolicyLifecycle(#[from] PolicyLifecycleError),
    #[error("cannot mutate static {kind} '{id}' via dynamic API")]
    StaticOwnershipConflict { kind: &'static str, id: String },
    #[error("{kind} '{id}' not found")]
    NotFound { kind: &'static str, id: String },
    #[error(
        "rolling back pinned emergency policy '{policy_id}' requires confirm_unpin_emergency = true"
    )]
    PinnedEmergencyRollbackRequiresConfirmation { policy_id: SecurityPolicyId },
    #[error("policy '{policy_id}' has no active or canary version to roll back")]
    NothingToRollback { policy_id: SecurityPolicyId },
    #[error("invalid policy lifecycle operation: {0}")]
    InvalidPolicyMutation(&'static str),
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Error returned by [`ControlPlaneService::import_openapi_spec`].
#[derive(Debug, Error)]
pub enum OpenApiImportError {
    #[error(transparent)]
    OpenApi(#[from] OpenApiError),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Counts of active inventory entities tracked by the control plane.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InventoryCounts {
    pub applications: usize,
    pub routes: usize,
    pub upstreams: usize,
    pub security_policies: usize,
}

/// Lock-free atomic counters for background telemetry consumer ingestion.
#[derive(Debug, Default)]
pub struct TelemetryAggregationCounters {
    pub traffic_events_processed: AtomicU64,
    pub security_events_processed: AtomicU64,
    pub security_events_persisted: AtomicU64,
}

/// Point-in-time snapshot of [`TelemetryAggregationCounters`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TelemetryIngestedSnapshot {
    pub traffic_events_processed: u64,
    pub security_events_processed: u64,
    pub security_events_persisted: u64,
}

/// Live control-plane & data-plane status summary for `/status` and CLI.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ControlPlaneStatus {
    pub snapshot_generation: u64,
    pub active_connections: u64,
    pub telemetry_drops: TelemetryDropSummary,
    pub audit_chain: AuditChainStatus,
    pub inventory: InventoryCounts,
    pub intelligence_egress: IntelligenceEgressMode,
    pub telemetry_ingested: TelemetryIngestedSnapshot,
}

/// Handle to a running background [`TelemetryConsumer`] ingestion task with graceful shutdown.
#[derive(Debug)]
pub struct TelemetryConsumerHandle {
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl TelemetryConsumerHandle {
    /// Signals graceful shutdown and awaits final drain of buffered telemetry events.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
    }
}

/// Central control-plane service coordinating config, SQLite, audit log, policy lifecycle,
/// TLS reloads, and snapshot publication.
pub struct ControlPlaneService {
    bootstrap: BootstrapConfig,
    static_config: Mutex<StaticProxyConfig>,
    storage: Arc<Mutex<SqliteStorage>>,
    publisher: Arc<SnapshotPublisher>,
    tls_reloader: Option<Arc<dyn TlsReloader>>,
    health_view: DataPlaneHealthView,
    tx_lock: Mutex<()>,
    telemetry_stats: Arc<TelemetryAggregationCounters>,
}

impl ControlPlaneService {
    /// Bootstraps the control plane, validating initial static + persisted dynamic config,
    /// staging/committing initial TLS certificates (if configured), and publishing Generation 1.
    pub fn bootstrap(
        bootstrap: BootstrapConfig,
        static_config: StaticProxyConfig,
        storage: SqliteStorage,
        tls_reloader: Option<Arc<dyn TlsReloader>>,
        health_view: DataPlaneHealthView,
    ) -> Result<Self, ControlPlaneError> {
        let dyn_apps = storage.list_applications()?;
        let dyn_routes = storage.list_routes()?;
        let dyn_upstreams = storage.list_upstreams()?;
        let inventory = validate_and_merge_config(
            &bootstrap,
            &static_config,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (active_policies, is_canary) = collect_enforceable_policies(&storage)?;

        // Stage initial TLS bundles before compiling Generation 1.
        let staged_bundles = stage_tls_bundles(&inventory.listeners, tls_reloader.as_ref())?;

        let initial_snapshot = ControlPlaneCompiler::compile(
            inventory,
            active_policies,
            &storage,
            is_canary,
            1,
            now_timestamp(),
        )?;

        let publisher = Arc::new(SnapshotPublisher::new(
            initial_snapshot,
            DEFAULT_LKG_HISTORY,
        ));
        health_view.set_snapshot_generation(1);

        commit_tls_bundles(staged_bundles, tls_reloader.as_ref());

        Ok(Self {
            bootstrap,
            static_config: Mutex::new(static_config),
            storage: Arc::new(Mutex::new(storage)),
            publisher,
            tls_reloader,
            health_view,
            tx_lock: Mutex::new(()),
            telemetry_stats: Arc::new(TelemetryAggregationCounters::default()),
        })
    }

    /// Returns a wait-free [`SnapshotReader`] for the data plane.
    #[must_use]
    pub fn snapshot_reader(&self) -> SnapshotReader {
        self.publisher.reader()
    }

    /// Returns a clone of the [`DataPlaneHealthView`].
    #[must_use]
    pub fn health_view(&self) -> DataPlaneHealthView {
        self.health_view.clone()
    }

    /// Returns the startup-only [`BootstrapConfig`].
    #[must_use]
    pub fn bootstrap_config(&self) -> &BootstrapConfig {
        &self.bootstrap
    }

    /// Enforces Decision D-09: rejects runtime mutations to `intelligence.egress`.
    pub fn attempt_set_intelligence_egress(
        &self,
        requested: IntelligenceEgressMode,
    ) -> Result<(), ControlPlaneError> {
        Ok(validate_intelligence_egress_mutation(
            &self.bootstrap,
            requested,
        )?)
    }

    /// Enforces Decision D-09: blocks external intelligence egress unless `RemoteAllowed`.
    pub fn check_external_intelligence_egress(&self) -> Result<(), ControlPlaneError> {
        Ok(check_external_intelligence_egress(&self.bootstrap)?)
    }

    /// Reloads static proxy configuration with listener bootstrap immutability validation,
    /// two-phase TLS staging, fail-closed audit append BEFORE snapshot publication, and atomic swap.
    pub fn reload_static_config(
        &self,
        actor: &ActorRef,
        new_static: StaticProxyConfig,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let current_static = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        validate_listener_bootstrap_immutability(&current_static.listeners, &new_static.listeners)?;

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let dyn_apps = storage.list_applications()?;
        let dyn_routes = storage.list_routes()?;
        let dyn_upstreams = storage.list_upstreams()?;

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &new_static,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        // Fail-closed order (HIGH-03):
        // 1. Stage TLS bundles (dropped uncommitted on any subsequent error)
        // 2. Compile candidate snapshot
        // 3. Append 'config.static.reload' audit record
        // 4. Publish snapshot, update static_config, and update health view
        // 5. Commit staged TLS bundles
        let staged_bundles = stage_tls_bundles(&inventory.listeners, self.tls_reloader.as_ref())?;
        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        let candidate_snapshot_id = compiled.metadata.snapshot_id;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "config.static.reload".to_owned(),
            target_kind: "static_config".to_owned(),
            target_id: candidate_snapshot_id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "snapshot_id": candidate_snapshot_id.to_string(),
                "digest": compiled.metadata.digest.to_string(),
            })
            .to_string(),
        })?;

        let published = self.publisher.publish(compiled);
        *self
            .static_config
            .lock()
            .expect("static_config lock poisoned") = new_static;
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        commit_tls_bundles(staged_bundles, self.tls_reloader.as_ref());

        Ok(published.metadata.clone())
    }

    /// Creates or updates a dynamic [`Application`], appends an audit record, and publishes a new snapshot.
    pub fn upsert_dynamic_application(
        &self,
        actor: &ActorRef,
        app: Application,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        if !matches!(app.origin, ConfigOrigin::DynamicApi) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "application",
                id: app.id.to_string(),
            });
        }
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        if static_cfg
            .applications
            .iter()
            .any(|a| a.id == app.id || a.slug == app.slug)
        {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "application",
                id: app.slug.clone(),
            });
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let mut dyn_apps = storage.list_applications()?;
        dyn_apps.retain(|a| a.id != app.id);
        dyn_apps.push(app.clone());
        let dyn_routes = storage.list_routes()?;
        let dyn_upstreams = storage.list_upstreams()?;

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        // Compile candidate snapshot BEFORE persisting to SQLite so invalid state never mutates DB or LKG.
        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        storage.upsert_application(&app)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "application.upsert".to_owned(),
            target_kind: "application".to_owned(),
            target_id: app.id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({ "slug": app.slug }).to_string(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Deletes a dynamic [`Application`], appends an audit record, and publishes a new snapshot.
    pub fn delete_dynamic_application(
        &self,
        actor: &ActorRef,
        id: ApplicationId,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        if static_cfg.applications.iter().any(|a| a.id == id) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "application",
                id: id.to_string(),
            });
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let Some(_) = storage.get_application(id)? else {
            return Err(ControlPlaneError::NotFound {
                kind: "application",
                id: id.to_string(),
            });
        };

        let mut dyn_apps = storage.list_applications()?;
        dyn_apps.retain(|a| a.id != id);
        let mut dyn_routes = storage.list_routes()?;
        dyn_routes.retain(|r| r.application_id != id);
        let dyn_upstreams = storage.list_upstreams()?;

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        storage.delete_application(id)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "application.delete".to_owned(),
            target_kind: "application".to_owned(),
            target_id: id.to_string(),
            timestamp: now_timestamp(),
            payload_json: "{}".to_owned(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Creates or updates a dynamic [`Upstream`], appends an audit record, and publishes a new snapshot.
    pub fn upsert_dynamic_upstream(
        &self,
        actor: &ActorRef,
        upstream: Upstream,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        if !matches!(upstream.origin, ConfigOrigin::DynamicApi) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "upstream",
                id: upstream.id.to_string(),
            });
        }
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        if static_cfg
            .upstreams
            .iter()
            .any(|u| u.id == upstream.id || u.name == upstream.name)
        {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "upstream",
                id: upstream.name.clone(),
            });
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let dyn_apps = storage.list_applications()?;
        let dyn_routes = storage.list_routes()?;
        let mut dyn_upstreams = storage.list_upstreams()?;
        dyn_upstreams.retain(|u| u.id != upstream.id);
        dyn_upstreams.push(upstream.clone());

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        storage.upsert_upstream(&upstream)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "upstream.upsert".to_owned(),
            target_kind: "upstream".to_owned(),
            target_id: upstream.id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({ "name": upstream.name }).to_string(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Deletes a dynamic [`Upstream`], appends an audit record, and publishes a new snapshot.
    pub fn delete_dynamic_upstream(
        &self,
        actor: &ActorRef,
        id: UpstreamId,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        if static_cfg.upstreams.iter().any(|u| u.id == id) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "upstream",
                id: id.to_string(),
            });
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let Some(_) = storage.get_upstream(id)? else {
            return Err(ControlPlaneError::NotFound {
                kind: "upstream",
                id: id.to_string(),
            });
        };

        let dyn_apps = storage.list_applications()?;
        let dyn_routes = storage.list_routes()?;
        let mut dyn_upstreams = storage.list_upstreams()?;
        dyn_upstreams.retain(|u| u.id != id);

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        storage.delete_upstream(id)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "upstream.delete".to_owned(),
            target_kind: "upstream".to_owned(),
            target_id: id.to_string(),
            timestamp: now_timestamp(),
            payload_json: "{}".to_owned(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Creates or updates a dynamic [`Route`], appends an audit record, and publishes a new snapshot.
    pub fn upsert_dynamic_route(
        &self,
        actor: &ActorRef,
        route: Route,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        if !matches!(route.origin, ConfigOrigin::DynamicApi) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "route",
                id: route.id.to_string(),
            });
        }
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        if static_cfg.routes.iter().any(|r| r.id == route.id) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "route",
                id: route.id.to_string(),
            });
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let dyn_apps = storage.list_applications()?;
        let mut dyn_routes = storage.list_routes()?;
        dyn_routes.retain(|r| r.id != route.id);
        dyn_routes.push(route.clone());
        let dyn_upstreams = storage.list_upstreams()?;

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        storage.upsert_route(&route)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "route.upsert".to_owned(),
            target_kind: "route".to_owned(),
            target_id: route.id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "name": route.name,
                "application_id": route.application_id.to_string(),
                "upstream_id": route.upstream_id.to_string(),
            })
            .to_string(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Deletes a dynamic [`Route`], appends an audit record, and publishes a new snapshot.
    pub fn delete_dynamic_route(
        &self,
        actor: &ActorRef,
        id: RouteId,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        if static_cfg.routes.iter().any(|r| r.id == id) {
            return Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "route",
                id: id.to_string(),
            });
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let Some(_) = storage.get_route(id)? else {
            return Err(ControlPlaneError::NotFound {
                kind: "route",
                id: id.to_string(),
            });
        };

        let dyn_apps = storage.list_applications()?;
        let mut dyn_routes = storage.list_routes()?;
        dyn_routes.retain(|r| r.id != id);
        let dyn_upstreams = storage.list_upstreams()?;

        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;
        let (policies, is_canary) = collect_enforceable_policies(&storage)?;

        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            is_canary,
            0,
            now_timestamp(),
        )?;

        storage.delete_route(id)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "route.delete".to_owned(),
            target_kind: "route".to_owned(),
            target_id: id.to_string(),
            timestamp: now_timestamp(),
            payload_json: "{}".to_owned(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Proposes a new [`SecurityPolicy`] and initial [`PolicyVersion`] (`Proposed`).
    ///
    /// Enforces `version.policy_id == policy.id`, `version.lifecycle_state == Proposed`,
    /// `version.approval.is_none()`, and all live version pointers on `policy` are `None`.
    /// Refuses overwriting an existing [`SecurityPolicy`] that already has live pointers.
    pub fn propose_policy(
        &self,
        actor: &ActorRef,
        policy: SecurityPolicy,
        version: PolicyVersion,
    ) -> Result<StoredAuditRecord, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        if version.policy_id != policy.id {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "PolicyVersion.policy_id must match SecurityPolicy.id",
            ));
        }
        if version.lifecycle_state != PolicyLifecycleState::Proposed {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "proposed PolicyVersion must start in PolicyLifecycleState::Proposed",
            ));
        }
        if version.approval.is_some() {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "proposed PolicyVersion must not carry a pre-attached ApprovalRecord",
            ));
        }
        if policy.active_version_id.is_some()
            || policy.canary_version_id.is_some()
            || policy.last_known_good_version_id.is_some()
        {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "proposed SecurityPolicy must have active/canary/LKG version pointers set to None",
            ));
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        if let Some(existing) = storage.get_security_policy(policy.id)?
            && (existing.active_version_id.is_some()
                || existing.canary_version_id.is_some()
                || existing.last_known_good_version_id.is_some())
        {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "cannot overwrite an existing SecurityPolicy with live version pointers via propose_policy",
            ));
        }

        storage.upsert_security_policy(&policy)?;
        storage.insert_policy_version(&version)?;
        let rec = storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "policy.propose".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: version.id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "policy_id": policy.id.to_string(),
                "version": version.version,
                "provenance": version.provenance,
            })
            .to_string(),
        })?;
        Ok(rec)
    }

    /// Proposes a new [`PolicyVersion`] (`Proposed`, no pre-attached approval) for an existing
    /// [`SecurityPolicy`] without modifying its live version pointers.
    pub fn propose_policy_version(
        &self,
        actor: &ActorRef,
        policy_id: SecurityPolicyId,
        version: PolicyVersion,
    ) -> Result<StoredAuditRecord, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        if version.policy_id != policy_id {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "PolicyVersion.policy_id must match target policy_id",
            ));
        }
        if version.lifecycle_state != PolicyLifecycleState::Proposed {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "proposed PolicyVersion must start in PolicyLifecycleState::Proposed",
            ));
        }
        if version.approval.is_some() {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "proposed PolicyVersion must not carry a pre-attached ApprovalRecord",
            ));
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let _policy =
            storage
                .get_security_policy(policy_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "security_policy",
                    id: policy_id.to_string(),
                })?;
        storage.insert_policy_version(&version)?;
        let rec = storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "policy.propose_version".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: version.id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "policy_id": policy_id.to_string(),
                "version": version.version,
                "provenance": version.provenance,
            })
            .to_string(),
        })?;
        Ok(rec)
    }

    /// Validates a `Proposed` policy version against current inventory and active policies,
    /// advancing it to `AwaitingApproval`.
    pub fn validate_policy(
        &self,
        actor: &ActorRef,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
    ) -> Result<StoredAuditRecord, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        let mut storage = self.storage.lock().expect("storage lock poisoned");

        let policy =
            storage
                .get_security_policy(policy_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "security_policy",
                    id: policy_id.to_string(),
                })?;
        let version =
            storage
                .get_policy_version(version_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "policy_version",
                    id: version_id.to_string(),
                })?;
        if version.policy_id != policy_id {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "PolicyVersion.policy_id does not match policy_id",
            ));
        }

        let ctx = TransitionContext {
            risk_class: policy.risk_class,
            provenance: version.provenance,
            approval: version.approval.as_ref(),
            automation_envelope_matched: false,
            confirm_direct_activation: false,
        };
        validate_transition(
            version.lifecycle_state,
            PolicyLifecycleState::Validating,
            &ctx,
        )?;

        let mut known_upstreams: BTreeSet<UpstreamId> =
            static_cfg.upstreams.iter().map(|u| u.id).collect();
        for up in storage.list_upstreams()? {
            known_upstreams.insert(up.id);
        }
        validate_policy_for_scope(&policy, &version, &known_upstreams)?;

        // Check same-scope conflicts against currently active/canary policies.
        let (existing_active, _) = collect_enforceable_policies(&storage)?;
        let mut conflict_check: Vec<_> = existing_active
            .iter()
            .filter(|(p, _)| p.id != policy_id)
            .map(|(p, v)| (p.scope.clone(), v))
            .collect();
        conflict_check.push((policy.scope.clone(), &version));
        detect_same_scope_conflicts(&conflict_check).map_err(PolicyLifecycleError::from)?;

        validate_transition(
            PolicyLifecycleState::Validating,
            PolicyLifecycleState::Simulating,
            &ctx,
        )?;
        validate_transition(
            PolicyLifecycleState::Simulating,
            PolicyLifecycleState::AwaitingApproval,
            &ctx,
        )?;

        storage.update_policy_version_lifecycle(
            version_id,
            PolicyLifecycleState::AwaitingApproval,
            None,
        )?;
        let rec = storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "policy.validate".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: version_id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "policy_id": policy_id.to_string(),
                "next_state": "AwaitingApproval",
            })
            .to_string(),
        })?;
        Ok(rec)
    }

    /// Records audited approval for a policy version, attaching an [`ApprovalRecord`] backed by
    /// a real persisted SHA-256 [`StoredAuditRecord`].
    ///
    /// Pre-validates `version.policy_id == policy_id`, `lifecycle_state == AwaitingApproval`,
    /// `version.approval.is_none()`, non-empty rationale/actor, and human actor kind allowlist
    /// (`operator` | `human` | `admin`) for `Inferred`/`Imported` policies BEFORE appending the
    /// audit record.
    pub fn approve_policy(
        &self,
        actor: &ActorRef,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        rationale: impl Into<String>,
    ) -> Result<(ApprovalRecord, StoredAuditRecord), ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let rationale = rationale.into();
        if actor.kind.trim().is_empty() || actor.id.trim().is_empty() {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "approving actor kind and id must be non-empty",
            ));
        }
        if rationale.trim().is_empty() {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "approval rationale must be non-empty",
            ));
        }

        let mut storage = self.storage.lock().expect("storage lock poisoned");

        let _policy =
            storage
                .get_security_policy(policy_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "security_policy",
                    id: policy_id.to_string(),
                })?;
        let version =
            storage
                .get_policy_version(version_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "policy_version",
                    id: version_id.to_string(),
                })?;
        if version.policy_id != policy_id {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "PolicyVersion.policy_id does not match policy_id",
            ));
        }
        if version.lifecycle_state != PolicyLifecycleState::AwaitingApproval {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "policy version must be in PolicyLifecycleState::AwaitingApproval to be approved",
            ));
        }
        if version.approval.is_some() {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "policy version already has an attached ApprovalRecord",
            ));
        }
        if matches!(
            version.provenance,
            Provenance::Inferred | Provenance::Imported
        ) {
            let kind_lower = actor.kind.trim().to_ascii_lowercase();
            if !matches!(kind_lower.as_str(), "operator" | "human" | "admin") {
                return Err(ControlPlaneError::InvalidPolicyMutation(
                    "Inferred/Imported policies require human actor kind ('operator', 'human', or 'admin')",
                ));
            }
        }

        let approved_at = now_timestamp();
        let audit_rec = storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "policy.approve".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: version_id.to_string(),
            timestamp: approved_at,
            payload_json: serde_json::json!({
                "policy_id": policy_id.to_string(),
                "rationale": rationale,
            })
            .to_string(),
        })?;

        let approval = ApprovalRecord {
            approved_by: actor.clone(),
            approval_audit_id: audit_rec.id,
            approved_at,
            rationale,
        };

        storage.update_policy_version_lifecycle(
            version_id,
            version.lifecycle_state,
            Some(approval.clone()),
        )?;

        Ok((approval, audit_rec))
    }

    /// Activates a policy version (`Canary` or `Active`), verifying transition rules and
    /// approval audit existence before publishing a new monotonic snapshot.
    pub fn activate_policy(
        &self,
        actor: &ActorRef,
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        as_canary: bool,
        confirm_direct_activation: bool,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        let mut storage = self.storage.lock().expect("storage lock poisoned");

        let mut policy =
            storage
                .get_security_policy(policy_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "security_policy",
                    id: policy_id.to_string(),
                })?;
        let mut version =
            storage
                .get_policy_version(version_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "policy_version",
                    id: version_id.to_string(),
                })?;
        if version.policy_id != policy_id {
            return Err(ControlPlaneError::InvalidPolicyMutation(
                "PolicyVersion.policy_id does not match policy_id",
            ));
        }

        let target_state = if as_canary {
            PolicyLifecycleState::Canary
        } else {
            PolicyLifecycleState::Active
        };

        let ctx = TransitionContext {
            risk_class: policy.risk_class,
            provenance: version.provenance,
            approval: version.approval.as_ref(),
            automation_envelope_matched: false,
            confirm_direct_activation,
        };
        validate_transition(version.lifecycle_state, target_state, &ctx)?;

        version.lifecycle_state = target_state;
        if as_canary {
            policy.canary_version_id = Some(version_id);
        } else {
            if let Some(prev_active) = policy.active_version_id
                && prev_active != version_id
            {
                policy.last_known_good_version_id = Some(prev_active);
            }
            policy.active_version_id = Some(version_id);
            if policy.canary_version_id == Some(version_id) {
                policy.canary_version_id = None;
            }
        }
        policy.updated_at = now_timestamp();

        // Build candidate policy list replacing `policy_id` with the candidate version.
        let (mut policies, _) = collect_enforceable_policies(&storage)?;
        policies.retain(|(p, _)| p.id != policy_id);
        policies.push((policy.clone(), version.clone()));
        let any_canary = policies
            .iter()
            .any(|(_, v)| v.lifecycle_state == PolicyLifecycleState::Canary);

        let dyn_apps = storage.list_applications()?;
        let dyn_routes = storage.list_routes()?;
        let dyn_upstreams = storage.list_upstreams()?;
        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;

        // Compile BEFORE mutating SQLite or publishing so failures retain LKG.
        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            any_canary,
            0,
            now_timestamp(),
        )?;

        storage.update_policy_version_lifecycle(version_id, target_state, None)?;
        storage.upsert_security_policy(&policy)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: if as_canary {
                "policy.activate_canary".to_owned()
            } else {
                "policy.activate".to_owned()
            },
            target_kind: "policy_version".to_owned(),
            target_id: version_id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "policy_id": policy_id.to_string(),
                "state": target_state,
                "confirm_direct_activation": confirm_direct_activation,
            })
            .to_string(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Performs a targeted rollback of `policy_id`:
    /// - If a canary version is active (`canary_version_id.is_some()`), rolls back ONLY the
    ///   canary and preserves `active_version_id` untouched.
    /// - Otherwise, rolls back `active_version_id`, restoring `last_known_good_version_id`
    ///   (persisting its `Active` state in SQLite and clearing `last_known_good_version_id`)
    ///   or deactivating the policy if no prior LKG version existed.
    pub fn rollback_policy(
        &self,
        actor: &ActorRef,
        policy_id: SecurityPolicyId,
        confirm_unpin_emergency: bool,
    ) -> Result<SnapshotMetadata, ControlPlaneError> {
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        let mut storage = self.storage.lock().expect("storage lock poisoned");

        let mut policy =
            storage
                .get_security_policy(policy_id)?
                .ok_or_else(|| ControlPlaneError::NotFound {
                    kind: "security_policy",
                    id: policy_id.to_string(),
                })?;

        let (rolled_back_vid, restored_version, persist_restored_active) = if let Some(canary_vid) =
            policy.canary_version_id
        {
            let canary_ver = storage.get_policy_version(canary_vid)?.ok_or_else(|| {
                ControlPlaneError::NotFound {
                    kind: "policy_version",
                    id: canary_vid.to_string(),
                }
            })?;
            if is_pinned_emergency(&canary_ver) && !confirm_unpin_emergency {
                return Err(
                    ControlPlaneError::PinnedEmergencyRollbackRequiresConfirmation { policy_id },
                );
            }
            let ctx = TransitionContext {
                risk_class: policy.risk_class,
                provenance: canary_ver.provenance,
                approval: canary_ver.approval.as_ref(),
                automation_envelope_matched: false,
                confirm_direct_activation: false,
            };
            validate_transition(
                canary_ver.lifecycle_state,
                PolicyLifecycleState::RolledBack,
                &ctx,
            )?;

            // Clear ONLY canary_version_id; preserve active_version_id untouched.
            policy.canary_version_id = None;
            let preserved_active = if let Some(active_vid) = policy.active_version_id {
                storage.get_policy_version(active_vid)?
            } else {
                None
            };
            (canary_vid, preserved_active, false)
        } else {
            let active_vid = policy
                .active_version_id
                .ok_or(ControlPlaneError::NothingToRollback { policy_id })?;
            let active_ver = storage.get_policy_version(active_vid)?.ok_or_else(|| {
                ControlPlaneError::NotFound {
                    kind: "policy_version",
                    id: active_vid.to_string(),
                }
            })?;
            if is_pinned_emergency(&active_ver) && !confirm_unpin_emergency {
                return Err(
                    ControlPlaneError::PinnedEmergencyRollbackRequiresConfirmation { policy_id },
                );
            }
            let ctx = TransitionContext {
                risk_class: policy.risk_class,
                provenance: active_ver.provenance,
                approval: active_ver.approval.as_ref(),
                automation_envelope_matched: false,
                confirm_direct_activation: false,
            };
            validate_transition(
                active_ver.lifecycle_state,
                PolicyLifecycleState::RolledBack,
                &ctx,
            )?;

            let restored_lkg = if let Some(lkg_id) = policy.last_known_good_version_id {
                storage.get_policy_version(lkg_id)?.map(|mut v| {
                    v.lifecycle_state = PolicyLifecycleState::Active;
                    v
                })
            } else {
                None
            };
            policy.active_version_id = restored_lkg.as_ref().map(|v| v.id);
            policy.last_known_good_version_id = None;
            (active_vid, restored_lkg, true)
        };

        policy.updated_at = now_timestamp();

        let (mut policies, _) = collect_enforceable_policies(&storage)?;
        policies.retain(|(p, _)| p.id != policy_id);
        let restored_vid = restored_version.as_ref().map(|v| v.id);
        if let Some(restored_ver) = restored_version {
            policies.push((policy.clone(), restored_ver));
        }
        let any_canary = policies
            .iter()
            .any(|(_, v)| v.lifecycle_state == PolicyLifecycleState::Canary);

        let dyn_apps = storage.list_applications()?;
        let dyn_routes = storage.list_routes()?;
        let dyn_upstreams = storage.list_upstreams()?;
        let inventory = validate_and_merge_config(
            &self.bootstrap,
            &static_cfg,
            &dyn_apps,
            &dyn_routes,
            &dyn_upstreams,
        )?;

        let compiled = ControlPlaneCompiler::compile(
            inventory,
            policies,
            &*storage,
            any_canary,
            0,
            now_timestamp(),
        )?;

        storage.update_policy_version_lifecycle(
            rolled_back_vid,
            PolicyLifecycleState::RolledBack,
            None,
        )?;
        if persist_restored_active && let Some(lkg_vid) = restored_vid {
            storage.update_policy_version_lifecycle(lkg_vid, PolicyLifecycleState::Active, None)?;
        }
        storage.upsert_security_policy(&policy)?;
        storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "policy.rollback".to_owned(),
            target_kind: "security_policy".to_owned(),
            target_id: policy_id.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "rolled_back_version_id": rolled_back_vid.to_string(),
                "restored_version_id": policy.active_version_id.map(|v| v.to_string()),
                "confirm_unpin_emergency": confirm_unpin_emergency,
            })
            .to_string(),
        })?;

        let published = self.publisher.publish(compiled);
        self.health_view
            .set_snapshot_generation(published.metadata.generation);
        Ok(published.metadata.clone())
    }

    /// Imports and validates an untrusted OpenAPI 3.x JSON specification as strictly advisory
    /// (`Provenance::Imported`), appending a verified SHA-256 `AuditRecord` (`action: "openapi.import"`).
    ///
    /// **CRITICAL ADR-0003 INVARIANT:** Never mutates active routes, never activates enforcement
    /// policies, and never publishes a live snapshot.
    pub fn import_openapi_spec(
        &self,
        actor: &ActorRef,
        raw_json: &[u8],
    ) -> Result<(ImportedApiSpec, StoredAuditRecord), OpenApiImportError> {
        let spec = parse_openapi_json(raw_json)?;
        let _tx = self.tx_lock.lock().expect("tx_lock poisoned");
        let mut storage = self.storage.lock().expect("storage lock poisoned");
        let audit_rec = storage.append_audit_record(&NewAuditEntry {
            actor: actor.clone(),
            action: "openapi.import".to_owned(),
            target_kind: "openapi_spec".to_owned(),
            target_id: spec.spec_digest.to_string(),
            timestamp: now_timestamp(),
            payload_json: serde_json::json!({
                "title": spec.title,
                "version": spec.version,
                "openapi_version": spec.openapi_version,
                "operation_count": spec.operations.len(),
                "draft_route_count": spec.draft_routes.len(),
                "provenance": Provenance::Imported,
            })
            .to_string(),
        })?;
        Ok((spec, audit_rec))
    }

    /// Lists persisted security events drained from the telemetry lane.
    pub fn list_security_events(
        &self,
        limit: Option<u32>,
    ) -> Result<Vec<StoredSecurityEvent>, ControlPlaneError> {
        let storage = self.storage.lock().expect("storage lock poisoned");
        Ok(storage.list_security_events(limit)?)
    }

    /// Lists persisted hash-chained audit records.
    pub fn list_audit_records(
        &self,
        after_seq: Option<u64>,
        limit: Option<u32>,
    ) -> Result<Vec<StoredAuditRecord>, ControlPlaneError> {
        let storage = self.storage.lock().expect("storage lock poisoned");
        Ok(storage.list_audit_records(after_seq, limit)?)
    }

    /// Verifies the full SHA-256 hash chain over persisted audit records.
    pub fn verify_audit_chain(&self) -> Result<AuditChainStatus, ControlPlaneError> {
        let storage = self.storage.lock().expect("storage lock poisoned");
        Ok(storage.verify_audit_chain()?)
    }

    /// Lists all active routes (static + dynamic).
    pub fn list_routes(&self) -> Result<Vec<Route>, ControlPlaneError> {
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        let storage = self.storage.lock().expect("storage lock poisoned");
        let mut out = static_cfg.routes;
        out.extend(storage.list_routes()?);
        Ok(out)
    }

    /// Lists all active upstreams (static + dynamic).
    pub fn list_upstreams(&self) -> Result<Vec<Upstream>, ControlPlaneError> {
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        let storage = self.storage.lock().expect("storage lock poisoned");
        let mut out = static_cfg.upstreams;
        out.extend(storage.list_upstreams()?);
        Ok(out)
    }

    /// Lists all persisted security policies.
    pub fn list_policies(&self) -> Result<Vec<SecurityPolicy>, ControlPlaneError> {
        let storage = self.storage.lock().expect("storage lock poisoned");
        Ok(storage.list_security_policies()?)
    }

    /// Returns a live control-plane and data-plane status snapshot.
    pub fn status(&self) -> Result<ControlPlaneStatus, ControlPlaneError> {
        let static_cfg = self
            .static_config
            .lock()
            .expect("static_config lock poisoned")
            .clone();
        let storage = self.storage.lock().expect("storage lock poisoned");
        let audit_chain = storage.verify_audit_chain()?;
        let inventory = InventoryCounts {
            applications: static_cfg.applications.len() + storage.list_applications()?.len(),
            routes: static_cfg.routes.len() + storage.list_routes()?.len(),
            upstreams: static_cfg.upstreams.len() + storage.list_upstreams()?.len(),
            security_policies: storage.list_security_policies()?.len(),
        };
        let health = self.health_view.snapshot();
        Ok(ControlPlaneStatus {
            snapshot_generation: health.active_snapshot_generation,
            active_connections: health.active_connections,
            telemetry_drops: health.telemetry_drops,
            audit_chain,
            inventory,
            intelligence_egress: self.bootstrap.intelligence_egress,
            telemetry_ingested: TelemetryIngestedSnapshot {
                traffic_events_processed: self
                    .telemetry_stats
                    .traffic_events_processed
                    .load(Ordering::Relaxed),
                security_events_processed: self
                    .telemetry_stats
                    .security_events_processed
                    .load(Ordering::Relaxed),
                security_events_persisted: self
                    .telemetry_stats
                    .security_events_persisted
                    .load(Ordering::Relaxed),
            },
        })
    }

    /// Spawns a background Tokio task draining `TrafficEvent` and `SecurityEvent` lanes into
    /// aggregated counters and SQLite `security_events` with graceful shutdown.
    #[must_use]
    pub fn spawn_telemetry_consumer(&self, consumer: TelemetryConsumer) -> TelemetryConsumerHandle {
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let storage = Arc::clone(&self.storage);
        let stats = Arc::clone(&self.telemetry_stats);
        let (mut traffic_rx, mut security_rx) = consumer.into_split();

        let join_handle = tokio::spawn(async move {
            let mut traffic_buf = Vec::with_capacity(TELEMETRY_BATCH_SIZE);
            let mut security_buf = Vec::with_capacity(TELEMETRY_BATCH_SIZE);
            let mut traffic_open = true;
            let mut security_open = true;

            while traffic_open || security_open {
                traffic_buf.clear();
                security_buf.clear();

                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    n = security_rx.recv_batch(&mut security_buf, TELEMETRY_BATCH_SIZE), if security_open => {
                        if n == 0 {
                            security_open = false;
                        } else {
                            let batch = std::mem::take(&mut security_buf);
                            persist_security_batch(&storage, &stats, batch).await;
                        }
                    }
                    n = traffic_rx.recv_batch(&mut traffic_buf, TELEMETRY_BATCH_SIZE), if traffic_open => {
                        if n == 0 {
                            traffic_open = false;
                        } else {
                            stats.traffic_events_processed.fetch_add(n as u64, Ordering::Relaxed);
                        }
                    }
                }
            }

            // Final non-blocking drain on graceful shutdown.
            while let Ok(_ev) = traffic_rx.try_recv() {
                stats
                    .traffic_events_processed
                    .fetch_add(1, Ordering::Relaxed);
            }
            security_buf.clear();
            while let Ok(ev) = security_rx.try_recv() {
                security_buf.push(ev);
            }
            if !security_buf.is_empty() {
                persist_security_batch(&storage, &stats, security_buf).await;
            }
        });

        TelemetryConsumerHandle {
            shutdown_tx,
            join_handle,
        }
    }
}

async fn persist_security_batch(
    storage: &Arc<Mutex<SqliteStorage>>,
    stats: &Arc<TelemetryAggregationCounters>,
    events: Vec<SecurityEvent>,
) {
    if events.is_empty() {
        return;
    }
    stats
        .security_events_processed
        .fetch_add(events.len() as u64, Ordering::Relaxed);

    let rows: Vec<StoredSecurityEvent> = events
        .into_iter()
        .filter_map(|ev| {
            serde_json::to_string(&ev)
                .ok()
                .map(|payload_json| StoredSecurityEvent {
                    id: ev.id,
                    category: ev.category,
                    severity: ev.severity,
                    application_id: ev.application_id,
                    route_id: ev.route_id,
                    policy_id: ev.policy_id,
                    timestamp: ev.timestamp,
                    payload_json,
                })
        })
        .collect();

    if rows.is_empty() {
        return;
    }

    let storage_clone = Arc::clone(storage);
    let stats_clone = Arc::clone(stats);
    let _ = tokio::task::spawn_blocking(move || {
        let mut guard = storage_clone.lock().expect("storage lock poisoned");
        if let Ok(inserted) = guard.insert_security_events_batch(&rows) {
            stats_clone
                .security_events_persisted
                .fetch_add(inserted as u64, Ordering::Relaxed);
        }
    })
    .await;
}

fn collect_enforceable_policies(
    storage: &SqliteStorage,
) -> Result<(Vec<(SecurityPolicy, PolicyVersion)>, bool), ControlPlaneError> {
    let mut out = Vec::new();
    let mut is_canary = false;
    for policy in storage.list_security_policies()? {
        if let Some(vid) = policy.canary_version_id.or(policy.active_version_id)
            && let Some(ver) = storage.get_policy_version(vid)?
            && matches!(
                ver.lifecycle_state,
                PolicyLifecycleState::Canary | PolicyLifecycleState::Active
            )
        {
            if ver.lifecycle_state == PolicyLifecycleState::Canary {
                is_canary = true;
            }
            out.push((policy, ver));
        }
    }
    Ok((out, is_canary))
}

fn is_pinned_emergency(version: &PolicyVersion) -> bool {
    matches!(
        version.action_spec,
        PolicyActionSpec::Enforce(
            HardEnforcementActionSpec::Deny {
                pinned_emergency: true,
                ..
            } | HardEnforcementActionSpec::TemporaryRestriction {
                pinned_emergency: true,
                ..
            }
        )
    )
}

fn now_timestamp() -> Timestamp {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Timestamp::from_epoch_nanos(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ossyra_domain::config::TlsReloadError;
    use ossyra_domain::{
        CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits, ForwardedHeaderPolicy,
        HardEnforcementActionSpec, HealthCheckConfig, HostPattern, HttpMethod,
        ListenerBootstrapConfig, ListenerConfig, ListenerId, ListenerLimits, ListenerProtocols,
        ListenerRuntimePolicy, ListenerTimeouts, ListenerTlsConfig, LoadBalancingStrategy,
        NormalizedPath, PathMatcher, PolicyActionSpec, PolicyLifecycleState, PolicyScope,
        Provenance, ResourceSensitivity, RetryPolicy, RiskClass, SecretRef, SecurityEventCategory,
        SecurityEventId, Severity, Sha256Digest, StagedTlsBundle, Timestamp, UpstreamHost,
        UpstreamResponseLimits, UpstreamScheme, UpstreamTarget, UpstreamTimeouts,
    };
    use ossyra_telemetry::{
        SecurityEvent, TelemetryConfig, TelemetryMetrics, TrafficEvent, telemetry_channel,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn operator() -> ActorRef {
        ActorRef::new("operator", "alice")
    }

    fn make_upstream(name: &str, origin: ConfigOrigin) -> Upstream {
        Upstream {
            id: UpstreamId::new(),
            name: name.to_owned(),
            targets: vec![UpstreamTarget {
                host: UpstreamHost::Hostname("api.backend.test".to_owned()),
                port: 443,
                scheme: UpstreamScheme::Https,
                tls_server_name: Some("api.backend.test".to_owned()),
                weight: 1,
            }],
            allow_private_dns_targets: false,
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

    fn make_app(slug: &str, origin: ConfigOrigin) -> Application {
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        Application {
            id: ApplicationId::new(),
            slug: slug.to_owned(),
            display_name: slug.to_owned(),
            description: None,
            hosts: vec![HostPattern::parse("api.ossyra.test").unwrap()],
            default_upstream_id: None,
            metadata: BTreeMap::new(),
            origin,
            provenance: Provenance::Declared,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_route(
        app_id: ApplicationId,
        upstream_id: UpstreamId,
        path: &str,
        origin: ConfigOrigin,
    ) -> Route {
        Route {
            id: RouteId::new(),
            application_id: app_id,
            name: format!("route-{path}"),
            hosts: vec![HostPattern::parse("api.ossyra.test").unwrap()],
            path_matcher: PathMatcher::Prefix(NormalizedPath::parse(path).unwrap()),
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

    fn make_service() -> ControlPlaneService {
        let storage = SqliteStorage::open_in_memory().expect("in-memory sqlite");
        let health = DataPlaneHealthView::new(Arc::new(TelemetryMetrics::default()));
        ControlPlaneService::bootstrap(
            BootstrapConfig::default(),
            StaticProxyConfig::default(),
            storage,
            None,
            health,
        )
        .expect("bootstrap service")
    }

    #[test]
    fn dynamic_crud_persists_to_sqlite_appends_verified_audit_and_publishes_monotonic_generation() {
        let svc = make_service();
        let reader = svc.snapshot_reader();
        assert_eq!(reader.load().metadata.generation, 1);

        let up = make_upstream("dyn-up", ConfigOrigin::DynamicApi);
        let m2 = svc
            .upsert_dynamic_upstream(&operator(), up.clone())
            .expect("upsert upstream");
        assert_eq!(m2.generation, 2);

        let app = make_app("dyn-app", ConfigOrigin::DynamicApi);
        let m3 = svc
            .upsert_dynamic_application(&operator(), app.clone())
            .expect("upsert app");
        assert_eq!(m3.generation, 3);

        let route = make_route(app.id, up.id, "/v1", ConfigOrigin::DynamicApi);
        let m4 = svc
            .upsert_dynamic_route(&operator(), route.clone())
            .expect("upsert route");
        assert_eq!(m4.generation, 4);
        assert_eq!(reader.load().metadata.generation, 4);

        let status = svc.status().expect("status");
        assert_eq!(status.snapshot_generation, 4);
        assert_eq!(status.inventory.upstreams, 1);
        assert_eq!(status.inventory.applications, 1);
        assert_eq!(status.inventory.routes, 1);
        assert_eq!(status.audit_chain.record_count, 3);

        let m5 = svc
            .delete_dynamic_route(&operator(), route.id)
            .expect("delete route");
        assert_eq!(m5.generation, 5);
        assert_eq!(svc.status().unwrap().inventory.routes, 0);
    }

    #[test]
    fn failed_dynamic_mutation_retains_lkg_snapshot_and_does_not_corrupt_sqlite() {
        let svc = make_service();
        let reader = svc.snapshot_reader();
        let app = make_app("dyn-app", ConfigOrigin::DynamicApi);
        svc.upsert_dynamic_application(&operator(), app.clone())
            .unwrap();
        assert_eq!(reader.load().metadata.generation, 2);

        // Route referencing unknown upstream must fail compilation & retain generation 2.
        let bad_route = make_route(
            app.id,
            UpstreamId::new(),
            "/broken",
            ConfigOrigin::DynamicApi,
        );
        assert!(svc.upsert_dynamic_route(&operator(), bad_route).is_err());
        assert_eq!(reader.load().metadata.generation, 2);
        assert_eq!(svc.status().unwrap().inventory.routes, 0);
    }

    #[test]
    fn static_reload_failure_retains_lkg_and_drops_staged_tls() {
        struct DropGuard {
            committed: Arc<AtomicBool>,
            dropped_uncommitted: Arc<AtomicUsize>,
        }
        impl Drop for DropGuard {
            fn drop(&mut self) {
                if !self.committed.load(Ordering::SeqCst) {
                    self.dropped_uncommitted.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        struct CountingReloader {
            committed: AtomicUsize,
            dropped_uncommitted: Arc<AtomicUsize>,
        }
        impl TlsReloader for CountingReloader {
            fn stage_and_validate(
                &self,
                _listener_id: ListenerId,
                _cert_ref: &SecretRef,
                _key_ref: &SecretRef,
            ) -> Result<StagedTlsBundle, TlsReloadError> {
                Ok(StagedTlsBundle::new(DropGuard {
                    committed: Arc::new(AtomicBool::new(false)),
                    dropped_uncommitted: Arc::clone(&self.dropped_uncommitted),
                }))
            }
            fn commit(&self, staged: StagedTlsBundle) {
                let g = staged.downcast::<DropGuard>().unwrap();
                g.committed.store(true, Ordering::SeqCst);
                self.committed.fetch_add(1, Ordering::SeqCst);
            }
        }

        let lid = ListenerId::new();
        let initial_listener = ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id: lid,
                name: "https".to_owned(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
                protocols: ListenerProtocols::Http1Only,
            },
            runtime: ListenerRuntimePolicy {
                listener_id: lid,
                tls: Some(ListenerTlsConfig {
                    cert_ref: SecretRef::parse("file:///etc/ossyra/c.pem").unwrap(),
                    key_ref: SecretRef::parse("file:///etc/ossyra/k.pem").unwrap(),
                    require_sni: true,
                }),
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        };

        let reloader = Arc::new(CountingReloader {
            committed: AtomicUsize::new(0),
            dropped_uncommitted: Arc::new(AtomicUsize::new(0)),
        });
        let reloader_dyn: Arc<dyn TlsReloader> = reloader.clone();
        let storage = SqliteStorage::open_in_memory().unwrap();
        let health = DataPlaneHealthView::new(Arc::new(TelemetryMetrics::default()));
        let svc = ControlPlaneService::bootstrap(
            BootstrapConfig::default(),
            StaticProxyConfig {
                listeners: vec![initial_listener.clone()],
                ..Default::default()
            },
            storage,
            Some(reloader_dyn),
            health,
        )
        .unwrap();
        assert_eq!(reloader.committed.load(Ordering::SeqCst), 1);

        let static_origin = ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        };
        let bad_static = StaticProxyConfig {
            listeners: vec![initial_listener],
            routes: vec![make_route(
                ApplicationId::new(),
                UpstreamId::new(),
                "/dangling",
                static_origin,
            )],
            ..Default::default()
        };

        assert!(svc.reload_static_config(&operator(), bad_static).is_err());
        assert_eq!(svc.snapshot_reader().load().metadata.generation, 1);
        assert_eq!(reloader.committed.load(Ordering::SeqCst), 1);
        assert_eq!(reloader.dropped_uncommitted.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn static_reload_rejects_listener_bootstrap_changes_with_restart_required() {
        let svc = make_service();
        let lid = ListenerId::new();
        let added_listener = ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id: lid,
                name: "added".to_owned(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9443),
                protocols: ListenerProtocols::Http1Only,
            },
            runtime: ListenerRuntimePolicy {
                listener_id: lid,
                tls: None,
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        };
        let err = svc
            .reload_static_config(
                &operator(),
                StaticProxyConfig {
                    listeners: vec![added_listener],
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(matches!(
            err,
            ControlPlaneError::Config(ConfigError::RestartRequired {
                field: "listener.bootstrap",
                ..
            })
        ));
        assert_eq!(svc.snapshot_reader().load().metadata.generation, 1);
    }

    #[test]
    fn policy_lifecycle_propose_validate_approve_activate_and_targeted_rollback() {
        let svc = make_service();
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);

        let policy_id = SecurityPolicyId::new();
        let v1_id = PolicyVersionId::new();
        let policy = SecurityPolicy {
            id: policy_id,
            name: "block-admin".to_owned(),
            rationale: "block inferred abuse".to_owned(),
            scope: PolicyScope::Global,
            active_version_id: None,
            canary_version_id: None,
            last_known_good_version_id: None,
            risk_class: RiskClass::High,
            runtime_failure_mode: ossyra_domain::PolicyRuntimeFailureMode::FailClosed,
            created_at: now,
            updated_at: now,
        };
        let version = PolicyVersion {
            id: v1_id,
            policy_id,
            version: 1,
            schema_version: 1,
            lifecycle_state: PolicyLifecycleState::Proposed,
            conditions: vec![],
            action_spec: PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "inferred_block".to_owned(),
                pinned_emergency: true,
            }),
            priority: 100,
            effective_from: None,
            expires_at: None,
            provenance: Provenance::Inferred,
            evidence: vec![],
            proposed_by: ActorRef::new("intel", "detector"),
            approval: None,
            simulation_report_id: None,
            content_digest: Sha256Digest::compute("ossyra.policy.v1", b"block-admin-v1"),
            created_at: now,
        };

        svc.propose_policy(&operator(), policy, version).unwrap();
        svc.validate_policy(&operator(), policy_id, v1_id).unwrap();

        // Activation before approval MUST fail.
        assert!(
            svc.activate_policy(&operator(), policy_id, v1_id, true, false)
                .is_err()
        );

        let (approval, audit_rec) = svc
            .approve_policy(&operator(), policy_id, v1_id, "confirmed attack pattern")
            .unwrap();
        assert_eq!(approval.approval_audit_id, audit_rec.id);

        let m_canary = svc
            .activate_policy(&operator(), policy_id, v1_id, true, false)
            .unwrap();
        assert_eq!(m_canary.generation, 2);
        assert!(m_canary.is_canary);
        assert!(m_canary.policy_versions.contains_key(&policy_id));

        let m_active = svc
            .activate_policy(&operator(), policy_id, v1_id, false, false)
            .unwrap();
        assert_eq!(m_active.generation, 3);
        assert!(!m_active.is_canary);

        // Pinned emergency rollback requires explicit confirmation.
        assert!(matches!(
            svc.rollback_policy(&operator(), policy_id, false),
            Err(ControlPlaneError::PinnedEmergencyRollbackRequiresConfirmation { .. })
        ));

        let m_rb = svc.rollback_policy(&operator(), policy_id, true).unwrap();
        assert_eq!(m_rb.generation, 4);
        assert!(!m_rb.policy_versions.contains_key(&policy_id));
        assert!(svc.status().unwrap().audit_chain.record_count >= 5);
    }

    #[test]
    fn d09_service_rejects_runtime_egress_mutation_and_blocks_disabled_egress() {
        let svc = make_service();
        assert!(matches!(
            svc.check_external_intelligence_egress(),
            Err(ControlPlaneError::Config(
                ConfigError::IntelligenceEgressBlocked {
                    mode: IntelligenceEgressMode::Disabled
                }
            ))
        ));
        assert!(matches!(
            svc.attempt_set_intelligence_egress(IntelligenceEgressMode::RemoteAllowed),
            Err(ControlPlaneError::Config(ConfigError::RestartRequired {
                field: "intelligence.egress",
                ..
            }))
        ));
    }

    #[tokio::test]
    async fn background_telemetry_consumer_drains_events_to_sqlite_and_shuts_down_gracefully() {
        let svc = make_service();
        let (emitter, consumer) = telemetry_channel(TelemetryConfig {
            traffic_lane_capacity: 16,
            security_lane_capacity: 16,
        })
        .unwrap();

        let handle = svc.spawn_telemetry_consumer(consumer);

        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        emitter
            .try_emit_traffic(TrafficEvent {
                timestamp: now,
                listener_id: None,
                application_id: None,
                route_id: None,
                upstream_id: None,
                method: HttpMethod::Get,
                path: "/health".to_owned(),
                status_code: 200,
                duration_us: 50,
                request_bytes: 0,
                response_bytes: 2,
                headers: vec![],
                snapshot_generation: 1,
            })
            .unwrap();
        emitter
            .try_emit_security(SecurityEvent {
                id: SecurityEventId::new(),
                timestamp: now,
                category: SecurityEventCategory::RateLimit,
                severity: Severity::Medium,
                provenance: Provenance::Declared,
                listener_id: None,
                application_id: None,
                route_id: None,
                policy_id: None,
                policy_version_id: None,
                action: "rate_limit".to_owned(),
                reason: "burst exceeded".to_owned(),
                path: Some("/login".to_owned()),
                snapshot_generation: 1,
            })
            .unwrap();

        drop(emitter);
        handle.shutdown().await;

        let status = svc.status().unwrap();
        assert_eq!(status.telemetry_ingested.traffic_events_processed, 1);
        assert_eq!(status.telemetry_ingested.security_events_processed, 1);
        assert_eq!(status.telemetry_ingested.security_events_persisted, 1);
        let events = svc.list_security_events(Some(10)).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].category, SecurityEventCategory::RateLimit);
    }

    #[test]
    fn dynamic_api_cannot_mutate_or_delete_static_entities() {
        let static_origin = ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        };
        let static_up = make_upstream("static-up", static_origin.clone());
        let static_app = make_app("static-app", static_origin.clone());
        let static_route = make_route(static_app.id, static_up.id, "/static", static_origin);

        let storage = SqliteStorage::open_in_memory().unwrap();
        let health = DataPlaneHealthView::new(Arc::new(TelemetryMetrics::default()));
        let svc = ControlPlaneService::bootstrap(
            BootstrapConfig::default(),
            StaticProxyConfig {
                applications: vec![static_app.clone()],
                upstreams: vec![static_up.clone()],
                routes: vec![static_route.clone()],
                ..Default::default()
            },
            storage,
            None,
            health,
        )
        .unwrap();

        assert!(matches!(
            svc.delete_dynamic_application(&operator(), static_app.id),
            Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "application",
                ..
            })
        ));
        assert!(matches!(
            svc.delete_dynamic_upstream(&operator(), static_up.id),
            Err(ControlPlaneError::StaticOwnershipConflict {
                kind: "upstream",
                ..
            })
        ));
        assert!(matches!(
            svc.delete_dynamic_route(&operator(), static_route.id),
            Err(ControlPlaneError::StaticOwnershipConflict { kind: "route", .. })
        ));
    }

    #[test]
    fn propose_and_approve_enforce_lifecycle_invariants_without_spurious_audit_records() {
        let svc = make_service();
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let policy_id = SecurityPolicyId::new();
        let v1_id = PolicyVersionId::new();

        let base_policy = SecurityPolicy {
            id: policy_id,
            name: "guard-policy".to_owned(),
            rationale: "test".to_owned(),
            scope: PolicyScope::Global,
            active_version_id: None,
            canary_version_id: None,
            last_known_good_version_id: None,
            risk_class: RiskClass::High,
            runtime_failure_mode: ossyra_domain::PolicyRuntimeFailureMode::FailClosed,
            created_at: now,
            updated_at: now,
        };
        let base_version = PolicyVersion {
            id: v1_id,
            policy_id,
            version: 1,
            schema_version: 1,
            lifecycle_state: PolicyLifecycleState::Proposed,
            conditions: vec![],
            action_spec: PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "blocked".to_owned(),
                pinned_emergency: false,
            }),
            priority: 10,
            effective_from: None,
            expires_at: None,
            provenance: Provenance::Inferred,
            evidence: vec![],
            proposed_by: ActorRef::new("intel", "bot"),
            approval: None,
            simulation_report_id: None,
            content_digest: Sha256Digest::compute("ossyra.policy.v1", b"guard-v1"),
            created_at: now,
        };

        // 1. Mismatched version.policy_id rejected
        let mut wrong_pid = base_version.clone();
        wrong_pid.policy_id = SecurityPolicyId::new();
        assert!(matches!(
            svc.propose_policy(&operator(), base_policy.clone(), wrong_pid),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));

        // 2. Non-Proposed state rejected
        let mut wrong_state = base_version.clone();
        wrong_state.lifecycle_state = PolicyLifecycleState::Active;
        assert!(matches!(
            svc.propose_policy(&operator(), base_policy.clone(), wrong_state),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));

        // 3. Pre-set live pointer rejected
        let mut live_ptr = base_policy.clone();
        live_ptr.active_version_id = Some(v1_id);
        assert!(matches!(
            svc.propose_policy(&operator(), live_ptr, base_version.clone()),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));

        // Valid propose
        svc.propose_policy(&operator(), base_policy.clone(), base_version.clone())
            .unwrap();
        let count_after_propose = svc.status().unwrap().audit_chain.record_count;

        // 4. Approving while still Proposed (not AwaitingApproval) fails with ZERO new audit rows
        assert!(matches!(
            svc.approve_policy(&operator(), policy_id, v1_id, "too early"),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));
        assert_eq!(
            svc.status().unwrap().audit_chain.record_count,
            count_after_propose
        );

        // Advance to AwaitingApproval
        svc.validate_policy(&operator(), policy_id, v1_id).unwrap();
        let count_after_validate = svc.status().unwrap().audit_chain.record_count;

        // 5. Non-human actor on Inferred policy fails BEFORE appending audit record
        assert!(matches!(
            svc.approve_policy(&ActorRef::new("bot", "auto"), policy_id, v1_id, "auto"),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));
        // 6. Empty rationale fails BEFORE appending audit record
        assert!(matches!(
            svc.approve_policy(&operator(), policy_id, v1_id, "   "),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));
        // 7. Wrong policy_id fails BEFORE appending audit record
        assert!(matches!(
            svc.approve_policy(&operator(), SecurityPolicyId::new(), v1_id, "ok"),
            Err(ControlPlaneError::NotFound { .. })
        ));
        assert_eq!(
            svc.status().unwrap().audit_chain.record_count,
            count_after_validate
        );

        // Valid approval & activation, then verify propose_policy refuses overwriting live policy
        svc.approve_policy(&operator(), policy_id, v1_id, "human verified")
            .unwrap();
        svc.activate_policy(&operator(), policy_id, v1_id, false, true)
            .unwrap();

        let mut v2 = base_version;
        v2.id = PolicyVersionId::new();
        v2.version = 2;
        assert!(matches!(
            svc.propose_policy(&operator(), base_policy, v2),
            Err(ControlPlaneError::InvalidPolicyMutation(_))
        ));
    }

    #[test]
    fn canary_rollback_preserves_active_policy_and_active_rollback_restores_lkg() {
        let svc = make_service();
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let policy_id = SecurityPolicyId::new();
        let v1_id = PolicyVersionId::new();
        let v2_id = PolicyVersionId::new();
        let v3_id = PolicyVersionId::new();

        let make_ver = |id: PolicyVersionId, ver_num: u64, reason: &str| PolicyVersion {
            id,
            policy_id,
            version: ver_num,
            schema_version: 1,
            lifecycle_state: PolicyLifecycleState::Proposed,
            conditions: vec![],
            action_spec: PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: reason.to_owned(),
                pinned_emergency: false,
            }),
            priority: 50,
            effective_from: None,
            expires_at: None,
            provenance: Provenance::Declared,
            evidence: vec![],
            proposed_by: operator(),
            approval: None,
            simulation_report_id: None,
            content_digest: Sha256Digest::compute("ossyra.policy.v1", reason.as_bytes()),
            created_at: now,
        };

        let policy = SecurityPolicy {
            id: policy_id,
            name: "canary-preserve-test".to_owned(),
            rationale: "test".to_owned(),
            scope: PolicyScope::Global,
            active_version_id: None,
            canary_version_id: None,
            last_known_good_version_id: None,
            risk_class: RiskClass::Medium,
            runtime_failure_mode: ossyra_domain::PolicyRuntimeFailureMode::FailClosed,
            created_at: now,
            updated_at: now,
        };

        // Activate v1 as Active
        svc.propose_policy(&operator(), policy, make_ver(v1_id, 1, "v1"))
            .unwrap();
        svc.validate_policy(&operator(), policy_id, v1_id).unwrap();
        svc.approve_policy(&operator(), policy_id, v1_id, "ok v1")
            .unwrap();
        let m1 = svc
            .activate_policy(&operator(), policy_id, v1_id, false, true)
            .unwrap();
        assert_eq!(m1.policy_versions.get(&policy_id), Some(&v1_id));

        // Activate v2 as Canary on top of Active v1
        svc.propose_policy_version(&operator(), policy_id, make_ver(v2_id, 2, "v2"))
            .unwrap();
        svc.validate_policy(&operator(), policy_id, v2_id).unwrap();
        svc.approve_policy(&operator(), policy_id, v2_id, "ok v2")
            .unwrap();
        let m2 = svc
            .activate_policy(&operator(), policy_id, v2_id, true, false)
            .unwrap();
        assert!(m2.is_canary);
        assert_eq!(m2.policy_versions.get(&policy_id), Some(&v2_id));

        // Roll back Canary v2 -> MUST preserve Active v1 untouched!
        let m_rb_canary = svc.rollback_policy(&operator(), policy_id, false).unwrap();
        assert!(!m_rb_canary.is_canary);
        assert_eq!(m_rb_canary.policy_versions.get(&policy_id), Some(&v1_id));

        // Now activate v3 as Active (so v1 becomes last_known_good_version_id)
        svc.propose_policy_version(&operator(), policy_id, make_ver(v3_id, 3, "v3"))
            .unwrap();
        svc.validate_policy(&operator(), policy_id, v3_id).unwrap();
        svc.approve_policy(&operator(), policy_id, v3_id, "ok v3")
            .unwrap();
        let m3 = svc
            .activate_policy(&operator(), policy_id, v3_id, false, true)
            .unwrap();
        assert_eq!(m3.policy_versions.get(&policy_id), Some(&v3_id));

        // Roll back Active v3 -> restores LKG v1 as Active and clears last_known_good_version_id!
        let m_rb_active = svc.rollback_policy(&operator(), policy_id, false).unwrap();
        assert_eq!(m_rb_active.policy_versions.get(&policy_id), Some(&v1_id));

        // Verify SQLite persisted state of policy & versions
        let storage = svc.storage.lock().unwrap();
        let stored_pol = storage.get_security_policy(policy_id).unwrap().unwrap();
        assert_eq!(stored_pol.active_version_id, Some(v1_id));
        assert_eq!(stored_pol.canary_version_id, None);
        assert_eq!(stored_pol.last_known_good_version_id, None);
        assert_eq!(
            storage
                .get_policy_version(v1_id)
                .unwrap()
                .unwrap()
                .lifecycle_state,
            PolicyLifecycleState::Active
        );
        assert_eq!(
            storage
                .get_policy_version(v2_id)
                .unwrap()
                .unwrap()
                .lifecycle_state,
            PolicyLifecycleState::RolledBack
        );
        assert_eq!(
            storage
                .get_policy_version(v3_id)
                .unwrap()
                .unwrap()
                .lifecycle_state,
            PolicyLifecycleState::RolledBack
        );
    }

    #[test]
    fn import_openapi_spec_audits_advisory_import_without_mutating_live_snapshot() {
        let svc = make_service();
        let reader = svc.snapshot_reader();
        assert_eq!(reader.load().metadata.generation, 1);
        assert_eq!(svc.status().unwrap().inventory.routes, 0);

        let raw = r#"{
            "openapi": "3.0.3",
            "info": { "title": "Billing API", "version": "2.0.0" },
            "paths": {
                "/v2/invoices/{invoice_id}": {
                    "get": { "operationId": "getInvoice" }
                }
            }
        }"#;

        let (spec, audit_rec) = svc
            .import_openapi_spec(&operator(), raw.as_bytes())
            .expect("valid OpenAPI import");
        assert_eq!(spec.operations.len(), 1);
        assert_eq!(spec.operations[0].provenance, Provenance::Imported);
        assert_eq!(audit_rec.action, "openapi.import");
        assert_eq!(audit_rec.target_id, spec.spec_digest.to_string());

        // CRITICAL ADR-0003 INVARIANT: live snapshot generation & active routes MUST NOT change!
        assert_eq!(reader.load().metadata.generation, 1);
        let status = svc.status().unwrap();
        assert_eq!(status.snapshot_generation, 1);
        assert_eq!(status.inventory.routes, 0);
        assert_eq!(status.audit_chain.record_count, 1);
    }
}
