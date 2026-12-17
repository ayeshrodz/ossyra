//! Atomic snapshot compiler and two-phase `TlsReloader` coordinator.

use std::sync::Arc;

use ossyra_domain::config::TlsReloadError;
use ossyra_domain::{
    AuditRecordId, BootstrapConfig, ListenerConfig, PolicyActionSpec, PolicyVersion,
    PolicyVersionId, Provenance, SecurityPolicy, SecurityPolicyId, StagedTlsBundle, Timestamp,
    TlsReloader,
};
use ossyra_policy::{
    CompiledRuntimeSnapshot, SnapshotCompileError, SnapshotCompileInput, SnapshotCompiler,
    SnapshotPublisher,
};
use ossyra_storage::{SqliteStorage, StorageError, StoredAuditRecord};
use ossyra_telemetry::DataPlaneHealthView;
use thiserror::Error;

use crate::config_loader::{ConfigError, ResolvedInventory};

/// Targeted lookup seam for verifying persisted approval audit records without scanning
/// the entire `audit_records` table.
pub trait ApprovalAuditLookup {
    fn get_audit_record(
        &self,
        id: AuditRecordId,
    ) -> Result<Option<StoredAuditRecord>, StorageError>;
}

impl ApprovalAuditLookup for SqliteStorage {
    fn get_audit_record(
        &self,
        id: AuditRecordId,
    ) -> Result<Option<StoredAuditRecord>, StorageError> {
        SqliteStorage::get_audit_record(self, id)
    }
}

/// Errors returned by snapshot compilation and two-phase TLS coordination.
#[derive(Debug, Error)]
pub enum CompilerError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotCompileError),
    #[error(transparent)]
    TlsReload(#[from] TlsReloadError),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(
        "promoted policy {policy_id} version {version_id} references missing approval audit record {audit_id}"
    )]
    MissingApprovalAuditRecord {
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        audit_id: AuditRecordId,
    },
    #[error(
        "promoted policy {policy_id} version {version_id} approval audit record {audit_id} failed binding check: {reason}"
    )]
    InvalidApprovalAuditBinding {
        policy_id: SecurityPolicyId,
        version_id: PolicyVersionId,
        audit_id: AuditRecordId,
        reason: &'static str,
    },
}

/// Request bundle for [`compile_and_publish_with_tls`].
pub struct CompileAndPublishRequest<'a, L: ApprovalAuditLookup + ?Sized> {
    pub bootstrap: &'a BootstrapConfig,
    pub inventory: ResolvedInventory,
    pub policies: Vec<(SecurityPolicy, PolicyVersion)>,
    pub audit_lookup: &'a L,
    pub is_canary: bool,
    pub compiled_at: Timestamp,
    pub tls_reloader: Option<&'a Arc<dyn TlsReloader>>,
}

/// Control-plane snapshot compiler wrapping [`ossyra_policy::SnapshotCompiler`] with
/// targeted audit-record binding verification for promoted policies.
pub struct ControlPlaneCompiler;

impl ControlPlaneCompiler {
    /// Verifies approval audit record existence and full binding (`action`, `target_kind`,
    /// `target_id`, `actor`) for promoted policies and compiles an immutable
    /// [`CompiledRuntimeSnapshot`].
    pub fn compile<L: ApprovalAuditLookup + ?Sized>(
        inventory: ResolvedInventory,
        policies: Vec<(SecurityPolicy, PolicyVersion)>,
        audit_lookup: &L,
        is_canary: bool,
        generation: u64,
        compiled_at: Timestamp,
    ) -> Result<CompiledRuntimeSnapshot, CompilerError> {
        for (policy, version) in &policies {
            let needs_verified_audit = matches!(version.action_spec, PolicyActionSpec::Enforce(_))
                && matches!(
                    version.provenance,
                    Provenance::Inferred | Provenance::Imported | Provenance::Observed
                );
            if needs_verified_audit && let Some(approval) = &version.approval {
                let record = audit_lookup
                    .get_audit_record(approval.approval_audit_id)?
                    .ok_or(CompilerError::MissingApprovalAuditRecord {
                        policy_id: policy.id,
                        version_id: version.id,
                        audit_id: approval.approval_audit_id,
                    })?;
                if record.action != "policy.approve" {
                    return Err(CompilerError::InvalidApprovalAuditBinding {
                        policy_id: policy.id,
                        version_id: version.id,
                        audit_id: approval.approval_audit_id,
                        reason: "audit record action must be 'policy.approve'",
                    });
                }
                if record.target_kind != "policy_version" {
                    return Err(CompilerError::InvalidApprovalAuditBinding {
                        policy_id: policy.id,
                        version_id: version.id,
                        audit_id: approval.approval_audit_id,
                        reason: "audit record target_kind must be 'policy_version'",
                    });
                }
                if record.target_id != version.id.to_string() {
                    return Err(CompilerError::InvalidApprovalAuditBinding {
                        policy_id: policy.id,
                        version_id: version.id,
                        audit_id: approval.approval_audit_id,
                        reason: "audit record target_id must match PolicyVersionId",
                    });
                }
                if record.actor != approval.approved_by {
                    return Err(CompilerError::InvalidApprovalAuditBinding {
                        policy_id: policy.id,
                        version_id: version.id,
                        audit_id: approval.approval_audit_id,
                        reason: "audit record actor must match ApprovalRecord.approved_by",
                    });
                }
            }
        }

        let input = SnapshotCompileInput {
            listeners: inventory.listeners.into_iter().map(|l| l.runtime).collect(),
            trusted_proxies: inventory.trusted_proxies,
            applications: inventory.applications,
            routes: inventory.routes,
            upstreams: inventory.upstreams,
            policies,
            is_canary,
        };

        Ok(SnapshotCompiler::compile(input, generation, compiled_at)?)
    }
}

/// Stages and validates TLS bundles for all TLS-enabled listeners without mutating live TLS.
pub fn stage_tls_bundles(
    listeners: &[ListenerConfig],
    tls_reloader: Option<&Arc<dyn TlsReloader>>,
) -> Result<Vec<StagedTlsBundle>, CompilerError> {
    let mut staged_bundles = Vec::new();
    if let Some(reloader) = tls_reloader {
        for listener in listeners {
            if let Some(tls_cfg) = &listener.runtime.tls {
                let staged = reloader.stage_and_validate(
                    listener.bootstrap.id,
                    &tls_cfg.cert_ref,
                    &tls_cfg.key_ref,
                )?;
                staged_bundles.push(staged);
            }
        }
    }
    Ok(staged_bundles)
}

/// Atomically commits previously staged TLS bundles.
pub fn commit_tls_bundles(
    staged_bundles: Vec<StagedTlsBundle>,
    tls_reloader: Option<&Arc<dyn TlsReloader>>,
) {
    if let Some(reloader) = tls_reloader {
        for staged in staged_bundles {
            reloader.commit(staged);
        }
    }
}

/// Coordinates two-phase TLS reload + snapshot compilation + atomic publication:
/// 1. `TlsReloader::stage_and_validate` for all TLS-enabled listeners.
/// 2. Compile candidate `CompiledRuntimeSnapshot` (on failure, staged TLS bundles drop uncommitted).
/// 3. `SnapshotPublisher::publish` + update `DataPlaneHealthView` generation.
/// 4. `TlsReloader::commit` for all staged TLS bundles.
pub fn compile_and_publish_with_tls<L: ApprovalAuditLookup + ?Sized>(
    req: CompileAndPublishRequest<'_, L>,
    publisher: &SnapshotPublisher,
    health_view: &DataPlaneHealthView,
) -> Result<Arc<CompiledRuntimeSnapshot>, CompilerError> {
    let _ = req.bootstrap;

    let staged_bundles = stage_tls_bundles(&req.inventory.listeners, req.tls_reloader)?;

    let compiled = ControlPlaneCompiler::compile(
        req.inventory,
        req.policies,
        req.audit_lookup,
        req.is_canary,
        0,
        req.compiled_at,
    )?;

    let published = publisher.publish(compiled);
    health_view.set_snapshot_generation(published.metadata.generation);

    commit_tls_bundles(staged_bundles, req.tls_reloader);

    Ok(published)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ossyra_domain::{
        ActorRef, Application, ApplicationId, ApprovalRecord, CircuitBreakerConfig, ConfigOrigin,
        ConnectionPoolLimits, ForwardedHeaderPolicy, HardEnforcementActionSpec, HealthCheckConfig,
        HostPattern, HttpMethod, ListenerBootstrapConfig, ListenerConfig, ListenerId,
        ListenerLimits, ListenerProtocols, ListenerRuntimePolicy, ListenerTimeouts,
        ListenerTlsConfig, LoadBalancingStrategy, NormalizedPath, PathMatcher, PolicyActionSpec,
        PolicyLifecycleState, PolicyScope, Provenance, ResourceSensitivity, RetryPolicy, RiskClass,
        Route, RouteId, SecretRef, Sha256Digest, StagedTlsBundle, Upstream, UpstreamHost,
        UpstreamId, UpstreamResponseLimits, UpstreamScheme, UpstreamTarget, UpstreamTimeouts,
    };
    use ossyra_telemetry::TelemetryMetrics;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct StagedDropTracker {
        committed: Arc<AtomicBool>,
        dropped_uncommitted: Arc<AtomicUsize>,
    }

    impl Drop for StagedDropTracker {
        fn drop(&mut self) {
            if !self.committed.load(Ordering::SeqCst) {
                self.dropped_uncommitted.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    struct MockTlsReloader {
        staged_count: AtomicUsize,
        committed_count: AtomicUsize,
        dropped_uncommitted: Arc<AtomicUsize>,
    }

    impl MockTlsReloader {
        fn new() -> Self {
            Self {
                staged_count: AtomicUsize::new(0),
                committed_count: AtomicUsize::new(0),
                dropped_uncommitted: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl TlsReloader for MockTlsReloader {
        fn stage_and_validate(
            &self,
            _listener_id: ListenerId,
            _cert_ref: &SecretRef,
            _key_ref: &SecretRef,
        ) -> Result<StagedTlsBundle, TlsReloadError> {
            self.staged_count.fetch_add(1, Ordering::SeqCst);
            Ok(StagedTlsBundle::new(StagedDropTracker {
                committed: Arc::new(AtomicBool::new(false)),
                dropped_uncommitted: Arc::clone(&self.dropped_uncommitted),
            }))
        }

        fn commit(&self, staged: StagedTlsBundle) {
            let tracker = staged
                .downcast::<StagedDropTracker>()
                .expect("expected StagedDropTracker");
            tracker.committed.store(true, Ordering::SeqCst);
            self.committed_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn tls_listener() -> ListenerConfig {
        let id = ListenerId::new();
        ListenerConfig {
            bootstrap: ListenerBootstrapConfig {
                id,
                name: "https".to_owned(),
                bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
                protocols: ListenerProtocols::Http1AndHttp2,
            },
            runtime: ListenerRuntimePolicy {
                listener_id: id,
                tls: Some(ListenerTlsConfig {
                    cert_ref: SecretRef::parse("file:///etc/ossyra/cert.pem").unwrap(),
                    key_ref: SecretRef::parse("file:///etc/ossyra/key.pem").unwrap(),
                    require_sni: true,
                }),
                limits: ListenerLimits::default(),
                timeouts: ListenerTimeouts::default(),
                forwarded_header_policy: ForwardedHeaderPolicy::default(),
                trusted_proxy_ids: Vec::new(),
            },
        }
    }

    fn valid_inventory_with_tls() -> ResolvedInventory {
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let origin = ConfigOrigin::StaticFile {
            source_path: "ossyra.toml".to_owned(),
        };
        let app_id = ApplicationId::new();
        let up_id = UpstreamId::new();
        ResolvedInventory {
            listeners: vec![tls_listener()],
            trusted_proxies: Vec::new(),
            applications: vec![Application {
                id: app_id,
                slug: "app".to_owned(),
                display_name: "App".to_owned(),
                description: None,
                hosts: vec![HostPattern::parse("app.example.com").unwrap()],
                default_upstream_id: Some(up_id),
                metadata: BTreeMap::new(),
                origin: origin.clone(),
                provenance: Provenance::Declared,
                created_at: now,
                updated_at: now,
            }],
            upstreams: vec![Upstream {
                id: up_id,
                name: "up".to_owned(),
                targets: vec![UpstreamTarget {
                    host: UpstreamHost::Hostname("backend.example.com".to_owned()),
                    port: 443,
                    scheme: UpstreamScheme::Https,
                    tls_server_name: Some("backend.example.com".to_owned()),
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
                origin: origin.clone(),
                provenance: Provenance::Declared,
            }],
            routes: vec![Route {
                id: RouteId::new(),
                application_id: app_id,
                name: "r1".to_owned(),
                hosts: vec![HostPattern::parse("app.example.com").unwrap()],
                path_matcher: PathMatcher::Prefix(NormalizedPath::parse("/api").unwrap()),
                methods: BTreeSet::from([HttpMethod::Get]),
                upstream_id: up_id,
                path_rewrite: None,
                allow_encoded_slashes: false,
                header_policy: Default::default(),
                timeouts: None,
                retry_policy: RetryPolicy::default(),
                sensitivity: ResourceSensitivity::Standard,
                origin,
                provenance: Provenance::Declared,
                enabled: true,
            }],
        }
    }

    fn promoted_inferred_policy(audit_id: AuditRecordId) -> (SecurityPolicy, PolicyVersion) {
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let policy_id = SecurityPolicyId::new();
        let version_id = PolicyVersionId::new();
        let policy = SecurityPolicy {
            id: policy_id,
            name: "inferred-deny".to_owned(),
            rationale: "block suspicious path".to_owned(),
            scope: PolicyScope::Global,
            active_version_id: Some(version_id),
            canary_version_id: None,
            last_known_good_version_id: None,
            risk_class: RiskClass::High,
            runtime_failure_mode: ossyra_domain::PolicyRuntimeFailureMode::FailClosed,
            created_at: now,
            updated_at: now,
        };
        let version = PolicyVersion {
            id: version_id,
            policy_id,
            version: 1,
            schema_version: 1,
            lifecycle_state: PolicyLifecycleState::Active,
            conditions: vec![],
            action_spec: PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
                status_code: 403,
                reason_code: "blocked".to_owned(),
                pinned_emergency: false,
            }),
            priority: 100,
            effective_from: None,
            expires_at: None,
            provenance: Provenance::Inferred,
            evidence: vec![],
            proposed_by: ActorRef::new("intel", "detector"),
            approval: Some(ApprovalRecord {
                approved_by: ActorRef::new("operator", "alice"),
                approval_audit_id: audit_id,
                approved_at: now,
                rationale: "verified incident".to_owned(),
            }),
            simulation_report_id: None,
            content_digest: Sha256Digest::compute("ossyra.policy.v1", b"v1"),
            created_at: now,
        };
        (policy, version)
    }

    #[test]
    fn compiler_requires_persisted_audit_record_and_full_binding_for_promoted_inferred_policy() {
        use ossyra_storage::NewAuditEntry;

        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let mut storage = SqliteStorage::open_in_memory().unwrap();
        let fake_audit_id = AuditRecordId::new();
        let (policy, mut version) = promoted_inferred_policy(fake_audit_id);

        // 1. Missing audit record -> MissingApprovalAuditRecord
        let err = ControlPlaneCompiler::compile(
            valid_inventory_with_tls(),
            vec![(policy.clone(), version.clone())],
            &storage,
            false,
            1,
            now,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            CompilerError::MissingApprovalAuditRecord {
                audit_id: missing,
                ..
            } if missing == fake_audit_id
        ));

        // 2. Wrong action ('route.upsert' instead of 'policy.approve') -> InvalidApprovalAuditBinding
        let wrong_action = storage
            .append_audit_record(&NewAuditEntry {
                actor: ActorRef::new("operator", "alice"),
                action: "route.upsert".to_owned(),
                target_kind: "policy_version".to_owned(),
                target_id: version.id.to_string(),
                timestamp: now,
                payload_json: "{}".to_owned(),
            })
            .unwrap();
        version.approval.as_mut().unwrap().approval_audit_id = wrong_action.id;
        assert!(matches!(
            ControlPlaneCompiler::compile(
                valid_inventory_with_tls(),
                vec![(policy.clone(), version.clone())],
                &storage,
                false,
                1,
                now,
            ),
            Err(CompilerError::InvalidApprovalAuditBinding { .. })
        ));

        // 3. Wrong target_id (different PolicyVersionId) -> InvalidApprovalAuditBinding
        let wrong_target = storage
            .append_audit_record(&NewAuditEntry {
                actor: ActorRef::new("operator", "alice"),
                action: "policy.approve".to_owned(),
                target_kind: "policy_version".to_owned(),
                target_id: PolicyVersionId::new().to_string(),
                timestamp: now,
                payload_json: "{}".to_owned(),
            })
            .unwrap();
        version.approval.as_mut().unwrap().approval_audit_id = wrong_target.id;
        assert!(matches!(
            ControlPlaneCompiler::compile(
                valid_inventory_with_tls(),
                vec![(policy.clone(), version.clone())],
                &storage,
                false,
                1,
                now,
            ),
            Err(CompilerError::InvalidApprovalAuditBinding { .. })
        ));

        // 4. Wrong actor -> InvalidApprovalAuditBinding
        let wrong_actor = storage
            .append_audit_record(&NewAuditEntry {
                actor: ActorRef::new("operator", "bob"),
                action: "policy.approve".to_owned(),
                target_kind: "policy_version".to_owned(),
                target_id: version.id.to_string(),
                timestamp: now,
                payload_json: "{}".to_owned(),
            })
            .unwrap();
        version.approval.as_mut().unwrap().approval_audit_id = wrong_actor.id;
        assert!(matches!(
            ControlPlaneCompiler::compile(
                valid_inventory_with_tls(),
                vec![(policy.clone(), version.clone())],
                &storage,
                false,
                1,
                now,
            ),
            Err(CompilerError::InvalidApprovalAuditBinding { .. })
        ));

        // 5. Full valid binding -> compiles cleanly!
        let valid_rec = storage
            .append_audit_record(&NewAuditEntry {
                actor: ActorRef::new("operator", "alice"),
                action: "policy.approve".to_owned(),
                target_kind: "policy_version".to_owned(),
                target_id: version.id.to_string(),
                timestamp: now,
                payload_json: "{}".to_owned(),
            })
            .unwrap();
        version.approval.as_mut().unwrap().approval_audit_id = valid_rec.id;
        let compiled = ControlPlaneCompiler::compile(
            valid_inventory_with_tls(),
            vec![(policy, version)],
            &storage,
            false,
            1,
            now,
        )
        .expect("should compile when approval audit record matches all bindings");
        assert_eq!(compiled.metadata.policy_versions.len(), 1);
    }

    #[test]
    fn two_phase_tls_reload_drops_staged_bundle_and_retains_lkg_on_compile_failure() {
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let storage = SqliteStorage::open_in_memory().unwrap();
        let initial = ControlPlaneCompiler::compile(
            valid_inventory_with_tls(),
            vec![],
            &storage,
            false,
            1,
            now,
        )
        .expect("initial snapshot");
        let publisher = SnapshotPublisher::new(initial, 4);
        let reader = publisher.reader();
        let health = DataPlaneHealthView::new(Arc::new(TelemetryMetrics::default()));
        health.set_snapshot_generation(1);

        let reloader = Arc::new(MockTlsReloader::new());
        let reloader_dyn: Arc<dyn TlsReloader> = reloader.clone();

        // Corrupt route to reference a non-existent upstream -> compile fails AFTER stage_and_validate!
        let mut bad_inv = valid_inventory_with_tls();
        bad_inv.routes[0].upstream_id = UpstreamId::new();

        let res = compile_and_publish_with_tls(
            CompileAndPublishRequest {
                bootstrap: &BootstrapConfig::default(),
                inventory: bad_inv,
                policies: vec![],
                audit_lookup: &storage,
                is_canary: false,
                compiled_at: now,
                tls_reloader: Some(&reloader_dyn),
            },
            &publisher,
            &health,
        );
        assert!(res.is_err());
        assert_eq!(reloader.staged_count.load(Ordering::SeqCst), 1);
        assert_eq!(reloader.committed_count.load(Ordering::SeqCst), 0);
        assert_eq!(reloader.dropped_uncommitted.load(Ordering::SeqCst), 1);
        assert_eq!(reader.load().metadata.generation, 1);
        assert_eq!(health.active_snapshot_generation(), 1);
    }

    #[test]
    fn two_phase_tls_reload_commits_after_successful_publish() {
        let now = Timestamp::from_epoch_millis(1_700_000_000_000);
        let storage = SqliteStorage::open_in_memory().unwrap();
        let initial = ControlPlaneCompiler::compile(
            valid_inventory_with_tls(),
            vec![],
            &storage,
            false,
            1,
            now,
        )
        .expect("initial snapshot");
        let publisher = SnapshotPublisher::new(initial, 4);
        let reader = publisher.reader();
        let health = DataPlaneHealthView::new(Arc::new(TelemetryMetrics::default()));
        health.set_snapshot_generation(1);

        let reloader = Arc::new(MockTlsReloader::new());
        let reloader_dyn: Arc<dyn TlsReloader> = reloader.clone();

        let published = compile_and_publish_with_tls(
            CompileAndPublishRequest {
                bootstrap: &BootstrapConfig::default(),
                inventory: valid_inventory_with_tls(),
                policies: vec![],
                audit_lookup: &storage,
                is_canary: false,
                compiled_at: now,
                tls_reloader: Some(&reloader_dyn),
            },
            &publisher,
            &health,
        )
        .expect("valid reload");

        assert_eq!(published.metadata.generation, 2);
        assert_eq!(reader.load().metadata.generation, 2);
        assert_eq!(health.active_snapshot_generation(), 2);
        assert_eq!(reloader.staged_count.load(Ordering::SeqCst), 1);
        assert_eq!(reloader.committed_count.load(Ordering::SeqCst), 1);
        assert_eq!(reloader.dropped_uncommitted.load(Ordering::SeqCst), 0);
    }
}
