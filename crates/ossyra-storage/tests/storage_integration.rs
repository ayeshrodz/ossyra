use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ossyra_domain::{
    ActorRef, AdvisoryAction, Application, ApplicationId, ApprovalRecord, AuditRecordId,
    CircuitBreakerConfig, ConfigOrigin, ConnectionPoolLimits, HeaderPolicy, HealthCheckConfig,
    HostPattern, HttpMethod, LoadBalancingStrategy, NormalizedPath, PathMatcher, PolicyActionSpec,
    PolicyCondition, PolicyLifecycleState, PolicyRuntimeFailureMode, PolicyScope, PolicyVersion,
    PolicyVersionId, Provenance, ResourceSensitivity, RetryPolicy, RiskClass, Route, RouteId,
    SecretBytes, SecretError, SecretReader, SecretRef, SecretScope, SecretWriter,
    SecurityEventCategory, SecurityPolicy, SecurityPolicyId, Severity, Sha256Digest, Timestamp,
    Upstream, UpstreamHost, UpstreamId, UpstreamResponseLimits, UpstreamScheme, UpstreamTarget,
    UpstreamTimeouts,
};
use ossyra_storage::{
    MAX_SECRET_BYTES, NewAuditEntry, ScopePolicy, ScopedSecretReader, ScopedSecretWriter,
    SecretStoreConfig, SqliteStorage, StorageError, genesis_prev_hash, run_migrations,
};
use rusqlite::Connection;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ossyra-storage-test-{}-{}-{}",
            std::process::id(),
            label,
            id
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sample_application() -> Application {
    Application {
        id: ApplicationId::new(),
        slug: "billing-api".to_owned(),
        display_name: "Billing API".to_owned(),
        description: Some("Core billing service".to_owned()),
        hosts: vec![HostPattern::parse("billing.example.com").unwrap()],
        default_upstream_id: None,
        metadata: BTreeMap::from([("tier".to_owned(), "gold".to_owned())]),
        origin: ConfigOrigin::DynamicApi,
        provenance: Provenance::Declared,
        created_at: Timestamp::from_epoch_millis(1_700_000_000_000),
        updated_at: Timestamp::from_epoch_millis(1_700_000_001_000),
    }
}

fn sample_upstream() -> Upstream {
    Upstream {
        id: UpstreamId::new(),
        name: "billing-pool".to_owned(),
        targets: vec![UpstreamTarget {
            host: UpstreamHost::LiteralIp(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 20))),
            port: 8443,
            scheme: UpstreamScheme::Https,
            tls_server_name: Some("billing.internal".to_owned()),
            weight: 100,
        }],
        allow_private_dns_targets: false,
        load_balancing: LoadBalancingStrategy::RoundRobin,
        health_check: HealthCheckConfig::default(),
        circuit_breaker: CircuitBreakerConfig::default(),
        timeouts: UpstreamTimeouts::default(),
        response_limits: UpstreamResponseLimits::default(),
        pool_limits: ConnectionPoolLimits::default(),
        tls_client_config: None,
        origin: ConfigOrigin::DynamicApi,
        provenance: Provenance::Declared,
    }
}

fn sample_route(app_id: ApplicationId, upstream_id: UpstreamId) -> Route {
    Route {
        id: RouteId::new(),
        application_id: app_id,
        name: "invoices-v1".to_owned(),
        hosts: vec![HostPattern::parse("billing.example.com").unwrap()],
        path_matcher: PathMatcher::Prefix(NormalizedPath::parse("/v1/invoices").unwrap()),
        methods: BTreeSet::from([HttpMethod::Get, HttpMethod::Post]),
        upstream_id,
        path_rewrite: None,
        allow_encoded_slashes: false,
        header_policy: HeaderPolicy::default(),
        timeouts: None,
        retry_policy: RetryPolicy::default(),
        sensitivity: ResourceSensitivity::Sensitive,
        origin: ConfigOrigin::DynamicApi,
        provenance: Provenance::Declared,
        enabled: true,
    }
}

fn sample_policy(app_id: ApplicationId) -> SecurityPolicy {
    SecurityPolicy {
        id: SecurityPolicyId::new(),
        name: "billing-protect".to_owned(),
        rationale: "Protect billing endpoints".to_owned(),
        scope: PolicyScope::Application(app_id),
        active_version_id: None,
        canary_version_id: None,
        last_known_good_version_id: None,
        risk_class: RiskClass::Medium,
        runtime_failure_mode: PolicyRuntimeFailureMode::FailClosed,
        created_at: Timestamp::from_epoch_millis(1_700_000_000_000),
        updated_at: Timestamp::from_epoch_millis(1_700_000_000_000),
    }
}

fn sample_policy_version(policy_id: SecurityPolicyId) -> PolicyVersion {
    let digest = Sha256Digest::compute("ossyra.policy_version.v1", b"v1-spec");
    PolicyVersion {
        id: PolicyVersionId::new(),
        policy_id,
        version: 1,
        schema_version: 1,
        lifecycle_state: PolicyLifecycleState::Proposed,
        conditions: vec![PolicyCondition::PathPrefix(
            NormalizedPath::parse("/v1/invoices").unwrap(),
        )],
        action_spec: PolicyActionSpec::Advisory(AdvisoryAction::EmitSecurityEvent {
            category: SecurityEventCategory::PolicyViolation,
            severity: Severity::Medium,
        }),
        priority: 100,
        effective_from: Some(Timestamp::from_epoch_millis(1_700_000_000_000)),
        expires_at: Some(Timestamp::from_epoch_millis(1_800_000_000_000)),
        provenance: Provenance::Declared,
        evidence: Vec::new(),
        proposed_by: ActorRef::new("operator", "alice"),
        approval: None,
        simulation_report_id: None,
        content_digest: digest,
        created_at: Timestamp::from_epoch_millis(1_700_000_000_000),
    }
}

#[test]
fn opens_file_db_with_wal_pragmas_and_required_tables() {
    let tmp = TempDirGuard::new("wal-pragmas");
    let db_path = tmp.path().join("ossyra.db");

    let storage = SqliteStorage::open(&db_path).expect("open file-backed sqlite");
    assert_eq!(
        storage.journal_mode().expect("journal_mode").to_lowercase(),
        "wal"
    );
    assert!(storage.foreign_keys_enabled().expect("foreign_keys"));
    assert_eq!(storage.busy_timeout_ms().expect("busy_timeout"), 5000);
    // SQLite PRAGMA synchronous=NORMAL reports integer 1
    assert_eq!(storage.synchronous_mode().expect("synchronous"), 1);

    // Verify all 7 required initial tables + schema_migrations exist
    let raw = Connection::open(&db_path).expect("raw connection");
    for table in [
        "schema_migrations",
        "applications",
        "routes",
        "upstreams",
        "security_policies",
        "policy_versions",
        "audit_records",
        "security_events",
    ] {
        let exists: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |r| r.get(0),
            )
            .expect("query sqlite_master");
        assert_eq!(exists, 1, "expected table '{table}' to exist");
    }
}

#[test]
fn migrations_are_idempotent_and_reject_tampered_checksums() {
    let tmp = TempDirGuard::new("migrations");
    let db_path = tmp.path().join("migrations.db");

    {
        let _storage = SqliteStorage::open(&db_path).expect("initial open & migrate");
    }

    // Re-running migrations must be a clean idempotent no-op
    let mut raw = Connection::open(&db_path).expect("open raw");
    let second = run_migrations(&mut raw).expect("second migration run");
    assert!(second.applied_versions.is_empty());
    assert!(second.current_version >= 1);

    // Tamper with stored migration checksum -> must fail closed on reopen
    raw.execute(
        "UPDATE schema_migrations SET checksum = ?1 WHERE version = 1",
        ["0000000000000000000000000000000000000000000000000000000000000000"],
    )
    .expect("tamper checksum");
    drop(raw);

    let err = SqliteStorage::open(&db_path)
        .err()
        .expect("reopen must fail closed on checksum mismatch");
    assert!(
        matches!(
            err,
            StorageError::MigrationChecksumMismatch { version: 1, .. }
        ),
        "expected MigrationChecksumMismatch, got {err:?}"
    );
}

#[test]
fn migrations_reject_unknown_newer_schema_version() {
    let tmp = TempDirGuard::new("unknown-migration");
    let db_path = tmp.path().join("future.db");
    {
        let _storage = SqliteStorage::open(&db_path).expect("initial open");
    }

    let raw = Connection::open(&db_path).expect("raw conn");
    raw.execute(
        "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (999, 'future', 'abcd', 0)",
        [],
    )
    .expect("insert future migration");
    drop(raw);

    let err = SqliteStorage::open(&db_path)
        .err()
        .expect("must fail closed on unknown newer migration");
    assert!(
        matches!(
            err,
            StorageError::UnknownAppliedMigration { version: 999, .. }
        ),
        "expected UnknownAppliedMigration, got {err:?}"
    );
}

#[test]
fn repository_crud_roundtrips_all_core_entities() {
    let mut storage = SqliteStorage::open_in_memory().expect("open in-memory");

    // Application CRUD
    let mut app = sample_application();
    storage.upsert_application(&app).expect("insert app");
    assert_eq!(storage.get_application(app.id).unwrap(), Some(app.clone()));
    app.display_name = "Billing API v2".to_owned();
    storage.upsert_application(&app).expect("update app");
    assert_eq!(storage.list_applications().unwrap().len(), 1);
    assert_eq!(
        storage
            .get_application(app.id)
            .unwrap()
            .unwrap()
            .display_name,
        "Billing API v2"
    );

    // Upstream CRUD
    let upstream = sample_upstream();
    storage.upsert_upstream(&upstream).expect("insert upstream");
    assert_eq!(
        storage.get_upstream(upstream.id).unwrap(),
        Some(upstream.clone())
    );
    assert_eq!(storage.list_upstreams().unwrap().len(), 1);

    // Route CRUD (requires valid application_id & upstream_id FK)
    let route = sample_route(app.id, upstream.id);
    storage.upsert_route(&route).expect("insert route");
    assert_eq!(storage.get_route(route.id).unwrap(), Some(route.clone()));
    assert_eq!(
        storage.list_routes_for_application(app.id).unwrap(),
        vec![route.clone()]
    );
    assert_eq!(storage.list_routes().unwrap().len(), 1);

    // SecurityPolicy & PolicyVersion CRUD
    let policy = sample_policy(app.id);
    storage
        .upsert_security_policy(&policy)
        .expect("insert policy");
    assert_eq!(
        storage.get_security_policy(policy.id).unwrap(),
        Some(policy.clone())
    );
    assert_eq!(storage.list_security_policies().unwrap().len(), 1);

    let pv = sample_policy_version(policy.id);
    let original_digest = pv.content_digest;
    storage
        .insert_policy_version(&pv)
        .expect("insert policy version");
    assert_eq!(storage.get_policy_version(pv.id).unwrap(), Some(pv.clone()));

    let approval = ApprovalRecord {
        approved_by: ActorRef::new("operator", "bob"),
        approval_audit_id: AuditRecordId::new(),
        approved_at: Timestamp::from_epoch_millis(1_700_000_005_000),
        rationale: "Reviewed and approved".to_owned(),
    };
    assert!(
        storage
            .update_policy_version_lifecycle(
                pv.id,
                PolicyLifecycleState::Active,
                Some(approval.clone())
            )
            .expect("update lifecycle")
    );
    let loaded_pv = storage.get_policy_version(pv.id).unwrap().unwrap();
    assert_eq!(loaded_pv.lifecycle_state, PolicyLifecycleState::Active);
    assert_eq!(loaded_pv.approval, Some(approval));
    assert_eq!(loaded_pv.content_digest, original_digest);
    assert_eq!(
        storage
            .list_policy_versions_for_policy(policy.id)
            .unwrap()
            .len(),
        1
    );

    // Clean deletes
    assert!(storage.delete_route(route.id).unwrap());
    assert!(!storage.delete_route(route.id).unwrap());
    assert!(storage.delete_upstream(upstream.id).unwrap());
    assert!(storage.delete_security_policy(policy.id).unwrap());
    assert!(storage.delete_application(app.id).unwrap());
}

#[test]
fn audit_chain_appends_verifies_and_detects_sql_update_and_delete_tampering() {
    let tmp = TempDirGuard::new("audit-chain");
    let db_path = tmp.path().join("audit.db");

    let mut storage = SqliteStorage::open(&db_path).expect("open audit db");

    // Empty chain verifies cleanly
    let empty_status = storage.verify_audit_chain().expect("verify empty chain");
    assert_eq!(empty_status.record_count, 0);
    assert_eq!(empty_status.last_seq, None);
    assert_eq!(empty_status.head_hash, None);

    let r1 = storage
        .append_audit_record(&NewAuditEntry {
            actor: ActorRef::new("operator", "alice"),
            action: "policy.propose".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: "pv-1".to_owned(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_001),
            payload_json: r#"{"risk":"medium"}"#.to_owned(),
        })
        .expect("append r1");
    assert_eq!(r1.seq, 1);
    assert_eq!(r1.prev_hash, genesis_prev_hash());

    let r2 = storage
        .append_audit_record(&NewAuditEntry {
            actor: ActorRef::new("operator", "bob"),
            action: "policy.approve".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: "pv-1".to_owned(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_002),
            payload_json: r#"{"decision":"approved"}"#.to_owned(),
        })
        .expect("append r2");
    assert_eq!(r2.seq, 2);
    assert_eq!(r2.prev_hash, r1.record_hash);

    let r3 = storage
        .append_audit_record(&NewAuditEntry {
            actor: ActorRef::new("system", "controlplane"),
            action: "policy.activate".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: "pv-1".to_owned(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_003),
            payload_json: r#"{"generation":2}"#.to_owned(),
        })
        .expect("append r3");
    assert_eq!(r3.seq, 3);
    assert_eq!(r3.prev_hash, r2.record_hash);

    let listed = storage
        .list_audit_records(Some(1), Some(2))
        .expect("list paginated");
    assert_eq!(listed, vec![r2.clone(), r3.clone()]);

    let status = storage.verify_audit_chain().expect("verify valid chain");
    assert_eq!(status.record_count, 3);
    assert_eq!(status.last_seq, Some(3));
    assert_eq!(status.head_hash, Some(r3.record_hash));

    // Tamper #1: Direct SQL UPDATE on row 2 payload_json MUST fail closed!
    let attacker = Connection::open(&db_path).expect("attacker raw conn");
    attacker
        .execute(
            "UPDATE audit_records SET payload_json = ?1 WHERE seq = 2",
            [r#"{"decision":"tampered"}"#],
        )
        .expect("attacker update");

    let err = storage
        .verify_audit_chain()
        .expect_err("verify_audit_chain must fail closed after SQL UPDATE");
    match err {
        StorageError::AuditChainTamper(tamper) => {
            assert_eq!(tamper.seq, 2);
            assert_ne!(tamper.expected, tamper.actual);
        }
        other => panic!("expected AuditChainTamper, got {other:?}"),
    }

    // Restore row 2, then Tamper #2: Direct SQL DELETE on row 2 MUST fail closed!
    attacker
        .execute(
            "UPDATE audit_records SET payload_json = ?1 WHERE seq = 2",
            [r#"{"decision":"approved"}"#],
        )
        .expect("restore row 2");
    assert!(storage.verify_audit_chain().is_ok());

    attacker
        .execute("DELETE FROM audit_records WHERE seq = 2", [])
        .expect("attacker delete");

    let err = storage
        .verify_audit_chain()
        .expect_err("verify_audit_chain must fail closed after SQL DELETE");
    assert!(
        matches!(err, StorageError::AuditChainTamper(ref t) if t.seq == 2),
        "expected AuditChainTamper at seq 2, got {err:?}"
    );
}

#[test]
fn secrets_file_enforces_0600_permissions_scope_and_symlink_escape() {
    let tmp = TempDirGuard::new("secrets-file");
    let allowed_dir = tmp.path().join("tls-secrets");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    // 0600 secret inside allowed dir -> ACCEPTED
    let good_key = allowed_dir.join("server.key");
    fs::write(&good_key, b"private-key-material").unwrap();
    fs::set_permissions(&good_key, fs::Permissions::from_mode(0o600)).unwrap();

    // 0644 secret inside allowed dir -> REJECTED
    let world_readable = allowed_dir.join("too-open.key");
    fs::write(&world_readable, b"leaky-key").unwrap();
    fs::set_permissions(&world_readable, fs::Permissions::from_mode(0o644)).unwrap();

    // Outside secret (even 0600) + symlink inside allowed dir pointing outside -> REJECTED
    let outside_secret = outside_dir.join("other.key");
    fs::write(&outside_secret, b"outside-key").unwrap();
    fs::set_permissions(&outside_secret, fs::Permissions::from_mode(0o600)).unwrap();
    let escaping_symlink = allowed_dir.join("escape.key");
    symlink(&outside_secret, &escaping_symlink).unwrap();

    let mut scopes = HashMap::new();
    scopes.insert(
        SecretScope::TlsKey,
        ScopePolicy {
            allowed_dirs: vec![allowed_dir.clone()],
            ..ScopePolicy::default()
        },
    );
    let config = SecretStoreConfig {
        scopes,
        credentials_directory: None,
    };

    let tls_reader = ScopedSecretReader::new(SecretScope::TlsKey, config.clone());
    assert_eq!(tls_reader.allowed_scope(), SecretScope::TlsKey);

    let good_ref = SecretRef::parse(&format!("file://{}", good_key.display())).unwrap();
    let bytes = tls_reader.read_secret(&good_ref).expect("read 0600 key");
    assert_eq!(bytes.expose_bytes(), b"private-key-material");
    assert_eq!(format!("{bytes:?}"), "[REDACTED]");

    let open_ref = SecretRef::parse(&format!("file://{}", world_readable.display())).unwrap();
    assert!(
        matches!(
            tls_reader.read_secret(&open_ref),
            Err(SecretError::Backend(_))
        ),
        "0644 file must be rejected"
    );

    let escape_ref = SecretRef::parse(&format!("file://{}", escaping_symlink.display())).unwrap();
    assert!(
        matches!(
            tls_reader.read_secret(&escape_ref),
            Err(SecretError::ScopeDenied {
                scope: SecretScope::TlsKey
            })
        ),
        "symlink escaping allowed dir must be denied"
    );

    let outside_ref = SecretRef::parse(&format!("file://{}", outside_secret.display())).unwrap();
    assert!(
        matches!(
            tls_reader.read_secret(&outside_ref),
            Err(SecretError::ScopeDenied {
                scope: SecretScope::TlsKey
            })
        ),
        "path outside allowed dir must be denied"
    );

    // Wrong scope reader must be denied even on valid 0600 TLS key
    let admin_reader = ScopedSecretReader::new(SecretScope::AdminToken, config.clone());
    assert!(matches!(
        admin_reader.read_secret(&good_ref),
        Err(SecretError::ScopeDenied {
            scope: SecretScope::AdminToken
        })
    ));

    // SecretWriter writes 0600 file in allowed scope and deletes cleanly
    let writer = ScopedSecretWriter::new(config);
    let written_path = allowed_dir.join("rotated.key");
    let written_ref = SecretRef::parse(&format!("file://{}", written_path.display())).unwrap();
    writer
        .write_secret(
            &written_ref,
            SecretScope::TlsKey,
            &SecretBytes::new(b"new-key-bytes".to_vec()),
        )
        .expect("write secret");
    let mode = fs::metadata(&written_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert_eq!(
        tls_reader.read_secret(&written_ref).unwrap().expose_bytes(),
        b"new-key-bytes"
    );
    writer
        .delete_secret(&written_ref, SecretScope::TlsKey)
        .expect("delete secret");
    assert!(!written_path.exists());
}

#[test]
fn secrets_env_and_systemd_cred_enforce_scope_and_prefer_systemd() {
    let tmp = TempDirGuard::new("secrets-systemd");
    let cred_dir = tmp.path().join("creds");
    let fallback_dir = tmp.path().join("fallback");
    fs::create_dir_all(&cred_dir).unwrap();
    fs::create_dir_all(&fallback_dir).unwrap();

    fs::write(cred_dir.join("ossyra_admin_token"), b"from-systemd-cred").unwrap();
    let fallback_file = fallback_dir.join("admin.token");
    fs::write(&fallback_file, b"from-fallback-file").unwrap();
    fs::set_permissions(&fallback_file, fs::Permissions::from_mode(0o600)).unwrap();

    let mut scopes = HashMap::new();
    scopes.insert(
        SecretScope::AdminToken,
        ScopePolicy {
            allowed_dirs: vec![fallback_dir.clone()],
            allowed_env_prefixes: vec!["OSSYRA_TEST_ADMIN_".to_owned()],
            allowed_env_vars: BTreeSet::from(["PATH".to_owned()]),
            allowed_systemd_cred_prefixes: vec!["ossyra_admin_".to_owned()],
            allowed_systemd_creds: BTreeSet::new(),
        },
    );

    let config_with_systemd = SecretStoreConfig {
        scopes: scopes.clone(),
        credentials_directory: Some(cred_dir),
    };
    let reader = ScopedSecretReader::new(SecretScope::AdminToken, config_with_systemd);

    // Direct systemd-cred:// read succeeds when allowed
    let cred_ref = SecretRef::parse("systemd-cred://ossyra_admin_token").unwrap();
    let cred_bytes = reader.read_secret(&cred_ref).expect("read systemd-cred");
    assert_eq!(cred_bytes.expose_bytes(), b"from-systemd-cred");
    assert_eq!(format!("{cred_bytes:?}"), "[REDACTED]");

    // Unlisted systemd-cred:// is denied
    let denied_cred = SecretRef::parse("systemd-cred://other_service_key").unwrap();
    assert!(matches!(
        reader.read_secret(&denied_cred),
        Err(SecretError::ScopeDenied {
            scope: SecretScope::AdminToken
        })
    ));

    // resolve_preferring_systemd prefers systemd-cred when credentials_directory is set
    let fallback_ref = SecretRef::parse(&format!("file://{}", fallback_file.display())).unwrap();
    let preferred = reader
        .resolve_preferring_systemd("ossyra_admin_token", &fallback_ref)
        .expect("prefer systemd-cred");
    assert_eq!(preferred.expose_bytes(), b"from-systemd-cred");

    // env:// allowlisted variable works (PATH is always set on Linux; no unsafe set_var needed!)
    let allowed_env = SecretRef::parse("env://PATH").unwrap();
    assert!(!reader.read_secret(&allowed_env).unwrap().is_empty());

    // env:// non-allowlisted variable is denied
    let denied_env = SecretRef::parse("env://HOME").unwrap();
    assert!(matches!(
        reader.read_secret(&denied_env),
        Err(SecretError::ScopeDenied {
            scope: SecretScope::AdminToken
        })
    ));

    // When credentials_directory is None (and CREDENTIALS_DIRECTORY is unset in test env),
    // resolve_preferring_systemd falls back to the file:// ref.
    if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() {
        let fallback_reader = ScopedSecretReader::new(
            SecretScope::AdminToken,
            SecretStoreConfig {
                scopes,
                credentials_directory: None,
            },
        );
        let fallback = fallback_reader
            .resolve_preferring_systemd("ossyra_admin_token", &fallback_ref)
            .expect("fallback to file:// when CREDENTIALS_DIRECTORY absent");
        assert_eq!(fallback.expose_bytes(), b"from-fallback-file");
    }
}

#[test]
fn foreign_keys_reject_orphan_routes_and_audit_detects_reordering() {
    let tmp = TempDirGuard::new("fk-and-reorder");
    let db_path = tmp.path().join("fk.db");
    let mut storage = SqliteStorage::open(&db_path).expect("open db");

    // Inserting a route referencing non-existent application & upstream must fail FK check
    let orphan_route = sample_route(ApplicationId::new(), UpstreamId::new());
    assert!(
        storage.upsert_route(&orphan_route).is_err(),
        "foreign_keys=ON must reject orphan route"
    );

    // Append 2 audit records and verify domain conversion
    let r1 = storage
        .append_audit_record(&NewAuditEntry {
            actor: ActorRef::new("operator", "alice"),
            action: "route.create".to_owned(),
            target_kind: "route".to_owned(),
            target_id: "r-1".to_owned(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_010),
            payload_json: r#"{"step":1}"#.to_owned(),
        })
        .unwrap();
    let r2 = storage
        .append_audit_record(&NewAuditEntry {
            actor: ActorRef::new("operator", "alice"),
            action: "route.update".to_owned(),
            target_kind: "route".to_owned(),
            target_id: "r-1".to_owned(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_020),
            payload_json: r#"{"step":2}"#.to_owned(),
        })
        .unwrap();
    assert_eq!(r1.to_domain_record().prev_digest, None);
    assert_eq!(r2.to_domain_record().prev_digest, Some(r1.record_hash));

    // Reorder rows 1 and 2 via raw SQL -> verify_audit_chain must fail closed!
    let attacker = Connection::open(&db_path).unwrap();
    attacker
        .execute_batch(
            "BEGIN;
             UPDATE audit_records SET seq = 99 WHERE seq = 1;
             UPDATE audit_records SET seq = 1 WHERE seq = 2;
             UPDATE audit_records SET seq = 2 WHERE seq = 99;
             COMMIT;",
        )
        .unwrap();

    assert!(matches!(
        storage.verify_audit_chain(),
        Err(StorageError::AuditChainTamper(ref t)) if t.seq == 1
    ));
}

#[test]
fn secret_writer_rejects_non_file_schemes_and_symlink_overwrite() {
    let tmp = TempDirGuard::new("writer-guards");
    let allowed_dir = tmp.path().join("allowed");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&allowed_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let outside_target = outside_dir.join("victim.key");
    fs::write(&outside_target, b"original").unwrap();
    let link_path = allowed_dir.join("link.key");
    symlink(&outside_target, &link_path).unwrap();

    let mut scopes = HashMap::new();
    scopes.insert(
        SecretScope::TlsKey,
        ScopePolicy {
            allowed_dirs: vec![allowed_dir],
            ..ScopePolicy::default()
        },
    );
    let writer = ScopedSecretWriter::new(SecretStoreConfig {
        scopes,
        credentials_directory: None,
    });
    let payload = SecretBytes::new(b"overwrite".to_vec());

    // Reject env:// and systemd-cred:// writes
    assert!(matches!(
        writer.write_secret(
            &SecretRef::parse("env://OSSYRA_TLS_KEY").unwrap(),
            SecretScope::TlsKey,
            &payload
        ),
        Err(SecretError::Backend(_))
    ));
    assert!(matches!(
        writer.write_secret(
            &SecretRef::parse("systemd-cred://tls_key").unwrap(),
            SecretScope::TlsKey,
            &payload
        ),
        Err(SecretError::Backend(_))
    ));

    // Reject symlink overwrite inside allowed directory
    let link_ref = SecretRef::parse(&format!("file://{}", link_path.display())).unwrap();
    assert!(matches!(
        writer.write_secret(&link_ref, SecretScope::TlsKey, &payload),
        Err(SecretError::ScopeDenied {
            scope: SecretScope::TlsKey
        })
    ));
    assert_eq!(fs::read(&outside_target).unwrap(), b"original");
}

#[test]
fn audit_chain_rejects_tampered_record_id_and_invalid_uuid() {
    let tmp = TempDirGuard::new("audit-id-tamper");
    let db_path = tmp.path().join("audit-id.db");
    let mut storage = SqliteStorage::open(&db_path).expect("open db");

    let rec = storage
        .append_audit_record(&NewAuditEntry {
            actor: ActorRef::new("operator", "alice"),
            action: "policy.approve".to_owned(),
            target_kind: "policy_version".to_owned(),
            target_id: "pv-1".to_owned(),
            timestamp: Timestamp::from_epoch_millis(1_700_000_000_100),
            payload_json: r#"{"ok":true}"#.to_owned(),
        })
        .expect("append record");
    assert!(storage.verify_audit_chain().is_ok());

    let attacker = Connection::open(&db_path).expect("attacker raw conn");
    let forged_id = AuditRecordId::new();
    attacker
        .execute(
            "UPDATE audit_records SET id = ?1 WHERE seq = 1",
            [forged_id.to_string()],
        )
        .expect("tamper id to forged uuid");
    assert!(
        matches!(
            storage.verify_audit_chain(),
            Err(StorageError::AuditChainTamper(ref t)) if t.seq == 1
        ),
        "tampering audit_records.id to another valid UUID must fail verify_audit_chain"
    );

    attacker
        .execute(
            "UPDATE audit_records SET id = ?1 WHERE seq = 1",
            ["not-a-valid-uuid"],
        )
        .expect("tamper id to invalid uuid");
    assert!(
        matches!(
            storage.verify_audit_chain(),
            Err(StorageError::AuditChainTamper(ref t)) if t.seq == 1
        ),
        "tampering audit_records.id to invalid UUID must fail verify_audit_chain"
    );

    // Restore original id -> chain verifies again
    attacker
        .execute(
            "UPDATE audit_records SET id = ?1 WHERE seq = 1",
            [rec.id.to_string()],
        )
        .expect("restore original id");
    assert!(storage.verify_audit_chain().is_ok());
}

#[test]
fn file_db_creates_0600_and_rejects_0644_existing_db() {
    let tmp = TempDirGuard::new("db-perms");
    let db_path = tmp.path().join("secure.db");

    {
        let _storage = SqliteStorage::open(&db_path).expect("create file db");
        let db_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(db_mode, 0o600, "newly created SQLite DB must be 0600");

        for suffix in ["-wal", "-shm"] {
            let mut companion = db_path.as_os_str().to_os_string();
            companion.push(suffix);
            let companion_path = PathBuf::from(companion);
            if companion_path.exists() {
                let mode = fs::metadata(&companion_path).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    mode, 0o600,
                    "SQLite companion '{suffix}' must be tightened to 0600"
                );
            }
        }
    }

    // Relax DB file permissions to 0644 -> reopen must fail closed
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = SqliteStorage::open(&db_path)
        .err()
        .expect("reopen of 0644 DB must fail closed");
    assert!(
        matches!(err, StorageError::Validation(_)),
        "expected StorageError::Validation on 0644 DB, got {err:?}"
    );
}

#[test]
fn secrets_reader_uses_nofollow_hides_out_of_scope_existence_and_caps_at_1mib() {
    let tmp = TempDirGuard::new("secrets-hardening");
    let allowed_dir = tmp.path().join("allowed");
    fs::create_dir_all(&allowed_dir).unwrap();

    // Symlink INSIDE allowed dir pointing to another valid 0600 file INSIDE allowed dir -> O_NOFOLLOW rejects
    let real_secret = allowed_dir.join("real.key");
    fs::write(&real_secret, b"real-key").unwrap();
    fs::set_permissions(&real_secret, fs::Permissions::from_mode(0o600)).unwrap();
    let internal_link = allowed_dir.join("alias.key");
    symlink(&real_secret, &internal_link).unwrap();

    // Oversized secret (1 MiB + 1 byte) -> fails closed
    let oversized = allowed_dir.join("huge.key");
    fs::write(&oversized, vec![b'A'; (MAX_SECRET_BYTES as usize) + 1]).unwrap();
    fs::set_permissions(&oversized, fs::Permissions::from_mode(0o600)).unwrap();

    let mut scopes = HashMap::new();
    scopes.insert(
        SecretScope::TlsKey,
        ScopePolicy {
            allowed_dirs: vec![allowed_dir.clone()],
            ..ScopePolicy::default()
        },
    );
    let config = SecretStoreConfig {
        scopes,
        credentials_directory: None,
    };
    let reader = ScopedSecretReader::new(SecretScope::TlsKey, config.clone());

    let alias_ref = SecretRef::parse(&format!("file://{}", internal_link.display())).unwrap();
    assert!(
        matches!(
            reader.read_secret(&alias_ref),
            Err(SecretError::ScopeDenied {
                scope: SecretScope::TlsKey
            })
        ),
        "O_NOFOLLOW must reject symlinks even within allowed_dir"
    );

    // Nonexistent out-of-scope path must return ScopeDenied (no existence oracle!)
    let nonexistent_outside = tmp.path().join("nonexistent-dir").join("missing.key");
    let outside_ref =
        SecretRef::parse(&format!("file://{}", nonexistent_outside.display())).unwrap();
    assert!(
        matches!(
            reader.read_secret(&outside_ref),
            Err(SecretError::ScopeDenied {
                scope: SecretScope::TlsKey
            })
        ),
        "out-of-scope nonexistent path must return ScopeDenied, not NotFound"
    );

    // Oversized secret (> 1 MiB) must fail closed
    let huge_ref = SecretRef::parse(&format!("file://{}", oversized.display())).unwrap();
    assert!(
        matches!(reader.read_secret(&huge_ref), Err(SecretError::Backend(_))),
        "secret larger than 1 MiB must fail closed"
    );

    // Atomic writer replaces existing file cleanly and leaves zero leftover temp files
    let writer = ScopedSecretWriter::new(config);
    let real_ref = SecretRef::parse(&format!("file://{}", real_secret.display())).unwrap();
    writer
        .write_secret(
            &real_ref,
            SecretScope::TlsKey,
            &SecretBytes::new(b"atomically-rotated".to_vec()),
        )
        .expect("atomic overwrite");
    assert_eq!(
        reader.read_secret(&real_ref).unwrap().expose_bytes(),
        b"atomically-rotated"
    );
    let leftover_tmps: Vec<_> = fs::read_dir(&allowed_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".ossyra-tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic write must leave zero temp files behind"
    );
}

#[test]
fn policy_version_rejects_approval_overwrite_and_indexed_column_mismatch() {
    let tmp = TempDirGuard::new("pv-integrity");
    let db_path = tmp.path().join("pv.db");
    let mut storage = SqliteStorage::open(&db_path).expect("open db");

    let app = sample_application();
    storage.upsert_application(&app).unwrap();
    let policy = sample_policy(app.id);
    storage.upsert_security_policy(&policy).unwrap();
    let pv = sample_policy_version(policy.id);
    storage.insert_policy_version(&pv).unwrap();

    let approval_1 = ApprovalRecord {
        approved_by: ActorRef::new("operator", "alice"),
        approval_audit_id: AuditRecordId::new(),
        approved_at: Timestamp::from_epoch_millis(1_700_000_005_000),
        rationale: "First approval".to_owned(),
    };
    assert!(
        storage
            .update_policy_version_lifecycle(
                pv.id,
                PolicyLifecycleState::Active,
                Some(approval_1.clone())
            )
            .unwrap()
    );

    // Attempting to overwrite an already-attached ApprovalRecord must fail closed
    let approval_2 = ApprovalRecord {
        approved_by: ActorRef::new("operator", "mallory"),
        approval_audit_id: AuditRecordId::new(),
        approved_at: Timestamp::from_epoch_millis(1_700_000_006_000),
        rationale: "Forged second approval".to_owned(),
    };
    let err = storage
        .update_policy_version_lifecycle(pv.id, PolicyLifecycleState::Active, Some(approval_2))
        .expect_err("overwriting an existing approval record must be rejected");
    assert!(matches!(err, StorageError::Validation(_)));

    // State transition with approval=None still works and preserves approval_1
    assert!(
        storage
            .update_policy_version_lifecycle(pv.id, PolicyLifecycleState::Paused, None)
            .unwrap()
    );
    let loaded = storage.get_policy_version(pv.id).unwrap().unwrap();
    assert_eq!(loaded.lifecycle_state, PolicyLifecycleState::Paused);
    assert_eq!(loaded.approval, Some(approval_1));

    // Tampering indexed content_digest column -> get/list must fail closed with InvalidRow
    let raw = Connection::open(&db_path).unwrap();
    raw.execute(
        "UPDATE policy_versions SET content_digest = ?1 WHERE id = ?2",
        [
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            &pv.id.to_string(),
        ],
    )
    .unwrap();
    assert!(matches!(
        storage.get_policy_version(pv.id),
        Err(StorageError::InvalidRow {
            table: "policy_versions",
            ..
        })
    ));
    assert!(matches!(
        storage.list_policy_versions_for_policy(policy.id),
        Err(StorageError::InvalidRow {
            table: "policy_versions",
            ..
        })
    ));
}
