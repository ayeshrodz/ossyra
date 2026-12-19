//! SQLite WAL database engine and entity repositories.
//!
//! All queries are strictly parameterized with zero SQL string interpolation.
//! Domain structs persisted here never contain plaintext secrets (`SecretRef` only).

use std::path::Path;

#[cfg(unix)]
use std::ffi::OsString;
#[cfg(unix)]
use std::fs::{self, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use ossyra_domain::{
    Application, ApplicationId, ApprovalRecord, AuditRecordId, ConfigOrigin, PolicyLifecycleState,
    PolicyVersion, PolicyVersionId, Route, RouteId, SecurityEventCategory, SecurityEventId,
    SecurityPolicy, SecurityPolicyId, Severity, Timestamp, Upstream, UpstreamId,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::audit::{
    AuditChainStatus, NewAuditEntry, StoredAuditRecord, append_audit_record,
    get_audit_record_by_id, list_audit_records, verify_audit_chain,
};
use crate::error::StorageError;
use crate::migrations::run_migrations;

/// SQLite WAL-backed persistence handle for Ossyra control-plane state and audit records.
pub struct SqliteStorage {
    conn: Connection,
}

impl SqliteStorage {
    /// Opens or creates a file-backed SQLite database, enforces Unix `0600` file permissions
    /// (failing closed on overly permissive existing DB files), configures WAL pragmas,
    /// runs migrations, and tightens `-wal`/`-shm` companion files to `0600` when present.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        prepare_and_check_db_file_permissions(path)?;
        let mut conn = Connection::open(path)?;
        configure_pragmas(&conn)?;
        run_migrations(&mut conn)?;
        tighten_wal_companion_permissions(path)?;
        Ok(Self { conn })
    }

    /// Opens an in-memory SQLite database, configures pragmas, and runs migrations.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut conn = Connection::open_in_memory()?;
        configure_pragmas(&conn)?;
        run_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Returns the active SQLite `journal_mode`.
    pub fn journal_mode(&self) -> Result<String, StorageError> {
        Ok(self
            .conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))?)
    }

    /// Returns whether SQLite `foreign_keys` enforcement is active.
    pub fn foreign_keys_enabled(&self) -> Result<bool, StorageError> {
        let val: i64 = self
            .conn
            .query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        Ok(val != 0)
    }

    /// Returns the active `busy_timeout` in milliseconds.
    pub fn busy_timeout_ms(&self) -> Result<i64, StorageError> {
        Ok(self
            .conn
            .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))?)
    }

    /// Returns the active `synchronous` pragma integer (`1` = `NORMAL`, `2` = `FULL`).
    pub fn synchronous_mode(&self) -> Result<i64, StorageError> {
        Ok(self
            .conn
            .query_row("PRAGMA synchronous;", [], |r| r.get(0))?)
    }

    // -------------------------------------------------------------------------
    // Applications
    // -------------------------------------------------------------------------

    pub fn upsert_application(&self, app: &Application) -> Result<(), StorageError> {
        let payload = serde_json::to_string(app)?;
        let origin = origin_label(&app.origin);
        self.conn.execute(
            "INSERT INTO applications (id, slug, origin, payload_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 slug = excluded.slug,
                 origin = excluded.origin,
                 payload_json = excluded.payload_json,
                 updated_at = excluded.updated_at",
            params![
                app.id.to_string(),
                app.slug,
                origin,
                payload,
                app.created_at.as_epoch_nanos(),
                app.updated_at.as_epoch_nanos(),
            ],
        )?;
        Ok(())
    }

    pub fn get_application(&self, id: ApplicationId) -> Result<Option<Application>, StorageError> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM applications WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        payload
            .map(|json| deserialize_row("applications", &json))
            .transpose()
    }

    pub fn list_applications(&self) -> Result<Vec<Application>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM applications ORDER BY created_at ASC, id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(deserialize_row("applications", &row?)?);
        }
        Ok(out)
    }

    pub fn delete_application(&self, id: ApplicationId) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "DELETE FROM applications WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // Upstreams
    // -------------------------------------------------------------------------

    pub fn upsert_upstream(&self, upstream: &Upstream) -> Result<(), StorageError> {
        let payload = serde_json::to_string(upstream)?;
        let origin = origin_label(&upstream.origin);
        self.conn.execute(
            "INSERT INTO upstreams (id, name, origin, payload_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 origin = excluded.origin,
                 payload_json = excluded.payload_json",
            params![upstream.id.to_string(), upstream.name, origin, payload],
        )?;
        Ok(())
    }

    pub fn get_upstream(&self, id: UpstreamId) -> Result<Option<Upstream>, StorageError> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM upstreams WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        payload
            .map(|json| deserialize_row("upstreams", &json))
            .transpose()
    }

    pub fn list_upstreams(&self) -> Result<Vec<Upstream>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM upstreams ORDER BY name ASC, id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(deserialize_row("upstreams", &row?)?);
        }
        Ok(out)
    }

    pub fn delete_upstream(&self, id: UpstreamId) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "DELETE FROM upstreams WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // Routes
    // -------------------------------------------------------------------------

    pub fn upsert_route(&self, route: &Route) -> Result<(), StorageError> {
        let payload = serde_json::to_string(route)?;
        let origin = origin_label(&route.origin);
        let enabled = i64::from(route.enabled);
        self.conn.execute(
            "INSERT INTO routes (id, application_id, upstream_id, origin, enabled, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                 application_id = excluded.application_id,
                 upstream_id = excluded.upstream_id,
                 origin = excluded.origin,
                 enabled = excluded.enabled,
                 payload_json = excluded.payload_json",
            params![
                route.id.to_string(),
                route.application_id.to_string(),
                route.upstream_id.to_string(),
                origin,
                enabled,
                payload,
            ],
        )?;
        Ok(())
    }

    pub fn get_route(&self, id: RouteId) -> Result<Option<Route>, StorageError> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM routes WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        payload
            .map(|json| deserialize_row("routes", &json))
            .transpose()
    }

    pub fn list_routes(&self) -> Result<Vec<Route>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM routes ORDER BY id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(deserialize_row("routes", &row?)?);
        }
        Ok(out)
    }

    pub fn list_routes_for_application(
        &self,
        application_id: ApplicationId,
    ) -> Result<Vec<Route>, StorageError> {
        let mut stmt = self
            .conn
            .prepare("SELECT payload_json FROM routes WHERE application_id = ?1 ORDER BY id ASC")?;
        let rows = stmt.query_map(params![application_id.to_string()], |r| {
            r.get::<_, String>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(deserialize_row("routes", &row?)?);
        }
        Ok(out)
    }

    pub fn delete_route(&self, id: RouteId) -> Result<bool, StorageError> {
        let changed = self
            .conn
            .execute("DELETE FROM routes WHERE id = ?1", params![id.to_string()])?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // SecurityPolicies
    // -------------------------------------------------------------------------

    pub fn upsert_security_policy(&self, policy: &SecurityPolicy) -> Result<(), StorageError> {
        let scope_json = serde_json::to_string(&policy.scope)?;
        let payload = serde_json::to_string(policy)?;
        self.conn.execute(
            "INSERT INTO security_policies (
                id, name, scope_json, active_version_id, canary_version_id,
                last_known_good_version_id, payload_json, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                scope_json = excluded.scope_json,
                active_version_id = excluded.active_version_id,
                canary_version_id = excluded.canary_version_id,
                last_known_good_version_id = excluded.last_known_good_version_id,
                payload_json = excluded.payload_json,
                updated_at = excluded.updated_at",
            params![
                policy.id.to_string(),
                policy.name,
                scope_json,
                policy.active_version_id.map(|v| v.to_string()),
                policy.canary_version_id.map(|v| v.to_string()),
                policy.last_known_good_version_id.map(|v| v.to_string()),
                payload,
                policy.created_at.as_epoch_nanos(),
                policy.updated_at.as_epoch_nanos(),
            ],
        )?;
        Ok(())
    }

    pub fn get_security_policy(
        &self,
        id: SecurityPolicyId,
    ) -> Result<Option<SecurityPolicy>, StorageError> {
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM security_policies WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        payload
            .map(|json| deserialize_row("security_policies", &json))
            .transpose()
    }

    pub fn list_security_policies(&self) -> Result<Vec<SecurityPolicy>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload_json FROM security_policies ORDER BY created_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(deserialize_row("security_policies", &row?)?);
        }
        Ok(out)
    }

    pub fn delete_security_policy(&self, id: SecurityPolicyId) -> Result<bool, StorageError> {
        let changed = self.conn.execute(
            "DELETE FROM security_policies WHERE id = ?1",
            params![id.to_string()],
        )?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // PolicyVersions
    // -------------------------------------------------------------------------

    pub fn insert_policy_version(&self, version: &PolicyVersion) -> Result<(), StorageError> {
        version
            .validate()
            .map_err(|e| StorageError::Validation(e.to_string()))?;
        let lifecycle_state = serde_json::to_string(&version.lifecycle_state)?;
        let payload = serde_json::to_string(version)?;
        let version_i64 = i64::try_from(version.version).map_err(|_| {
            StorageError::Validation("policy version exceeded SQLite i64 range".to_owned())
        })?;
        self.conn.execute(
            "INSERT INTO policy_versions (
                id, policy_id, version, lifecycle_state, content_digest, payload_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                version.id.to_string(),
                version.policy_id.to_string(),
                version_i64,
                lifecycle_state,
                version.content_digest.to_string(),
                payload,
                version.created_at.as_epoch_nanos(),
            ],
        )?;
        Ok(())
    }

    pub fn get_policy_version(
        &self,
        id: PolicyVersionId,
    ) -> Result<Option<PolicyVersion>, StorageError> {
        let row: Option<(String, String, String, String)> = self
            .conn
            .query_row(
                "SELECT id, policy_id, content_digest, payload_json
                 FROM policy_versions
                 WHERE id = ?1",
                params![id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        row.map(|(col_id, col_policy_id, col_digest, json)| {
            parse_and_verify_policy_version_row(&col_id, &col_policy_id, &col_digest, &json)
        })
        .transpose()
    }

    pub fn list_policy_versions_for_policy(
        &self,
        policy_id: SecurityPolicyId,
    ) -> Result<Vec<PolicyVersion>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, policy_id, content_digest, payload_json
             FROM policy_versions
             WHERE policy_id = ?1
             ORDER BY version ASC",
        )?;
        let rows = stmt.query_map(params![policy_id.to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (col_id, col_policy_id, col_digest, json) = row?;
            out.push(parse_and_verify_policy_version_row(
                &col_id,
                &col_policy_id,
                &col_digest,
                &json,
            )?);
        }
        Ok(out)
    }

    /// Updates only the lifecycle state and optional approval metadata of a [`PolicyVersion`]
    /// inside an `IMMEDIATE` transaction, preserving its immutable specification and
    /// `content_digest` and rejecting attempts to overwrite an already-attached [`ApprovalRecord`].
    pub fn update_policy_version_lifecycle(
        &mut self,
        id: PolicyVersionId,
        state: PolicyLifecycleState,
        approval: Option<ApprovalRecord>,
    ) -> Result<bool, StorageError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, String, String)> = tx
            .query_row(
                "SELECT id, policy_id, content_digest, payload_json
                 FROM policy_versions
                 WHERE id = ?1",
                params![id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((col_id, col_policy_id, col_digest, json)) = existing else {
            return Ok(false);
        };
        let mut version =
            parse_and_verify_policy_version_row(&col_id, &col_policy_id, &col_digest, &json)?;
        if let Some(approval_record) = approval {
            if version.approval.is_some() {
                return Err(StorageError::Validation(
                    "cannot overwrite an already-attached approval record on PolicyVersion"
                        .to_owned(),
                ));
            }
            version.approval = Some(approval_record);
        }
        version.lifecycle_state = state;
        let lifecycle_state = serde_json::to_string(&version.lifecycle_state)?;
        let payload = serde_json::to_string(&version)?;
        let changed = tx.execute(
            "UPDATE policy_versions
             SET lifecycle_state = ?1, payload_json = ?2
             WHERE id = ?3",
            params![lifecycle_state, payload, id.to_string()],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    // -------------------------------------------------------------------------
    // Append-Only Audit Log (Decision D-08 — NO update or delete methods)
    // -------------------------------------------------------------------------

    pub fn append_audit_record(
        &mut self,
        entry: &NewAuditEntry,
    ) -> Result<StoredAuditRecord, StorageError> {
        append_audit_record(&mut self.conn, entry)
    }

    pub fn get_audit_record(
        &self,
        id: AuditRecordId,
    ) -> Result<Option<StoredAuditRecord>, StorageError> {
        get_audit_record_by_id(&self.conn, id)
    }

    pub fn list_audit_records(
        &self,
        after_seq: Option<u64>,
        limit: Option<u32>,
    ) -> Result<Vec<StoredAuditRecord>, StorageError> {
        list_audit_records(&self.conn, after_seq, limit)
    }

    /// Verifies the SHA-256 hash chain across all `audit_records`.
    ///
    /// See [`crate::audit::verify_audit_chain`] for the Decision D-08 tamper-detection scope.
    pub fn verify_audit_chain(&self) -> Result<AuditChainStatus, StorageError> {
        verify_audit_chain(&self.conn)
    }

    // -------------------------------------------------------------------------
    // Security Events (Persisted Telemetry Lane)
    // -------------------------------------------------------------------------

    /// Inserts a persisted security event row into `security_events`.
    pub fn insert_security_event(&self, event: &StoredSecurityEvent) -> Result<(), StorageError> {
        let _: serde_json::Value = serde_json::from_str(&event.payload_json)?;
        let category = serde_json::to_string(&event.category)?;
        let severity = serde_json::to_string(&event.severity)?;
        self.conn.execute(
            "INSERT OR IGNORE INTO security_events (
                id, category, severity, application_id, route_id, policy_id, timestamp, payload_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                event.id.to_string(),
                category,
                severity,
                event.application_id.map(|id| id.to_string()),
                event.route_id.map(|id| id.to_string()),
                event.policy_id.map(|id| id.to_string()),
                event.timestamp.as_epoch_nanos(),
                event.payload_json,
            ],
        )?;
        Ok(())
    }

    /// Inserts a batch of persisted security events inside a single `IMMEDIATE` transaction.
    pub fn insert_security_events_batch(
        &mut self,
        events: &[StoredSecurityEvent],
    ) -> Result<usize, StorageError> {
        if events.is_empty() {
            return Ok(0);
        }
        // Validate JSON payloads and serialize enum fields before opening transaction.
        let mut prepared = Vec::with_capacity(events.len());
        for event in events {
            let _: serde_json::Value = serde_json::from_str(&event.payload_json)?;
            let category = serde_json::to_string(&event.category)?;
            let severity = serde_json::to_string(&event.severity)?;
            prepared.push((event, category, severity));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut inserted = 0usize;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR IGNORE INTO security_events (
                    id, category, severity, application_id, route_id, policy_id, timestamp, payload_json
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            for (event, category, severity) in prepared {
                let changed = stmt.execute(params![
                    event.id.to_string(),
                    category,
                    severity,
                    event.application_id.map(|id| id.to_string()),
                    event.route_id.map(|id| id.to_string()),
                    event.policy_id.map(|id| id.to_string()),
                    event.timestamp.as_epoch_nanos(),
                    event.payload_json,
                ])?;
                inserted += changed;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Lists persisted security events ordered by timestamp descending, bounded by `limit`.
    pub fn list_security_events(
        &self,
        limit: Option<u32>,
    ) -> Result<Vec<StoredSecurityEvent>, StorageError> {
        let limit_i64 = i64::from(limit.unwrap_or(1_000));
        let mut stmt = self.conn.prepare(
            "SELECT id, category, severity, application_id, route_id, policy_id, timestamp, payload_json
             FROM security_events
             ORDER BY timestamp DESC, id ASC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit_i64], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, Option<String>>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, i64>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id_s, cat_s, sev_s, app_s, route_s, pol_s, ts_nanos, payload_json) = row?;
            let id = id_s
                .parse::<SecurityEventId>()
                .map_err(|e| StorageError::InvalidRow {
                    table: "security_events",
                    detail: e.to_string(),
                })?;
            let category: SecurityEventCategory = deserialize_row("security_events", &cat_s)?;
            let severity: Severity = deserialize_row("security_events", &sev_s)?;
            let application_id = app_s
                .map(|s| s.parse::<ApplicationId>())
                .transpose()
                .map_err(|e| StorageError::InvalidRow {
                    table: "security_events",
                    detail: e.to_string(),
                })?;
            let route_id = route_s
                .map(|s| s.parse::<RouteId>())
                .transpose()
                .map_err(|e| StorageError::InvalidRow {
                    table: "security_events",
                    detail: e.to_string(),
                })?;
            let policy_id = pol_s
                .map(|s| s.parse::<SecurityPolicyId>())
                .transpose()
                .map_err(|e| StorageError::InvalidRow {
                    table: "security_events",
                    detail: e.to_string(),
                })?;
            out.push(StoredSecurityEvent {
                id,
                category,
                severity,
                application_id,
                route_id,
                policy_id,
                timestamp: Timestamp::from_epoch_nanos(ts_nanos),
                payload_json,
            });
        }
        Ok(out)
    }

    /// Creates a consistent online backup of the SQLite database using `VACUUM INTO` inside a
    /// private `0700` sibling temp directory, sets `0600` permissions, and atomically publishes
    /// via `hard_link` (rejecting any existing file or dangling symlink at `out_path`).
    pub fn backup_to(&self, out_path: impl AsRef<Path>) -> Result<(), StorageError> {
        let out_path = out_path.as_ref();
        match std::fs::symlink_metadata(out_path) {
            Ok(_) => {
                return Err(StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("backup output path '{}' already exists", out_path.display()),
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(StorageError::Io(e)),
        }

        let parent = out_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;

        let tmp_dir_name = format!(".ossyra-backup-{}", ossyra_domain::SnapshotId::new());
        let tmp_dir = parent.join(tmp_dir_name);
        {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&tmp_dir)?;
        }

        let tmp_file = tmp_dir.join("backup.db");
        let result = (|| -> Result<(), StorageError> {
            let target_str = tmp_file.to_str().ok_or_else(|| {
                StorageError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "backup output path must be valid UTF-8",
                ))
            })?;
            self.conn.execute("VACUUM INTO ?1", params![target_str])?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&tmp_file, std::fs::Permissions::from_mode(0o600))?;
            }
            std::fs::hard_link(&tmp_file, out_path)?;
            Ok(())
        })();

        let _ = std::fs::remove_file(&tmp_file);
        let _ = std::fs::remove_dir(&tmp_dir);
        result
    }
}

/// Persisted security event row stored in SQLite `security_events`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredSecurityEvent {
    pub id: SecurityEventId,
    pub category: SecurityEventCategory,
    pub severity: Severity,
    pub application_id: Option<ApplicationId>,
    pub route_id: Option<RouteId>,
    pub policy_id: Option<SecurityPolicyId>,
    pub timestamp: Timestamp,
    pub payload_json: String,
}

fn configure_pragmas(conn: &Connection) -> Result<(), StorageError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA synchronous = NORMAL;
         PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

fn origin_label(origin: &ConfigOrigin) -> &'static str {
    match origin {
        ConfigOrigin::StaticFile { .. } => "static_file",
        ConfigOrigin::DynamicApi => "dynamic_api",
    }
}

fn deserialize_row<T: serde::de::DeserializeOwned>(
    table: &'static str,
    json: &str,
) -> Result<T, StorageError> {
    serde_json::from_str(json).map_err(|e| StorageError::InvalidRow {
        table,
        detail: e.to_string(),
    })
}

fn parse_and_verify_policy_version_row(
    col_id: &str,
    col_policy_id: &str,
    col_content_digest: &str,
    json: &str,
) -> Result<PolicyVersion, StorageError> {
    let version: PolicyVersion = deserialize_row("policy_versions", json)?;
    version.validate().map_err(|e| StorageError::InvalidRow {
        table: "policy_versions",
        detail: e.to_string(),
    })?;
    if version.id.to_string() != col_id {
        return Err(StorageError::InvalidRow {
            table: "policy_versions",
            detail: format!(
                "indexed id '{col_id}' does not match payload id '{}'",
                version.id
            ),
        });
    }
    if version.policy_id.to_string() != col_policy_id {
        return Err(StorageError::InvalidRow {
            table: "policy_versions",
            detail: format!(
                "indexed policy_id '{col_policy_id}' does not match payload policy_id '{}'",
                version.policy_id
            ),
        });
    }
    if version.content_digest.to_string() != col_content_digest {
        return Err(StorageError::InvalidRow {
            table: "policy_versions",
            detail: format!(
                "indexed content_digest '{col_content_digest}' does not match payload content_digest '{}'",
                version.content_digest
            ),
        });
    }
    Ok(version)
}

#[cfg(unix)]
fn prepare_and_check_db_file_permissions(path: &Path) -> Result<(), StorageError> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(file) => {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let meta = fs::metadata(path)?;
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(StorageError::Validation(format!(
                    "database file permissions {:04o} are too permissive; require 0600 or stricter",
                    mode & 0o777
                )));
            }
            Ok(())
        }
        Err(e) => Err(StorageError::Io(e)),
    }
}

#[cfg(not(unix))]
fn prepare_and_check_db_file_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}

#[cfg(unix)]
fn tighten_wal_companion_permissions(path: &Path) -> Result<(), StorageError> {
    for suffix in ["-wal", "-shm"] {
        let mut companion = OsString::from(path.as_os_str());
        companion.push(suffix);
        let companion_path = Path::new(&companion);
        if companion_path.exists() {
            fs::set_permissions(companion_path, fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn tighten_wal_companion_permissions(_path: &Path) -> Result<(), StorageError> {
    Ok(())
}
