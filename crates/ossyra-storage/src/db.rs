//! SQLite WAL database engine and entity repositories.
//!
//! All queries are strictly parameterized with zero SQL string interpolation.
//! Domain structs persisted here never contain plaintext secrets (`SecretRef` only).

use std::path::Path;

use ossyra_domain::{
    Application, ApplicationId, ApprovalRecord, ConfigOrigin, PolicyLifecycleState, PolicyVersion,
    PolicyVersionId, Route, RouteId, SecurityPolicy, SecurityPolicyId, Upstream, UpstreamId,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::audit::{
    AuditChainStatus, NewAuditEntry, StoredAuditRecord, append_audit_record, list_audit_records,
    verify_audit_chain,
};
use crate::error::StorageError;
use crate::migrations::run_migrations;

/// SQLite WAL-backed persistence handle for Ossyra control-plane state and audit records.
pub struct SqliteStorage {
    conn: Connection,
}

impl SqliteStorage {
    /// Opens or creates a file-backed SQLite database, configures WAL pragmas, and runs migrations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let mut conn = Connection::open(path)?;
        configure_pragmas(&conn)?;
        run_migrations(&mut conn)?;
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
        let payload: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM policy_versions WHERE id = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        payload
            .map(|json| parse_and_validate_policy_version(&json))
            .transpose()
    }

    pub fn list_policy_versions_for_policy(
        &self,
        policy_id: SecurityPolicyId,
    ) -> Result<Vec<PolicyVersion>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload_json FROM policy_versions WHERE policy_id = ?1 ORDER BY version ASC",
        )?;
        let rows = stmt.query_map(params![policy_id.to_string()], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(parse_and_validate_policy_version(&row?)?);
        }
        Ok(out)
    }

    /// Updates only the lifecycle state and optional approval metadata of a [`PolicyVersion`],
    /// preserving its immutable specification and `content_digest`.
    pub fn update_policy_version_lifecycle(
        &self,
        id: PolicyVersionId,
        state: PolicyLifecycleState,
        approval: Option<ApprovalRecord>,
    ) -> Result<bool, StorageError> {
        let Some(mut version) = self.get_policy_version(id)? else {
            return Ok(false);
        };
        version.lifecycle_state = state;
        if let Some(approval_record) = approval {
            version.approval = Some(approval_record);
        }
        let lifecycle_state = serde_json::to_string(&version.lifecycle_state)?;
        let payload = serde_json::to_string(&version)?;
        let changed = self.conn.execute(
            "UPDATE policy_versions
             SET lifecycle_state = ?1, payload_json = ?2
             WHERE id = ?3",
            params![lifecycle_state, payload, id.to_string()],
        )?;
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

fn parse_and_validate_policy_version(json: &str) -> Result<PolicyVersion, StorageError> {
    let version: PolicyVersion = deserialize_row("policy_versions", json)?;
    version.validate().map_err(|e| StorageError::InvalidRow {
        table: "policy_versions",
        detail: e.to_string(),
    })?;
    Ok(version)
}
