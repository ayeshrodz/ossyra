//! Versioned, SHA-256 checksummed SQLite schema migrations.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use ossyra_domain::Sha256Digest;
use rusqlite::{Connection, TransactionBehavior, params};

use crate::error::StorageError;

/// Static forward-only SQL schema migration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Migration {
    pub version: u32,
    pub name: &'static str,
    pub sql: &'static str,
}

/// Summary returned after running schema migrations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub applied_versions: Vec<u32>,
    pub current_version: u32,
}

const MIGRATION_0001_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS applications (
    id TEXT PRIMARY KEY NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    origin TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS upstreams (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    origin TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS routes (
    id TEXT PRIMARY KEY NOT NULL,
    application_id TEXT NOT NULL,
    upstream_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY (application_id) REFERENCES applications(id) ON DELETE CASCADE,
    FOREIGN KEY (upstream_id) REFERENCES upstreams(id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_routes_application_id ON routes(application_id);
CREATE INDEX IF NOT EXISTS idx_routes_upstream_id ON routes(upstream_id);

CREATE TABLE IF NOT EXISTS security_policies (
    id TEXT PRIMARY KEY NOT NULL,
    name TEXT NOT NULL UNIQUE,
    scope_json TEXT NOT NULL,
    active_version_id TEXT,
    canary_version_id TEXT,
    last_known_good_version_id TEXT,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_versions (
    id TEXT PRIMARY KEY NOT NULL,
    policy_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    lifecycle_state TEXT NOT NULL,
    content_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (policy_id, version),
    FOREIGN KEY (policy_id) REFERENCES security_policies(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_policy_versions_policy_id ON policy_versions(policy_id);

CREATE TABLE IF NOT EXISTS audit_records (
    seq INTEGER PRIMARY KEY NOT NULL,
    id TEXT NOT NULL UNIQUE,
    prev_hash TEXT NOT NULL,
    record_hash TEXT NOT NULL,
    timestamp INTEGER NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    target_id TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id TEXT PRIMARY KEY NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    application_id TEXT,
    route_id TEXT,
    policy_id TEXT,
    timestamp INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
"#;

static MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "0001_initial_schema",
    sql: MIGRATION_0001_SQL,
}];

/// Returns all embedded forward-only schema migrations in ascending version order.
#[must_use]
pub fn migrations() -> &'static [Migration] {
    MIGRATIONS
}

/// Computes the canonical SHA-256 checksum of a migration SQL script.
#[must_use]
pub fn compute_migration_checksum(sql: &str) -> Sha256Digest {
    Sha256Digest::compute("ossyra.migration.v1", sql.as_bytes())
}

/// Verifies checksums of previously applied migrations (failing closed on mismatch
/// or unknown newer versions) and applies any pending migrations transactionally
/// inside a single `IMMEDIATE` transaction.
pub fn run_migrations(conn: &mut Connection) -> Result<MigrationReport, StorageError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY NOT NULL,
            name TEXT NOT NULL,
            checksum TEXT NOT NULL,
            applied_at INTEGER NOT NULL
        );",
    )?;

    let mut applied = BTreeMap::<u32, String>::new();
    {
        let mut stmt =
            tx.prepare("SELECT version, checksum FROM schema_migrations ORDER BY version ASC")?;
        let rows = stmt.query_map([], |row| {
            let version: u32 = row.get(0)?;
            let checksum: String = row.get(1)?;
            Ok((version, checksum))
        })?;
        for row in rows {
            let (version, checksum) = row?;
            applied.insert(version, checksum);
        }
    }

    let max_known = MIGRATIONS.last().map_or(0, |m| m.version);

    // Fail closed if any applied migration is unknown or has a mismatched checksum.
    for (&version, stored_checksum) in &applied {
        let Some(known) = MIGRATIONS.iter().find(|m| m.version == version) else {
            return Err(StorageError::UnknownAppliedMigration { version, max_known });
        };

        let expected = compute_migration_checksum(known.sql);
        let matches = stored_checksum
            .parse::<Sha256Digest>()
            .map(|parsed| parsed.ct_eq(&expected))
            .unwrap_or(false);
        if !matches {
            return Err(StorageError::MigrationChecksumMismatch {
                version,
                expected: expected.to_string(),
                actual: stored_checksum.clone(),
            });
        }
    }

    let mut newly_applied = Vec::new();
    for migration in MIGRATIONS {
        if applied.contains_key(&migration.version) {
            continue;
        }
        let checksum = compute_migration_checksum(migration.sql).to_string();
        let applied_at = current_unix_nanos();

        tx.execute_batch(migration.sql)?;
        tx.execute(
            "INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?1, ?2, ?3, ?4)",
            params![migration.version, migration.name, checksum, applied_at],
        )?;
        newly_applied.push(migration.version);
    }

    tx.commit()?;

    Ok(MigrationReport {
        applied_versions: newly_applied,
        current_version: max_known,
    })
}

fn current_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_strictly_ordered_and_checksums_are_deterministic() {
        let list = migrations();
        assert!(!list.is_empty());
        for pair in list.windows(2) {
            assert!(pair[0].version < pair[1].version);
        }
        let c1 = compute_migration_checksum(list[0].sql);
        let c2 = compute_migration_checksum(list[0].sql);
        assert_eq!(c1, c2);
    }
}
