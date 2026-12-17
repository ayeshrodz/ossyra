#![forbid(unsafe_code)]

//! SQLite WAL persistence, checksummed schema migrations, SHA-256 hash-chained
//! append-only audit log (D-08), and scoped secret storage (D-06).
//!
//! ```
//! use ossyra_domain::{ActorRef, Timestamp};
//! use ossyra_storage::{NewAuditEntry, SqliteStorage};
//!
//! let mut storage = SqliteStorage::open_in_memory().expect("open in-memory db");
//! let rec = storage
//!     .append_audit_record(&NewAuditEntry {
//!         actor: ActorRef::new("operator", "alice"),
//!         action: "system.init".to_owned(),
//!         target_kind: "system".to_owned(),
//!         target_id: "local".to_owned(),
//!         timestamp: Timestamp::from_epoch_millis(1_700_000_000_000),
//!         payload_json: "{}".to_owned(),
//!     })
//!     .expect("append audit record");
//! assert_eq!(rec.seq, 1);
//! let status = storage.verify_audit_chain().expect("verify audit chain");
//! assert_eq!(status.record_count, 1);
//! ```

pub mod audit;
pub mod db;
pub mod error;
pub mod migrations;
pub mod secrets;

pub use audit::{
    AUDIT_HASH_DOMAIN, AuditChainStatus, NewAuditEntry, StoredAuditRecord, append_audit_record,
    compute_audit_record_hash, genesis_prev_hash, get_audit_record_by_id, list_audit_records,
    verify_audit_chain,
};
pub use db::{SqliteStorage, StoredSecurityEvent};
pub use error::{AuditChainTamperError, StorageError};
pub use migrations::{
    Migration, MigrationReport, compute_migration_checksum, migrations, run_migrations,
};
pub use secrets::{
    MAX_SECRET_BYTES, ScopePolicy, ScopedSecretReader, ScopedSecretWriter, SecretStoreConfig,
};
