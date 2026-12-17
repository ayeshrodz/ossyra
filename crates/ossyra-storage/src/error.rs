//! Storage error types.

use thiserror::Error;

/// Error returned when audit hash-chain verification detects modification,
/// deletion, or reordering of `audit_records`.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("audit chain tamper detected at seq {seq}: expected {expected}, actual {actual}")]
pub struct AuditChainTamperError {
    pub seq: u64,
    pub expected: String,
    pub actual: String,
}

/// Unified storage layer error.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("sqlite database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("json serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error(
        "migration checksum mismatch for version {version}: expected {expected}, actual {actual}"
    )]
    MigrationChecksumMismatch {
        version: u32,
        expected: String,
        actual: String,
    },

    #[error("unknown applied migration version {version} (max known version is {max_known})")]
    UnknownAppliedMigration { version: u32, max_known: u32 },

    #[error("invalid persisted row in table '{table}': {detail}")]
    InvalidRow { table: &'static str, detail: String },

    #[error(transparent)]
    AuditChainTamper(#[from] AuditChainTamperError),

    #[error("storage i/o error: {0}")]
    Io(#[from] std::io::Error),

    #[error("storage validation error: {0}")]
    Validation(String),
}
