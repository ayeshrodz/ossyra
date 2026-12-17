//! SHA-256 hash-chained append-only audit log (Decision D-08).
//!
//! # Security Invariant (Decision D-08)
//! SHA-256 hash chaining provides **tamper-detection integrity checking** (detecting
//! silent edits, reordering, or interior deletions of persisted `audit_records`), and
//! is **NOT** genuinely immutable or tamper-proof storage against an attacker with
//! root or direct filesystem write access to the SQLite database file.
//!
//! No update or delete operations are exposed on `audit_records`.

use ossyra_domain::{ActorRef, AuditRecord, AuditRecordId, Sha256Digest, Timestamp};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::error::{AuditChainTamperError, StorageError};

/// Domain prefix for audit record hash computation.
pub const AUDIT_HASH_DOMAIN: &str = "ossyra-audit-v1:";

/// Input entry to append to the hash-chained audit log.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewAuditEntry {
    pub actor: ActorRef,
    pub action: String,
    pub target_kind: String,
    pub target_id: String,
    pub timestamp: Timestamp,
    pub payload_json: String,
}

/// Persisted hash-chained audit record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredAuditRecord {
    pub seq: u64,
    pub id: AuditRecordId,
    pub prev_hash: Sha256Digest,
    pub record_hash: Sha256Digest,
    pub timestamp: Timestamp,
    pub actor: ActorRef,
    pub action: String,
    pub target_kind: String,
    pub target_id: String,
    pub payload_json: String,
}

impl StoredAuditRecord {
    /// Converts this stored audit row into the pure domain [`AuditRecord`].
    #[must_use]
    pub fn to_domain_record(&self) -> AuditRecord {
        AuditRecord {
            id: self.id,
            actor: self.actor.clone(),
            action: self.action.clone(),
            target_kind: self.target_kind.clone(),
            target_id: self.target_id.clone(),
            prev_digest: if self.seq == 1 {
                None
            } else {
                Some(self.prev_hash)
            },
            record_digest: self.record_hash,
            created_at: self.timestamp,
        }
    }
}

/// Result of a passing audit hash-chain verification walk.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditChainStatus {
    pub record_count: u64,
    pub last_seq: Option<u64>,
    pub head_hash: Option<Sha256Digest>,
}

/// Returns the genesis `prev_hash` (`00..00`, 32 zero bytes) used for `seq == 1`.
#[must_use]
pub const fn genesis_prev_hash() -> Sha256Digest {
    Sha256Digest::from_bytes([0u8; 32])
}

/// Computes the deterministic SHA-256 record hash for an audit entry.
///
/// Fixed-width fields (`seq`, `id`, `prev_hash`, `timestamp`) are encoded in canonical
/// big-endian / raw byte form, and every variable-length field (`actor.kind`, `actor.id`,
/// `action`, `target_kind`, `target_id`, `payload_json`) is length-prefixed with an
/// unsigned 64-bit big-endian byte length so no delimiter collision is possible.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_record_hash(
    seq: u64,
    id: AuditRecordId,
    prev_hash: &Sha256Digest,
    timestamp: Timestamp,
    actor: &ActorRef,
    action: &str,
    target_kind: &str,
    target_id: &str,
    payload_json: &str,
) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_HASH_DOMAIN.as_bytes());
    hasher.update(seq.to_be_bytes());
    hasher.update(id.as_uuid().as_bytes());
    hasher.update(prev_hash.as_bytes());
    hasher.update(timestamp.as_epoch_nanos().to_be_bytes());
    hash_len_prefixed(&mut hasher, actor.kind.as_bytes());
    hash_len_prefixed(&mut hasher, actor.id.as_bytes());
    hash_len_prefixed(&mut hasher, action.as_bytes());
    hash_len_prefixed(&mut hasher, target_kind.as_bytes());
    hash_len_prefixed(&mut hasher, target_id.as_bytes());
    hash_len_prefixed(&mut hasher, payload_json.as_bytes());
    Sha256Digest::from_bytes(hasher.finalize().into())
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// Appends a new audit record to `audit_records`, linking its SHA-256 hash to the previous row.
pub fn append_audit_record(
    conn: &mut Connection,
    entry: &NewAuditEntry,
) -> Result<StoredAuditRecord, StorageError> {
    // Validate payload_json is well-formed JSON before persisting.
    let _: serde_json::Value = serde_json::from_str(&entry.payload_json)?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let last: Option<(i64, String)> = tx
        .query_row(
            "SELECT seq, record_hash FROM audit_records ORDER BY seq DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let (next_seq, prev_hash) = match last {
        None => (1u64, genesis_prev_hash()),
        Some((last_seq, last_hash_hex)) => {
            let last_seq_u64 = u64::try_from(last_seq).map_err(|_| StorageError::InvalidRow {
                table: "audit_records",
                detail: format!("negative seq {last_seq}"),
            })?;
            let prev =
                last_hash_hex
                    .parse::<Sha256Digest>()
                    .map_err(|e| StorageError::InvalidRow {
                        table: "audit_records",
                        detail: format!("invalid record_hash at seq {last_seq}: {e}"),
                    })?;
            (last_seq_u64 + 1, prev)
        }
    };

    let id = AuditRecordId::new();
    let record_hash = compute_audit_record_hash(
        next_seq,
        id,
        &prev_hash,
        entry.timestamp,
        &entry.actor,
        &entry.action,
        &entry.target_kind,
        &entry.target_id,
        &entry.payload_json,
    );
    let seq_i64 = i64::try_from(next_seq).map_err(|_| {
        StorageError::Validation("audit sequence number exceeded SQLite i64 range".to_owned())
    })?;

    tx.execute(
        "INSERT INTO audit_records (
            seq, id, prev_hash, record_hash, timestamp,
            actor_kind, actor_id, action, target_kind, target_id, payload_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            seq_i64,
            id.to_string(),
            prev_hash.to_string(),
            record_hash.to_string(),
            entry.timestamp.as_epoch_nanos(),
            entry.actor.kind,
            entry.actor.id,
            entry.action,
            entry.target_kind,
            entry.target_id,
            entry.payload_json,
        ],
    )?;
    tx.commit()?;

    Ok(StoredAuditRecord {
        seq: next_seq,
        id,
        prev_hash,
        record_hash,
        timestamp: entry.timestamp,
        actor: entry.actor.clone(),
        action: entry.action.clone(),
        target_kind: entry.target_kind.clone(),
        target_id: entry.target_id.clone(),
        payload_json: entry.payload_json.clone(),
    })
}

/// Looks up a single persisted audit record by its unique [`AuditRecordId`].
pub fn get_audit_record_by_id(
    conn: &Connection,
    id: AuditRecordId,
) -> Result<Option<StoredAuditRecord>, StorageError> {
    let record = conn
        .query_row(
            "SELECT seq, id, prev_hash, record_hash, timestamp,
                    actor_kind, actor_id, action, target_kind, target_id, payload_json
             FROM audit_records
             WHERE id = ?1",
            params![id.to_string()],
            parse_audit_row,
        )
        .optional()?;
    Ok(record)
}

/// Lists persisted audit records in ascending `seq` order.
pub fn list_audit_records(
    conn: &Connection,
    after_seq: Option<u64>,
    limit: Option<u32>,
) -> Result<Vec<StoredAuditRecord>, StorageError> {
    let after = i64::try_from(after_seq.unwrap_or(0)).unwrap_or(i64::MAX);
    let limit_i64 = limit.map_or(-1i64, i64::from);

    let mut stmt = conn.prepare(
        "SELECT seq, id, prev_hash, record_hash, timestamp,
                actor_kind, actor_id, action, target_kind, target_id, payload_json
         FROM audit_records
         WHERE seq > ?1
         ORDER BY seq ASC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![after, limit_i64], parse_audit_row)?;
    let mut records = Vec::new();
    for row in rows {
        records.push(row?);
    }
    Ok(records)
}

/// Walks all rows in `audit_records` in ascending sequence order and verifies the
/// SHA-256 hash chain.
///
/// # Security Invariant (Decision D-08)
/// SHA-256 hash chaining provides tamper-detection integrity checking, NOT genuinely
/// immutable/tamper-proof storage against a root/filesystem attacker.
pub fn verify_audit_chain(conn: &Connection) -> Result<AuditChainStatus, StorageError> {
    let mut stmt = conn.prepare(
        "SELECT seq, id, prev_hash, record_hash, timestamp,
                actor_kind, actor_id, action, target_kind, target_id, payload_json
         FROM audit_records
         ORDER BY seq ASC",
    )?;

    let mut rows = stmt.query([])?;
    let mut expected_seq = 1u64;
    let mut expected_prev = genesis_prev_hash();
    let mut record_count = 0u64;
    let mut last_seq = None;
    let mut head_hash = None;

    while let Some(row) = rows.next()? {
        let raw_seq: i64 = row.get(0)?;
        let actual_seq = u64::try_from(raw_seq).map_err(|_| AuditChainTamperError {
            seq: expected_seq,
            expected: format!("seq={expected_seq}"),
            actual: format!("seq={raw_seq}"),
        })?;
        if actual_seq != expected_seq {
            return Err(AuditChainTamperError {
                seq: expected_seq,
                expected: format!("seq={expected_seq}"),
                actual: format!("seq={actual_seq}"),
            }
            .into());
        }

        let id_str: String = row.get(1)?;
        let id = id_str
            .parse::<AuditRecordId>()
            .map_err(|_| AuditChainTamperError {
                seq: actual_seq,
                expected: "valid AuditRecordId UUID".to_owned(),
                actual: id_str.clone(),
            })?;
        let prev_hash_str: String = row.get(2)?;
        let record_hash_str: String = row.get(3)?;
        let timestamp_nanos: i64 = row.get(4)?;
        let actor_kind: String = row.get(5)?;
        let actor_id: String = row.get(6)?;
        let action: String = row.get(7)?;
        let target_kind: String = row.get(8)?;
        let target_id: String = row.get(9)?;
        let payload_json: String = row.get(10)?;

        let stored_prev =
            prev_hash_str
                .parse::<Sha256Digest>()
                .map_err(|_| AuditChainTamperError {
                    seq: actual_seq,
                    expected: expected_prev.to_string(),
                    actual: prev_hash_str.clone(),
                })?;
        if !stored_prev.ct_eq(&expected_prev) {
            return Err(AuditChainTamperError {
                seq: actual_seq,
                expected: expected_prev.to_string(),
                actual: prev_hash_str,
            }
            .into());
        }

        let recomputed = compute_audit_record_hash(
            actual_seq,
            id,
            &stored_prev,
            Timestamp::from_epoch_nanos(timestamp_nanos),
            &ActorRef::new(actor_kind, actor_id),
            &action,
            &target_kind,
            &target_id,
            &payload_json,
        );
        let stored_hash =
            record_hash_str
                .parse::<Sha256Digest>()
                .map_err(|_| AuditChainTamperError {
                    seq: actual_seq,
                    expected: recomputed.to_string(),
                    actual: record_hash_str.clone(),
                })?;
        if !stored_hash.ct_eq(&recomputed) {
            return Err(AuditChainTamperError {
                seq: actual_seq,
                expected: recomputed.to_string(),
                actual: record_hash_str,
            }
            .into());
        }

        record_count += 1;
        last_seq = Some(actual_seq);
        head_hash = Some(stored_hash);
        expected_prev = stored_hash;
        expected_seq += 1;
    }

    Ok(AuditChainStatus {
        record_count,
        last_seq,
        head_hash,
    })
}

fn parse_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredAuditRecord> {
    let raw_seq: i64 = row.get(0)?;
    let id_str: String = row.get(1)?;
    let prev_str: String = row.get(2)?;
    let hash_str: String = row.get(3)?;
    let timestamp_nanos: i64 = row.get(4)?;
    let actor_kind: String = row.get(5)?;
    let actor_id: String = row.get(6)?;
    let action: String = row.get(7)?;
    let target_kind: String = row.get(8)?;
    let target_id: String = row.get(9)?;
    let payload_json: String = row.get(10)?;

    let seq = u64::try_from(raw_seq).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Integer, Box::new(e))
    })?;
    let id = id_str.parse::<AuditRecordId>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(1, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let prev_hash = prev_str.parse::<Sha256Digest>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let record_hash = hash_str.parse::<Sha256Digest>().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(3, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(StoredAuditRecord {
        seq,
        id,
        prev_hash,
        record_hash,
        timestamp: Timestamp::from_epoch_nanos(timestamp_nanos),
        actor: ActorRef::new(actor_kind, actor_id),
        action,
        target_kind,
        target_id,
        payload_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_prev_hash_is_64_zeros_and_hash_is_deterministic() {
        let genesis = genesis_prev_hash();
        assert_eq!(
            genesis.to_string(),
            "0000000000000000000000000000000000000000000000000000000000000000"
        );

        let id = AuditRecordId::new();
        let actor = ActorRef::new("operator", "alice");
        let ts = Timestamp::from_epoch_millis(1_700_000_000_000);
        let h1 = compute_audit_record_hash(1, id, &genesis, ts, &actor, "act", "app", "1", "{}");
        let h2 = compute_audit_record_hash(1, id, &genesis, ts, &actor, "act", "app", "1", "{}");
        let h3 = compute_audit_record_hash(2, id, &genesis, ts, &actor, "act", "app", "1", "{}");
        let h_other_id = compute_audit_record_hash(
            1,
            AuditRecordId::new(),
            &genesis,
            ts,
            &actor,
            "act",
            "app",
            "1",
            "{}",
        );
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h1, h_other_id);

        // Length-prefix framing prevents colon/delimiter collision across variable fields.
        let h_split_a = compute_audit_record_hash(
            1,
            id,
            &genesis,
            ts,
            &ActorRef::new("a:b", "c"),
            "act",
            "app",
            "1",
            "{}",
        );
        let h_split_b = compute_audit_record_hash(
            1,
            id,
            &genesis,
            ts,
            &ActorRef::new("a", "b:c"),
            "act",
            "app",
            "1",
            "{}",
        );
        assert_ne!(h_split_a, h_split_b);
    }
}
