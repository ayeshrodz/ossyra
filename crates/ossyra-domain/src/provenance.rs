//! Provenance tags, configuration origin, actor references, UTC timestamps, and SHA-256 digests.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Universal provenance tag carried across observations, models, events, and policies.
///
/// `Inferred` and `Imported` candidates must never silently become hard enforcement rules;
/// promotion to sealed `EnforceableProvenance` is enforced strictly inside `ossyra-policy`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Provenance {
    Observed,
    Imported,
    Declared,
    Instrumented,
    Inferred,
}

/// Source origin of a configuration entity (used by Decision D-01 and reload boundaries).
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ConfigOrigin {
    StaticFile { source_path: String },
    DynamicApi,
}

/// Actor identifier for audit trails and policy proposals/approvals.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct ActorRef {
    pub kind: String,
    pub id: String,
}

impl ActorRef {
    /// Creates an actor reference.
    #[must_use]
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }
}

/// UTC timestamp stored as nanoseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(i64);

impl Timestamp {
    /// Constructs a timestamp from Unix epoch nanoseconds.
    #[must_use]
    pub const fn from_epoch_nanos(nanos: i64) -> Self {
        Self(nanos)
    }

    /// Constructs a timestamp from Unix epoch milliseconds.
    #[must_use]
    pub const fn from_epoch_millis(millis: i64) -> Self {
        Self(millis.saturating_mul(1_000_000))
    }

    /// Returns Unix epoch nanoseconds.
    #[must_use]
    pub const fn as_epoch_nanos(self) -> i64 {
        self.0
    }

    /// Returns Unix epoch milliseconds.
    #[must_use]
    pub const fn as_epoch_millis(self) -> i64 {
        self.0 / 1_000_000
    }
}

/// Error returned when parsing a hex-encoded SHA-256 digest fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("invalid SHA-256 hex digest: {0}")]
pub struct DigestParseError(&'static str);

/// Canonical 32-byte SHA-256 digest with lowercase hex formatting and constant-time equality.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wraps raw 32-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Computes a domain-separated SHA-256 digest over `payload`.
    #[must_use]
    pub fn compute(domain_separator: &str, payload: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(domain_separator.as_bytes());
        hasher.update(b"\0");
        hasher.update(payload);
        Self(hasher.finalize().into())
    }

    /// Returns the raw 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constant-time equality comparison.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl PartialEq for Sha256Digest {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for Sha256Digest {}

impl std::hash::Hash for Sha256Digest {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for Sha256Digest {
    type Err = DigestParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != 64 {
            return Err(DigestParseError("expected 64 hex characters"));
        }
        let mut out = [0u8; 32];
        for (idx, chunk) in s.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = decode_hex_nibble(chunk[0])?;
            let lo = decode_hex_nibble(chunk[1])?;
            out[idx] = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn decode_hex_nibble(b: u8) -> Result<u8, DigestParseError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DigestParseError("non-hex character")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_digest_compute_hex_and_constant_time_eq() {
        let d1 = Sha256Digest::compute("ossyra.policy.v1", b"payload");
        let d2 = Sha256Digest::compute("ossyra.policy.v1", b"payload");
        let d3 = Sha256Digest::compute("ossyra.other.v1", b"payload");

        assert_eq!(d1, d2);
        assert!(d1.ct_eq(&d2));
        assert_ne!(d1, d3);

        let hex = d1.to_string();
        assert_eq!(hex.len(), 64);
        assert_eq!(hex.parse::<Sha256Digest>().expect("parse hex"), d1);
        assert!("zz".parse::<Sha256Digest>().is_err());
    }
}
