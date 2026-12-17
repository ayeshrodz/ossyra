//! Validating secret reference primitive, zeroizing secret bytes, and scoped reader/writer seams.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Error returned when validating or loading secrets fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum SecretError {
    #[error("invalid secret reference: {0}")]
    InvalidRef(&'static str),
    #[error("secret not found: {0}")]
    NotFound(String),
    #[error("secret access denied for scope {scope:?}")]
    ScopeDenied { scope: SecretScope },
    #[error("secret backend failure: {0}")]
    Backend(String),
}

/// Scoped authorization boundary for secret access (Decision D-06).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SecretScope {
    TlsKey,
    UpstreamAuth,
    AdminToken,
    IntelligenceApiKey,
}

/// Opaque validated reference to an externally managed secret (never plaintext).
///
/// Intentionally does NOT derive `Deserialize`; enforces strict URI grammar:
/// - `file://<absolute-path>` (no `..`, no NUL, must be absolute `/...`)
/// - `env://<VALID_ENV_VAR>` (`[A-Za-z_][A-Za-z0-9_]*`)
/// - `systemd-cred://<safe-name>` (ASCII alphanumeric/`._-`, no `/`, no `..`)
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct SecretRef(String);

impl SecretRef {
    /// Validates and constructs a [`SecretRef`].
    pub fn parse(raw: &str) -> Result<Self, SecretError> {
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x1F || b == 0x7F) {
            return Err(SecretError::InvalidRef(
                "secret reference must be non-empty and free of control bytes",
            ));
        }

        if let Some(path) = raw.strip_prefix("file://") {
            if !path.starts_with('/') || path.len() <= 1 || path.ends_with('/') {
                return Err(SecretError::InvalidRef(
                    "file:// secret reference requires a non-root absolute file path",
                ));
            }
            if path.contains('\\') || path.split('/').any(|seg| seg == "..") {
                return Err(SecretError::InvalidRef(
                    "file:// secret reference must not contain '..' or backslashes",
                ));
            }
            return Ok(Self(raw.to_owned()));
        }

        if let Some(var) = raw.strip_prefix("env://") {
            let mut bytes = var.bytes();
            let first_ok = bytes
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
            let rest_ok = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if !first_ok || !rest_ok {
                return Err(SecretError::InvalidRef(
                    "env:// secret reference requires a valid environment variable name",
                ));
            }
            return Ok(Self(raw.to_owned()));
        }

        if let Some(name) = raw.strip_prefix("systemd-cred://") {
            if name.is_empty()
                || name == "."
                || name.contains("..")
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err(SecretError::InvalidRef(
                    "systemd-cred:// secret reference requires a safe credential name",
                ));
            }
            return Ok(Self(raw.to_owned()));
        }

        Err(SecretError::InvalidRef(
            "secret reference must use file://, env://, or systemd-cred:// scheme",
        ))
    }

    /// Returns the validated URI string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SecretRef {
    type Err = SecretError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for SecretRef {
    type Error = SecretError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Zeroizing secret byte container that redacts `Debug` and intentionally omits `Display`
/// and `Serialize` so secret material cannot leak into logs or JSON responses.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wraps raw secret bytes (which will be zeroized on drop).
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrows the raw secret bytes for immediate cryptographic or auth use.
    #[must_use]
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns the byte length of the secret.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Synchronous, object-safe scoped secret reader seam bound to a single [`SecretScope`].
pub trait SecretReader: Send + Sync {
    /// Returns the single scope this reader is authorized to access.
    fn allowed_scope(&self) -> SecretScope;

    /// Reads the secret referenced by `secret_ref` under this reader's bound scope.
    fn read_secret(&self, secret_ref: &SecretRef) -> Result<SecretBytes, SecretError>;
}

/// Synchronous, object-safe scoped secret writer seam.
pub trait SecretWriter: Send + Sync {
    fn write_secret(
        &self,
        secret_ref: &SecretRef,
        scope: SecretScope,
        value: &SecretBytes,
    ) -> Result<(), SecretError>;

    fn delete_secret(&self, secret_ref: &SecretRef, scope: SecretScope) -> Result<(), SecretError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_secret_ref_schemes() {
        for ok in [
            "file:///etc/ossyra/tls/server.key",
            "env://OSSYRA_ADMIN_TOKEN",
            "env://_PRIVATE_KEY_1",
            "systemd-cred://ossyra.tls-key_01",
        ] {
            assert_eq!(SecretRef::parse(ok).expect("valid secret ref").as_str(), ok);
        }
    }

    #[test]
    fn rejects_invalid_secret_refs_and_plaintext() {
        for bad in [
            "",
            "raw-plaintext-secret",
            "http://example.com/secret",
            "file://relative/path.key",
            "file:///etc/ossyra/../shadow",
            "file:///etc/ossyra/\0key",
            "file:///",
            "env://",
            "env://1INVALID",
            "env://BAD-NAME",
            "systemd-cred://",
            "systemd-cred://../escape",
            "systemd-cred://dir/name",
            "systemd-cred://bad name",
        ] {
            assert!(
                SecretRef::parse(bad).is_err(),
                "invalid secret ref '{bad}' must be rejected"
            );
        }
    }

    #[test]
    fn secret_bytes_redacts_debug_and_serde_validates_secret_ref() {
        let secret = SecretBytes::new(b"super-secret-token".to_vec());
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.expose_bytes(), b"super-secret-token");

        assert!(serde_json::from_str::<SecretRef>("\"raw-token\"").is_err());
        let ok: SecretRef =
            serde_json::from_str("\"env://OSSYRA_KEY\"").expect("valid json secret ref");
        assert_eq!(ok.as_str(), "env://OSSYRA_KEY");
    }
}
