//! Decision D-02 authentication, Host anti-DNS-rebinding, CSRF/Origin guard, and SO_PEERCRED checks.

use ossyra_domain::{SecretReader, SecretRef, SecretScope};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Errors returned by admin authentication and request boundary guards.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum AdminAuthError {
    #[error("missing or invalid bearer token")]
    Unauthorized,
    #[error("cross-origin request rejected")]
    ForbiddenOrigin,
    #[error("invalid or non-loopback Host header")]
    BadHost,
    #[error("peer UID {actual} is not authorized (expected {expected})")]
    ForbiddenPeerUid { expected: u32, actual: u32 },
    #[error("secret reader failure: {0}")]
    Secret(String),
}

/// Verifies `Authorization: Bearer <token>` in constant time against `secret_reader`
/// (enforcing `SecretScope::AdminToken`).
pub fn verify_bearer_token(
    auth_header: Option<&str>,
    secret_reader: &dyn SecretReader,
    token_ref: &SecretRef,
) -> Result<(), AdminAuthError> {
    if secret_reader.allowed_scope() != SecretScope::AdminToken {
        return Err(AdminAuthError::Secret(
            "SecretReader is not scoped to SecretScope::AdminToken".to_owned(),
        ));
    }

    let raw = auth_header.ok_or(AdminAuthError::Unauthorized)?;
    let provided = raw
        .strip_prefix("Bearer ")
        .filter(|t| !t.is_empty())
        .ok_or(AdminAuthError::Unauthorized)?;

    let expected = secret_reader
        .read_secret(token_ref)
        .map_err(|e| AdminAuthError::Secret(e.to_string()))?;
    // A token file written by hand usually ends in a newline; that is not part of the token.
    let expected = expected.expose_bytes().trim_ascii_end();
    if expected.is_empty() {
        return Err(AdminAuthError::Unauthorized);
    }

    let eq: bool = provided.as_bytes().ct_eq(expected).into();
    if eq {
        Ok(())
    } else {
        Err(AdminAuthError::Unauthorized)
    }
}

/// Validates that the HTTP `Host` header targets loopback strictly (`localhost`, `127.0.0.1`, or
/// `[::1]`, with optional valid `:u16` port) to defeat DNS-rebinding attacks (Decision D-02).
pub fn validate_loopback_host(host_header: Option<&str>) -> Result<(), AdminAuthError> {
    let raw = host_header
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .ok_or(AdminAuthError::BadHost)?;

    if let Some(rest) = raw.strip_prefix("[::1]") {
        if rest.is_empty() {
            return Ok(());
        }
        let port = rest.strip_prefix(':').ok_or(AdminAuthError::BadHost)?;
        if is_valid_u16_port(port) {
            return Ok(());
        }
        return Err(AdminAuthError::BadHost);
    }

    let (host, port_opt) = match raw.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (raw, None),
    };

    if let Some(port) = port_opt
        && !is_valid_u16_port(port)
    {
        return Err(AdminAuthError::BadHost);
    }

    if host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" {
        Ok(())
    } else {
        Err(AdminAuthError::BadHost)
    }
}

fn is_valid_u16_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Rejects any browser cross-origin `Origin` header on the Management API (CSRF guard).
pub fn validate_origin_csrf(origin_header: Option<&str>) -> Result<(), AdminAuthError> {
    if origin_header.is_some() {
        return Err(AdminAuthError::ForbiddenOrigin);
    }
    Ok(())
}

/// Verifies the connecting Unix Domain Socket peer UID via `SO_PEERCRED` (safe, zero `unsafe`).
#[cfg(unix)]
pub fn verify_unix_peer_uid(
    stream: &tokio::net::UnixStream,
    allowed_uid: u32,
) -> Result<u32, AdminAuthError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| AdminAuthError::Secret(format!("SO_PEERCRED failed: {e}")))?;
    let actual = cred.uid();
    if actual != allowed_uid {
        return Err(AdminAuthError::ForbiddenPeerUid {
            expected: allowed_uid,
            actual,
        });
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_host_validation_accepts_loopback_and_rejects_dns_rebinding() {
        for ok in [
            "localhost",
            "LOCALHOST:9090",
            "127.0.0.1",
            "127.0.0.1:8081",
            "[::1]",
            "[::1]:8081",
        ] {
            assert!(validate_loopback_host(Some(ok)).is_ok(), "{ok} should pass");
        }
        for bad in [
            "",
            "evil.test",
            "localhost.evil.test",
            "127.0.0.1:99999",
            "127.0.0.1:abc",
            "[::1]garbage",
            "0.0.0.0:8081",
        ] {
            assert_eq!(
                validate_loopback_host(Some(bad)),
                Err(AdminAuthError::BadHost),
                "{bad} must be rejected"
            );
        }
        assert_eq!(validate_loopback_host(None), Err(AdminAuthError::BadHost));
    }
}
