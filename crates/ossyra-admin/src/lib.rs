//! Authenticated local Management API for Ossyra (Decision D-02).
//!
//! Default transport is Unix Domain Socket (`0600` permissions + `SO_PEERCRED` peer UID verification).
//! Optional alternative is loopback-only HTTP (`127.0.0.1` / `[::1]`) with constant-time bearer
//! token verification via `SecretReader` (`SecretScope::AdminToken`), strict `Host` validation,
//! and cross-origin `Origin` rejection.

#![forbid(unsafe_code)]

pub mod auth;
mod console;
pub mod server;

pub use auth::{AdminAuthError, validate_loopback_host, validate_origin_csrf, verify_bearer_token};
pub use server::{
    AdminConfig, AdminError, AdminHandle, AdminServer, AdminTransport, DEFAULT_ADMIN_MAX_BODY_BYTES,
};
