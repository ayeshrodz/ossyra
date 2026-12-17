//! Strongly typed UUIDv7 entity identifier newtypes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Error returned when parsing a typed identifier fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("invalid identifier '{input}': {reason}")]
pub struct IdError {
    pub input: String,
    pub reason: String,
}

macro_rules! define_id {
    ($($name:ident => $doc:expr),* $(,)?) => {
        $(
            #[doc = $doc]
            #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
            #[serde(transparent)]
            pub struct $name(Uuid);

            impl $name {
                /// Generates a new time-ordered UUIDv7 identifier.
                #[must_use]
                pub fn new() -> Self {
                    Self(Uuid::now_v7())
                }

                /// Wraps an existing `Uuid`.
                #[must_use]
                pub const fn from_uuid(uuid: Uuid) -> Self {
                    Self(uuid)
                }

                /// Returns the underlying `Uuid`.
                #[must_use]
                pub const fn as_uuid(&self) -> Uuid {
                    self.0
                }
            }

            impl Default for $name {
                fn default() -> Self {
                    Self::new()
                }
            }

            impl fmt::Display for $name {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    fmt::Display::fmt(&self.0, f)
                }
            }

            impl FromStr for $name {
                type Err = IdError;

                fn from_str(s: &str) -> Result<Self, Self::Err> {
                    Uuid::parse_str(s).map(Self).map_err(|e| IdError {
                        input: s.to_owned(),
                        reason: e.to_string(),
                    })
                }
            }
        )*
    };
}

define_id!(
    ApplicationId => "Typed identifier for an `Application`.",
    RouteId => "Typed identifier for a `Route`.",
    UpstreamId => "Typed identifier for an `Upstream`.",
    ListenerId => "Typed identifier for a `Listener`.",
    TrustedProxyId => "Typed identifier for a `TrustedProxy` CIDR group.",
    SecurityPolicyId => "Typed identifier for a `SecurityPolicy`.",
    PolicyVersionId => "Typed identifier for an immutable `PolicyVersion`.",
    PolicyDeploymentId => "Typed identifier for a `PolicyDeployment`.",
    SecurityEventId => "Typed identifier for a `SecurityEvent`.",
    IncidentId => "Typed identifier for an `Incident`.",
    AuditRecordId => "Typed identifier for an `AuditRecord`.",
    SnapshotId => "Typed identifier for a compiled runtime snapshot.",
    SimulationReportId => "Typed identifier for a `SimulationReport`.",
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_ids_roundtrip_display_from_str_and_serde() {
        let app_id = ApplicationId::new();
        let text = app_id.to_string();
        let parsed: ApplicationId = text.parse().expect("valid uuid");
        assert_eq!(parsed, app_id);

        let json = serde_json::to_string(&app_id).expect("serialize");
        let de: ApplicationId = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(de, app_id);

        assert!("not-a-uuid".parse::<RouteId>().is_err());
    }
}
