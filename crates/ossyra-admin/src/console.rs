//! Operator-console support: embedded web page, one-step rule drafting, and lifecycle payloads.

use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderValue, Response, StatusCode, header};
use http_body_util::Full;
use ossyra_domain::{
    ActorRef, HardEnforcementActionSpec, InspectionMatcher, InspectionRule, InspectionTarget,
    MAX_BODY_INSPECT_BYTES, PolicyActionSpec, PolicyCondition, PolicyLifecycleState,
    PolicyRuntimeFailureMode, PolicyScope, PolicyVersion, PolicyVersionId, Provenance, RiskClass,
    SecurityPolicy, SecurityPolicyId, Sha256Digest, Timestamp,
};
use serde::Deserialize;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
                   base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Returns the embedded console asset served at `path`, if any. Assets hold no secrets or data.
pub(crate) fn asset(path: &str) -> Option<Response<Full<Bytes>>> {
    let (content_type, body) = match path {
        "/" => ("text/html; charset=utf-8", include_str!("../ui/index.html")),
        "/app.js" => (
            "text/javascript; charset=utf-8",
            include_str!("../ui/app.js"),
        ),
        "/app.css" => ("text/css; charset=utf-8", include_str!("../ui/app.css")),
        _ => return None,
    };
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, content_type),
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::CACHE_CONTROL, "no-store"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    Some(resp)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RuleDraft {
    name: String,
    target: String,
    header: Option<String>,
    pattern: String,
}

impl RuleDraft {
    /// Builds a `Proposed` global deny policy. It still has to pass validate, approve and activate.
    pub(crate) fn into_policy(
        self,
        actor: &ActorRef,
    ) -> Result<(SecurityPolicy, PolicyVersion), String> {
        let name = self.name.trim().to_owned();
        if name.is_empty() || name.len() > 80 {
            return Err("name must be 1..=80 bytes".to_owned());
        }
        let target = match self.target.as_str() {
            "query" => InspectionTarget::QueryString,
            "path" => InspectionTarget::Path,
            "header" => InspectionTarget::HeaderValue {
                name: self.header.unwrap_or_default().trim().to_owned(),
            },
            "body" => InspectionTarget::BoundedBodyPrefix {
                max_inspect_bytes: MAX_BODY_INSPECT_BYTES,
            },
            _ => return Err("target must be query, path, header or body".to_owned()),
        };
        let rule = InspectionRule {
            target,
            matcher: InspectionMatcher::ContainsAsciiCaseInsensitive(self.pattern),
        };
        rule.validate().map_err(|e| e.to_string())?;

        let now = now();
        let policy_id = SecurityPolicyId::new();
        let conditions = vec![PolicyCondition::Inspect(rule)];
        let action_spec = PolicyActionSpec::Enforce(HardEnforcementActionSpec::Deny {
            status_code: 403,
            reason_code: "console-block-rule".to_owned(),
            pinned_emergency: false,
        });
        let digest_input =
            serde_json::to_vec(&(&conditions, &action_spec)).map_err(|e| e.to_string())?;
        let policy = SecurityPolicy {
            id: policy_id,
            name,
            rationale: "Operator block rule".to_owned(),
            scope: PolicyScope::Global,
            active_version_id: None,
            canary_version_id: None,
            last_known_good_version_id: None,
            risk_class: RiskClass::Low,
            runtime_failure_mode: PolicyRuntimeFailureMode::FailClosed,
            created_at: now,
            updated_at: now,
        };
        let version = PolicyVersion {
            id: PolicyVersionId::new(),
            policy_id,
            version: 1,
            schema_version: 1,
            lifecycle_state: PolicyLifecycleState::Proposed,
            conditions,
            action_spec,
            priority: 100,
            effective_from: None,
            expires_at: None,
            provenance: Provenance::Declared,
            evidence: Vec::new(),
            proposed_by: actor.clone(),
            approval: None,
            simulation_report_id: None,
            content_digest: Sha256Digest::compute("ossyra.policy.v1", &digest_input),
            created_at: now,
        };
        Ok((policy, version))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VersionPayload {
    pub version_id: PolicyVersionId,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovePayload {
    pub version_id: PolicyVersionId,
    pub rationale: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivatePayload {
    pub version_id: PolicyVersionId,
    #[serde(default)]
    pub canary: bool,
    #[serde(default)]
    pub confirm_direct: bool,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RollbackPayload {
    #[serde(default)]
    pub confirm_unpin_emergency: bool,
}

fn now() -> Timestamp {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    Timestamp::from_epoch_nanos(nanos)
}
