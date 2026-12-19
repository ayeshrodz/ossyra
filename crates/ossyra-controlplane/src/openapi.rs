//! Hardened OpenAPI 3.0.x / 3.1.x JSON specification importer.
//!
//! All imported operations and draft route proposals are tagged strictly with
//! `Provenance::Imported` and are purely advisory — they never mutate live routing
//! tables or activate security policies (ADR-0003 §2).

use std::collections::BTreeSet;

use ossyra_domain::{HttpMethod, NormalizedPath, PathMatcher, Provenance, Sha256Digest};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum accepted OpenAPI specification payload size (2 MiB).
pub const MAX_OPENAPI_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of operations imported from a single OpenAPI specification.
pub const MAX_IMPORTED_OPERATIONS: usize = 2_048;

/// Domain separator for OpenAPI specification SHA-256 digests.
pub const OPENAPI_DIGEST_DOMAIN: &str = "ossyra.openapi.v1";

/// Errors returned when parsing or validating an untrusted OpenAPI 3.x JSON spec.
#[derive(Debug, Error)]
pub enum OpenApiError {
    #[error("OpenAPI specification size {size_bytes} exceeds maximum allowed {max_bytes} bytes")]
    SpecTooLarge { size_bytes: usize, max_bytes: usize },
    #[error("failed to parse OpenAPI JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("unsupported OpenAPI version '{version}'; expected 3.0.x or 3.1.x")]
    UnsupportedVersion { version: String },
    #[error("missing required OpenAPI field '{0}'")]
    MissingField(&'static str),
    #[error("invalid OpenAPI field '{field}': {detail}")]
    InvalidField { field: &'static str, detail: String },
    #[error("invalid OpenAPI path template '{path}': {detail}")]
    InvalidPathTemplate { path: String, detail: String },
    #[error("disallowed or invalid HTTP method '{method}' on path '{path}': {detail}")]
    DisallowedMethod {
        path: String,
        method: String,
        detail: String,
    },
    #[error("OpenAPI specification exceeds maximum operation count ({max_operations})")]
    TooManyOperations { count: usize, max_operations: usize },
}

/// Single segment of a validated OpenAPI [`PathTemplate`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum PathTemplateSegment {
    Literal(String),
    Parameter(String),
}

/// Validated, regex-free OpenAPI path template (e.g., `/v1/users/{id}/profile`).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct PathTemplate {
    raw: String,
    segments: Vec<PathTemplateSegment>,
}

impl PathTemplate {
    /// Parses and validates an OpenAPI path template without regexes.
    pub fn parse(raw: &str) -> Result<Self, OpenApiError> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(OpenApiError::InvalidPathTemplate {
                path: raw.to_owned(),
                detail: "path template must be non-empty and start with '/'".to_owned(),
            });
        }
        if raw.contains('?') || raw.contains('#') {
            return Err(OpenApiError::InvalidPathTemplate {
                path: raw.to_owned(),
                detail: "path template must not contain query string or fragment".to_owned(),
            });
        }
        if raw.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'\\') {
            return Err(OpenApiError::InvalidPathTemplate {
                path: raw.to_owned(),
                detail: "path template contains whitespace, control character, or backslash"
                    .to_owned(),
            });
        }

        if raw == "/" {
            return Ok(Self {
                raw: "/".to_owned(),
                segments: Vec::new(),
            });
        }

        let trimmed = raw.strip_suffix('/').unwrap_or(raw);
        let mut segments = Vec::new();
        let mut placeholder_path = String::with_capacity(trimmed.len());

        for seg in trimmed[1..].split('/') {
            if seg.is_empty() {
                return Err(OpenApiError::InvalidPathTemplate {
                    path: raw.to_owned(),
                    detail: "path template contains empty segment ('//')".to_owned(),
                });
            }
            if seg == "." || seg == ".." {
                return Err(OpenApiError::InvalidPathTemplate {
                    path: raw.to_owned(),
                    detail: "path template contains dot-segment traversal".to_owned(),
                });
            }

            if let Some(inner) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                if inner.is_empty()
                    || inner.contains('{')
                    || inner.contains('}')
                    || inner.contains('%')
                {
                    return Err(OpenApiError::InvalidPathTemplate {
                        path: raw.to_owned(),
                        detail: format!("invalid template parameter segment '{seg}'"),
                    });
                }
                segments.push(PathTemplateSegment::Parameter(inner.to_owned()));
                placeholder_path.push_str("/param");
            } else {
                if seg.contains('{') || seg.contains('}') {
                    return Err(OpenApiError::InvalidPathTemplate {
                        path: raw.to_owned(),
                        detail: format!("malformed braces in path segment '{seg}'"),
                    });
                }
                // Validate static segment through NormalizedPath (rejects %00, %2f, %5c, invalid %, .., etc.).
                NormalizedPath::parse(&format!("/{seg}")).map_err(|e| {
                    OpenApiError::InvalidPathTemplate {
                        path: raw.to_owned(),
                        detail: e.to_string(),
                    }
                })?;
                segments.push(PathTemplateSegment::Literal(seg.to_owned()));
                placeholder_path.push('/');
                placeholder_path.push_str(seg);
            }
        }

        // Defense-in-depth: validate the whole substituted path via NormalizedPath.
        NormalizedPath::parse(&placeholder_path).map_err(|e| {
            OpenApiError::InvalidPathTemplate {
                path: raw.to_owned(),
                detail: e.to_string(),
            }
        })?;

        Ok(Self {
            raw: trimmed.to_owned(),
            segments,
        })
    }

    /// Returns the original normalized template string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Returns the parsed path template segments.
    #[must_use]
    pub fn segments(&self) -> &[PathTemplateSegment] {
        &self.segments
    }

    /// Returns `true` if the template contains zero `{param}` segments.
    #[must_use]
    pub fn is_static(&self) -> bool {
        self.segments
            .iter()
            .all(|seg| matches!(seg, PathTemplateSegment::Literal(_)))
    }

    /// Returns the number of literal segments (used for deterministic specificity ordering).
    #[must_use]
    pub fn literal_segment_count(&self) -> usize {
        self.segments
            .iter()
            .filter(|seg| matches!(seg, PathTemplateSegment::Literal(_)))
            .count()
    }

    /// Returns the longest leading static [`NormalizedPath`] prefix.
    #[must_use]
    pub fn static_prefix(&self) -> NormalizedPath {
        let mut buf = String::new();
        for seg in &self.segments {
            match seg {
                PathTemplateSegment::Literal(lit) => {
                    buf.push('/');
                    buf.push_str(lit);
                }
                PathTemplateSegment::Parameter(_) => break,
            }
        }
        if buf.is_empty() {
            buf.push('/');
        }
        NormalizedPath::parse(&buf)
            .expect("validated static prefix is always a valid NormalizedPath")
    }

    /// Matches a [`NormalizedPath`] segment-by-segment in O(N) time with zero regexes.
    #[must_use]
    pub fn matches(&self, path: &NormalizedPath) -> bool {
        let p = path.as_str();
        if p == "/" {
            return self.segments.is_empty();
        }
        let trimmed = p.strip_suffix('/').unwrap_or(p);
        let mut obs_iter = trimmed[1..].split('/');
        for tpl_seg in &self.segments {
            let Some(obs_seg) = obs_iter.next() else {
                return false;
            };
            match tpl_seg {
                PathTemplateSegment::Literal(lit) => {
                    if lit != obs_seg {
                        return false;
                    }
                }
                PathTemplateSegment::Parameter(_) => {
                    if obs_seg.is_empty() {
                        return false;
                    }
                }
            }
        }
        obs_iter.next().is_none()
    }
}

/// Single HTTP operation imported from an OpenAPI 3.x specification (`Provenance::Imported`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportedOperation {
    pub path: PathTemplate,
    pub method: HttpMethod,
    pub operation_id: Option<String>,
    pub deprecated: bool,
    pub has_request_body: bool,
    pub provenance: Provenance,
}

/// Advisory draft route proposal derived from an imported OpenAPI path (`Provenance::Imported`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DraftRouteProposal {
    pub name: String,
    pub path_template: PathTemplate,
    pub path_matcher: PathMatcher,
    pub methods: BTreeSet<HttpMethod>,
    pub provenance: Provenance,
}

/// Validated advisory output produced by [`parse_openapi_json`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ImportedApiSpec {
    pub spec_digest: Sha256Digest,
    pub openapi_version: String,
    pub title: String,
    pub version: String,
    pub operations: Vec<ImportedOperation>,
    pub draft_routes: Vec<DraftRouteProposal>,
}

/// Parses and validates an untrusted OpenAPI 3.0.x / 3.1.x JSON specification.
pub fn parse_openapi_json(raw: &[u8]) -> Result<ImportedApiSpec, OpenApiError> {
    if raw.len() > MAX_OPENAPI_BYTES {
        return Err(OpenApiError::SpecTooLarge {
            size_bytes: raw.len(),
            max_bytes: MAX_OPENAPI_BYTES,
        });
    }

    let doc: serde_json::Value = serde_json::from_slice(raw)?;
    let root = doc.as_object().ok_or_else(|| OpenApiError::InvalidField {
        field: "root",
        detail: "OpenAPI document must be a JSON object".to_owned(),
    })?;

    let openapi_version = root
        .get("openapi")
        .and_then(serde_json::Value::as_str)
        .ok_or(OpenApiError::MissingField("openapi"))?
        .to_owned();
    if !is_supported_openapi_version(&openapi_version) {
        return Err(OpenApiError::UnsupportedVersion {
            version: openapi_version,
        });
    }

    let info = root
        .get("info")
        .and_then(serde_json::Value::as_object)
        .ok_or(OpenApiError::MissingField("info"))?;
    let title = info
        .get("title")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(OpenApiError::MissingField("info.title"))?
        .to_owned();
    let version = info
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(OpenApiError::MissingField("info.version"))?
        .to_owned();

    let paths_obj = root
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .ok_or(OpenApiError::MissingField("paths"))?;

    let mut operations = Vec::new();
    let mut draft_routes = Vec::new();

    for (raw_path, path_item_val) in paths_obj {
        let template = PathTemplate::parse(raw_path)?;
        let path_item = path_item_val
            .as_object()
            .ok_or_else(|| OpenApiError::InvalidField {
                field: "paths",
                detail: format!("path item for '{raw_path}' must be a JSON object"),
            })?;

        let mut methods_for_path = BTreeSet::new();

        for (key, op_val) in path_item {
            if is_non_method_path_item_key(key) {
                continue;
            }
            let method = HttpMethod::parse(key).map_err(|e| OpenApiError::DisallowedMethod {
                path: raw_path.clone(),
                method: key.clone(),
                detail: e.to_string(),
            })?;

            if operations.len() >= MAX_IMPORTED_OPERATIONS {
                return Err(OpenApiError::TooManyOperations {
                    count: operations.len() + 1,
                    max_operations: MAX_IMPORTED_OPERATIONS,
                });
            }

            let op_obj = op_val
                .as_object()
                .ok_or_else(|| OpenApiError::InvalidField {
                    field: "paths",
                    detail: format!("operation '{key}' on '{raw_path}' must be a JSON object"),
                })?;

            let operation_id = op_obj
                .get("operationId")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let deprecated = op_obj
                .get("deprecated")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let has_request_body = op_obj.get("requestBody").is_some_and(|v| !v.is_null());

            methods_for_path.insert(method.clone());
            operations.push(ImportedOperation {
                path: template.clone(),
                method,
                operation_id,
                deprecated,
                has_request_body,
                provenance: Provenance::Imported,
            });
        }

        if !methods_for_path.is_empty() {
            let path_matcher = if template.is_static() {
                PathMatcher::Exact(template.static_prefix())
            } else {
                PathMatcher::Prefix(template.static_prefix())
            };
            draft_routes.push(DraftRouteProposal {
                name: format!("imported:{}", template.as_str()),
                path_template: template,
                path_matcher,
                methods: methods_for_path,
                provenance: Provenance::Imported,
            });
        }
    }

    let spec_digest = Sha256Digest::compute(OPENAPI_DIGEST_DOMAIN, raw);

    Ok(ImportedApiSpec {
        spec_digest,
        openapi_version,
        title,
        version,
        operations,
        draft_routes,
    })
}

fn is_supported_openapi_version(version: &str) -> bool {
    let rest = version
        .strip_prefix("3.0.")
        .or_else(|| version.strip_prefix("3.1."));
    rest.is_some_and(|r| r.bytes().next().is_some_and(|b| b.is_ascii_digit()))
}

fn is_non_method_path_item_key(key: &str) -> bool {
    matches!(
        key,
        "summary" | "description" | "servers" | "parameters" | "$ref"
    ) || key.len() >= 2 && key[..2].eq_ignore_ascii_case("x-")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OPENAPI_30: &str = r#"{
        "openapi": "3.0.3",
        "info": { "title": "Payments API", "version": "1.2.0" },
        "paths": {
            "/v1/users/{id}/profile": {
                "summary": "User profile endpoints",
                "parameters": [],
                "get": {
                    "operationId": "getUserProfile",
                    "deprecated": false
                },
                "post": {
                    "operationId": "updateUserProfile",
                    "requestBody": { "required": true }
                }
            },
            "/v1/legacy/charge": {
                "post": {
                    "operationId": "legacyCharge",
                    "deprecated": true,
                    "requestBody": { "required": true }
                }
            }
        }
    }"#;

    #[test]
    fn parses_valid_openapi_30_and_31_producing_imported_provenance_and_draft_routes() {
        let spec = parse_openapi_json(SAMPLE_OPENAPI_30.as_bytes()).expect("valid 3.0.3 spec");
        assert_eq!(spec.openapi_version, "3.0.3");
        assert_eq!(spec.title, "Payments API");
        assert_eq!(spec.version, "1.2.0");
        assert_eq!(
            spec.spec_digest,
            Sha256Digest::compute(OPENAPI_DIGEST_DOMAIN, SAMPLE_OPENAPI_30.as_bytes())
        );
        assert_eq!(spec.operations.len(), 3);
        assert!(
            spec.operations
                .iter()
                .all(|op| op.provenance == Provenance::Imported)
        );
        assert_eq!(spec.draft_routes.len(), 2);
        assert!(
            spec.draft_routes
                .iter()
                .all(|dr| dr.provenance == Provenance::Imported)
        );

        let profile_op = spec
            .operations
            .iter()
            .find(|op| op.operation_id.as_deref() == Some("updateUserProfile"))
            .expect("updateUserProfile");
        assert_eq!(profile_op.method, HttpMethod::Post);
        assert!(profile_op.has_request_body);
        assert!(!profile_op.deprecated);

        let legacy_op = spec
            .operations
            .iter()
            .find(|op| op.operation_id.as_deref() == Some("legacyCharge"))
            .expect("legacyCharge");
        assert!(legacy_op.deprecated);

        let spec_31 = SAMPLE_OPENAPI_30.replace("\"3.0.3\"", "\"3.1.0\"");
        let parsed_31 = parse_openapi_json(spec_31.as_bytes()).expect("valid 3.1.0 spec");
        assert_eq!(parsed_31.openapi_version, "3.1.0");
    }

    #[test]
    fn rejects_oversized_spec_unsupported_version_traversal_disallowed_methods_and_too_many_ops() {
        // 1. Oversized (> 2 MiB)
        let huge = vec![b' '; MAX_OPENAPI_BYTES + 1];
        assert!(matches!(
            parse_openapi_json(&huge),
            Err(OpenApiError::SpecTooLarge { .. })
        ));

        // 2. Unsupported version (2.0)
        let swagger_2 = r#"{"openapi":"2.0","info":{"title":"Old","version":"1"},"paths":{}}"#;
        assert!(matches!(
            parse_openapi_json(swagger_2.as_bytes()),
            Err(OpenApiError::UnsupportedVersion { .. })
        ));

        // 3. Path traversal / encoded slash / NUL
        for bad_path in ["/../admin", "/v1/%2f/admin", "/v1/a\\b", "/v1/{id}/.."] {
            let doc = format!(
                r#"{{"openapi":"3.0.3","info":{{"title":"T","version":"1"}},"paths":{{"{}":{{"get":{{}}}}}}}}"#,
                bad_path.replace('\\', "\\\\")
            );
            assert!(
                matches!(
                    parse_openapi_json(doc.as_bytes()),
                    Err(OpenApiError::InvalidPathTemplate { .. })
                ),
                "path '{bad_path}' must be rejected"
            );
        }

        // 4. Disallowed CONNECT / TRACE methods
        for bad_method in ["connect", "TRACE"] {
            let doc = format!(
                r#"{{"openapi":"3.0.3","info":{{"title":"T","version":"1"}},"paths":{{"/ok":{{"{bad_method}":{{}}}}}}}}"#
            );
            assert!(
                matches!(
                    parse_openapi_json(doc.as_bytes()),
                    Err(OpenApiError::DisallowedMethod { .. })
                ),
                "method '{bad_method}' must be rejected"
            );
        }

        // 5. > MAX_IMPORTED_OPERATIONS (2048)
        let mut paths = serde_json::Map::new();
        for i in 0..=MAX_IMPORTED_OPERATIONS {
            paths.insert(
                format!("/op/{i}"),
                serde_json::json!({ "get": { "operationId": format!("op_{i}") } }),
            );
        }
        let doc = serde_json::json!({
            "openapi": "3.1.0",
            "info": { "title": "Huge", "version": "1.0" },
            "paths": paths
        });
        let bytes = serde_json::to_vec(&doc).unwrap();
        assert!(matches!(
            parse_openapi_json(&bytes),
            Err(OpenApiError::TooManyOperations { .. })
        ));
    }

    #[test]
    fn path_template_matches_segment_by_segment_without_regex() {
        let tpl = PathTemplate::parse("/v1/users/{id}/profile").unwrap();
        assert!(!tpl.is_static());
        assert_eq!(tpl.static_prefix().as_str(), "/v1/users");
        assert!(tpl.matches(&NormalizedPath::parse("/v1/users/42/profile").unwrap()));
        assert!(!tpl.matches(&NormalizedPath::parse("/v1/users/42").unwrap()));
        assert!(!tpl.matches(&NormalizedPath::parse("/v1/users/42/profile/extra").unwrap()));
        assert!(!tpl.matches(&NormalizedPath::parse("/v2/users/42/profile").unwrap()));

        let root = PathTemplate::parse("/").unwrap();
        assert!(root.is_static());
        assert!(root.matches(&NormalizedPath::parse("/").unwrap()));
        assert!(!root.matches(&NormalizedPath::parse("/a").unwrap()));
    }
}
