//! Hardened OpenAPI 3.0.x / 3.1.x JSON specification importer.
//!
//! All imported operations and draft route proposals are tagged strictly with
//! `Provenance::Imported` and are purely advisory — they never mutate live routing
//! tables or activate security policies (ADR-0003 §2).

use std::collections::BTreeSet;

use ossyra_domain::{HttpMethod, NormalizedPath, PathMatcher, Provenance, Sha256Digest};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Maximum accepted OpenAPI specification payload size (2 MiB).
pub const MAX_OPENAPI_BYTES: usize = 2 * 1024 * 1024;

/// Maximum number of path items allowed in an OpenAPI `paths` object.
pub const MAX_IMPORTED_PATHS: usize = 2_048;

/// Maximum number of operations imported from a single OpenAPI specification.
pub const MAX_IMPORTED_OPERATIONS: usize = 2_048;

/// Maximum byte length of a single OpenAPI path template.
pub const MAX_PATH_BYTES: usize = 2_048;

/// Maximum number of `/`-separated segments in a single OpenAPI path template.
pub const MAX_PATH_SEGMENTS: usize = 64;

/// Maximum byte length for metadata strings (`info.title`, `info.version`, `operationId`).
pub const MAX_METADATA_STRING_BYTES: usize = 256;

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
    #[error("OpenAPI specification exceeds maximum path count ({max_paths})")]
    TooManyPaths { count: usize, max_paths: usize },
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
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct PathTemplate {
    raw: String,
    segments: Vec<PathTemplateSegment>,
}

impl Serialize for PathTemplate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for PathTemplate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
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
        if raw.len() > MAX_PATH_BYTES {
            return Err(OpenApiError::InvalidPathTemplate {
                path: raw.chars().take(64).collect(),
                detail: format!("path template exceeds maximum length of {MAX_PATH_BYTES} bytes"),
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
            if segments.len() >= MAX_PATH_SEGMENTS {
                return Err(OpenApiError::InvalidPathTemplate {
                    path: raw.to_owned(),
                    detail: format!(
                        "path template exceeds maximum of {MAX_PATH_SEGMENTS} segments"
                    ),
                });
            }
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
                // Validate static segment through NormalizedPath and enforce canonical identity
                // (rejecting percent-encoded dot segments like %2e/%2E, %00, %2f, %5c, .., etc.).
                let seg_path = format!("/{seg}");
                let normalized = NormalizedPath::parse(&seg_path).map_err(|e| {
                    OpenApiError::InvalidPathTemplate {
                        path: raw.to_owned(),
                        detail: e.to_string(),
                    }
                })?;
                if normalized.as_str() != seg_path {
                    return Err(OpenApiError::InvalidPathTemplate {
                        path: raw.to_owned(),
                        detail: format!(
                            "literal segment '{seg}' is not in canonical form (percent-encoded dot or normalization mismatch)"
                        ),
                    });
                }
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
    if title.len() > MAX_METADATA_STRING_BYTES {
        return Err(OpenApiError::InvalidField {
            field: "info.title",
            detail: format!("exceeds maximum length of {MAX_METADATA_STRING_BYTES} bytes"),
        });
    }
    let version = info
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(OpenApiError::MissingField("info.version"))?
        .to_owned();
    if version.len() > MAX_METADATA_STRING_BYTES {
        return Err(OpenApiError::InvalidField {
            field: "info.version",
            detail: format!("exceeds maximum length of {MAX_METADATA_STRING_BYTES} bytes"),
        });
    }

    let paths_obj = root
        .get("paths")
        .and_then(serde_json::Value::as_object)
        .ok_or(OpenApiError::MissingField("paths"))?;
    if paths_obj.len() > MAX_IMPORTED_PATHS {
        return Err(OpenApiError::TooManyPaths {
            count: paths_obj.len(),
            max_paths: MAX_IMPORTED_PATHS,
        });
    }

    let mut operations = Vec::new();
    let mut draft_routes = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut seen_path_methods = BTreeSet::new();

    for (raw_path, path_item_val) in paths_obj {
        let template = PathTemplate::parse(raw_path)?;
        if !seen_paths.insert(template.as_str().to_owned()) {
            return Err(OpenApiError::InvalidField {
                field: "paths",
                detail: format!("duplicate normalized path template '{}'", template.as_str()),
            });
        }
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
            let method = parse_openapi_method(raw_path, key)?;

            if !seen_path_methods.insert((template.as_str().to_owned(), method.clone())) {
                return Err(OpenApiError::InvalidField {
                    field: "paths",
                    detail: format!(
                        "duplicate operation ({}, {})",
                        template.as_str(),
                        method.as_str()
                    ),
                });
            }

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
            if let Some(ref op_id) = operation_id
                && op_id.len() > MAX_METADATA_STRING_BYTES
            {
                return Err(OpenApiError::InvalidField {
                    field: "operationId",
                    detail: format!("exceeds maximum length of {MAX_METADATA_STRING_BYTES} bytes"),
                });
            }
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
    if version.len() > 32 {
        return false;
    }
    let Some(rest) = version
        .strip_prefix("3.0.")
        .or_else(|| version.strip_prefix("3.1."))
    else {
        return false;
    };
    let (patch, prerelease) = match rest.split_once('-') {
        Some((p, pre)) => (p, Some(pre)),
        None => (rest, None),
    };
    if patch.is_empty() || patch.len() > 8 || !patch.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(pre) = prerelease
        && (pre.is_empty()
            || pre.len() > 20
            || !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return false;
    }
    true
}

fn parse_openapi_method(raw_path: &str, key: &str) -> Result<HttpMethod, OpenApiError> {
    if key.eq_ignore_ascii_case("connect") || key.eq_ignore_ascii_case("trace") {
        return Err(OpenApiError::DisallowedMethod {
            path: raw_path.to_owned(),
            method: key.to_owned(),
            detail: "CONNECT and TRACE are forbidden by default".to_owned(),
        });
    }
    match key {
        "get" => Ok(HttpMethod::Get),
        "put" => Ok(HttpMethod::Put),
        "post" => Ok(HttpMethod::Post),
        "delete" => Ok(HttpMethod::Delete),
        "options" => Ok(HttpMethod::Options),
        "head" => Ok(HttpMethod::Head),
        "patch" => Ok(HttpMethod::Patch),
        _ => Err(OpenApiError::DisallowedMethod {
            path: raw_path.to_owned(),
            method: key.to_owned(),
            detail: "expected standard lowercase OpenAPI HTTP method (get/put/post/delete/options/head/patch)".to_owned(),
        }),
    }
}

fn is_non_method_path_item_key(key: &str) -> bool {
    matches!(
        key,
        "summary" | "description" | "servers" | "parameters" | "$ref"
    ) || key
        .as_bytes()
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"x-"))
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

        // 5. > MAX_IMPORTED_OPERATIONS (2048) within MAX_IMPORTED_PATHS (2 methods x 1025 paths = 2050 ops)
        let mut paths = serde_json::Map::new();
        for i in 0..=(MAX_IMPORTED_OPERATIONS / 2) {
            paths.insert(
                format!("/op/{i}"),
                serde_json::json!({
                    "get": { "operationId": format!("get_op_{i}") },
                    "post": { "operationId": format!("post_op_{i}") }
                }),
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

    #[test]
    fn rejects_unbounded_paths_segments_non_standard_methods_and_duplicate_normalized_paths() {
        // 1. > MAX_IMPORTED_PATHS empty path items DoS
        let mut empty_paths = serde_json::Map::new();
        for i in 0..=MAX_IMPORTED_PATHS {
            empty_paths.insert(format!("/p/{i}"), serde_json::json!({}));
        }
        let doc = serde_json::json!({
            "openapi": "3.1.0",
            "info": { "title": "ManyPaths", "version": "1.0" },
            "paths": empty_paths
        });
        assert!(matches!(
            parse_openapi_json(&serde_json::to_vec(&doc).unwrap()),
            Err(OpenApiError::TooManyPaths { .. })
        ));

        // 2. Path exceeding MAX_PATH_BYTES or MAX_PATH_SEGMENTS
        let long_path = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(matches!(
            PathTemplate::parse(&long_path),
            Err(OpenApiError::InvalidPathTemplate { .. })
        ));
        let many_segs = format!("/{}", vec!["s"; MAX_PATH_SEGMENTS + 1].join("/"));
        assert!(matches!(
            PathTemplate::parse(&many_segs),
            Err(OpenApiError::InvalidPathTemplate { .. })
        ));

        // 3. Mixed-case or non-OpenAPI method keys rejected
        for bad_key in ["GET", "Post", "PROPFIND", "bogus"] {
            let raw = format!(
                r#"{{"openapi":"3.0.3","info":{{"title":"T","version":"1"}},"paths":{{"/a":{{"{bad_key}":{{}}}}}}}}"#
            );
            assert!(
                matches!(
                    parse_openapi_json(raw.as_bytes()),
                    Err(OpenApiError::DisallowedMethod { .. })
                ),
                "method key '{bad_key}' must be rejected"
            );
        }

        // 4. Duplicate normalized path templates ('/v1/a' and '/v1/a/') rejected
        let dup_paths = r#"{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{"/v1/a":{"get":{}},"/v1/a/":{"post":{}}}}"#;
        assert!(matches!(
            parse_openapi_json(dup_paths.as_bytes()),
            Err(OpenApiError::InvalidField { field: "paths", .. })
        ));
    }

    #[test]
    fn path_template_rejects_percent_encoded_dots_and_validates_on_deserialize() {
        for bad in ["/%2e", "/v1/%2E/admin", "/v1/%2e%2e/admin"] {
            assert!(
                matches!(
                    PathTemplate::parse(bad),
                    Err(OpenApiError::InvalidPathTemplate { .. })
                ),
                "path '{bad}' must be rejected"
            );
        }

        let valid = PathTemplate::parse("/v1/users/{id}").unwrap();
        let json = serde_json::to_string(&valid).unwrap();
        assert_eq!(json, "\"/v1/users/{id}\"");
        assert_eq!(serde_json::from_str::<PathTemplate>(&json).unwrap(), valid);

        // Tampered JSON bypassing parse must fail Deserialize.
        assert!(serde_json::from_str::<PathTemplate>("\"/../admin\"").is_err());
        assert!(serde_json::from_str::<PathTemplate>("\"/%2e\"").is_err());
        assert!(serde_json::from_str::<PathTemplate>(r#"{"raw":"/bad","segments":[]}"#).is_err());
    }

    #[test]
    fn rejects_malformed_versions_oversized_metadata_and_deeply_nested_json_dos() {
        // 1. Malformed OpenAPI version strings
        for bad_ver in ["3.0.", "3.0.0\r\n", "3.0.0 bad", "3.0.123456789", "3.1.0-"] {
            let raw = serde_json::json!({
                "openapi": bad_ver,
                "info": { "title": "T", "version": "1" },
                "paths": {}
            });
            assert!(
                matches!(
                    parse_openapi_json(&serde_json::to_vec(&raw).unwrap()),
                    Err(OpenApiError::UnsupportedVersion { .. })
                ),
                "version '{bad_ver}' must be rejected"
            );
        }

        // Valid pre-release version passes
        let prerelease =
            r#"{"openapi":"3.1.0-rc.1","info":{"title":"T","version":"1"},"paths":{}}"#;
        assert!(parse_openapi_json(prerelease.as_bytes()).is_ok());

        // 2. Oversized info.title / info.version / operationId
        let too_long = "x".repeat(MAX_METADATA_STRING_BYTES + 1);
        let bad_title = serde_json::json!({
            "openapi": "3.0.3",
            "info": { "title": too_long, "version": "1" },
            "paths": {}
        });
        assert!(matches!(
            parse_openapi_json(&serde_json::to_vec(&bad_title).unwrap()),
            Err(OpenApiError::InvalidField {
                field: "info.title",
                ..
            })
        ));
        let bad_op_id = serde_json::json!({
            "openapi": "3.0.3",
            "info": { "title": "T", "version": "1" },
            "paths": { "/a": { "get": { "operationId": "y".repeat(MAX_METADATA_STRING_BYTES + 1) } } }
        });
        assert!(matches!(
            parse_openapi_json(&serde_json::to_vec(&bad_op_id).unwrap()),
            Err(OpenApiError::InvalidField {
                field: "operationId",
                ..
            })
        ));

        // 3. > 128-level nested JSON DoS fails closed via serde_json recursion limit
        let depth = 200;
        let mut nested = String::with_capacity(depth * 6 + 64);
        nested.push_str(
            r#"{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{"/a":{"get":{"x":"#,
        );
        for _ in 0..depth {
            nested.push_str("{\"a\":");
        }
        nested.push('1');
        for _ in 0..depth {
            nested.push('}');
        }
        nested.push_str("}}}}");
        assert!(matches!(
            parse_openapi_json(nested.as_bytes()),
            Err(OpenApiError::InvalidJson(_))
        ));
    }

    #[test]
    fn multibyte_utf8_oversized_path_and_path_item_key_do_not_panic() {
        // 1. Oversized path whose 64th byte falls inside a multi-byte UTF-8 codepoint.
        let utf8_oversized_path = format!("/{}", "é".repeat(MAX_PATH_BYTES));
        assert!(matches!(
            PathTemplate::parse(&utf8_oversized_path),
            Err(OpenApiError::InvalidPathTemplate { .. })
        ));

        // 2. Multi-byte UTF-8 path-item key whose 2nd byte falls inside a 3-byte codepoint.
        let utf8_key_spec =
            r#"{"openapi":"3.0.3","info":{"title":"T","version":"1"},"paths":{"/a":{"€":{}}}}"#;
        assert!(matches!(
            parse_openapi_json(utf8_key_spec.as_bytes()),
            Err(OpenApiError::DisallowedMethod { .. })
        ));
    }
}
