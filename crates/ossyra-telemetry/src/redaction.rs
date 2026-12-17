//! Default-safe header and query-string redaction for telemetry and structured logs.

use std::borrow::Cow;
use std::collections::BTreeSet;

use serde::{Deserialize, Deserializer, Serialize};

/// Canonical replacement marker for redacted sensitive values.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Built-in sensitive HTTP header names (lowercase) redacted by default.
pub const DEFAULT_SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
];

/// Configurable redaction rules applied before telemetry emission.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionRules {
    #[serde(default, deserialize_with = "deserialize_lowercase_headers")]
    extra_sensitive_headers: BTreeSet<String>,
    #[serde(default)]
    allowlisted_query_keys: BTreeSet<String>,
}

fn deserialize_lowercase_headers<'de, D>(deserializer: D) -> Result<BTreeSet<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = BTreeSet::<String>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .filter_map(|h| {
            let trimmed = h.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            }
        })
        .collect())
}

impl RedactionRules {
    /// Creates default redaction rules (built-in sensitive headers redacted, all query values redacted).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds extra sensitive header names (matched ASCII case-insensitively).
    #[must_use]
    pub fn with_extra_sensitive_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for header in headers {
            let trimmed = header.as_ref().trim();
            if !trimmed.is_empty() {
                self.extra_sensitive_headers
                    .insert(trimmed.to_ascii_lowercase());
            }
        }
        self
    }

    /// Explicitly allowlists non-sensitive query parameter keys whose values may be retained.
    #[must_use]
    pub fn with_allowlisted_query_keys<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for key in keys {
            let k = key.as_ref();
            if !k.is_empty() {
                self.allowlisted_query_keys.insert(k.to_owned());
            }
        }
        self
    }

    /// Returns `true` if `header_name` is sensitive and must be redacted.
    #[must_use]
    pub fn is_sensitive_header(&self, header_name: &str) -> bool {
        if DEFAULT_SENSITIVE_HEADERS
            .iter()
            .any(|sensitive| sensitive.eq_ignore_ascii_case(header_name))
        {
            return true;
        }
        if self.extra_sensitive_headers.is_empty() {
            return false;
        }
        self.extra_sensitive_headers
            .contains(&header_name.to_ascii_lowercase())
    }

    /// Returns `REDACTED_PLACEHOLDER` for sensitive headers, or the original value otherwise.
    #[must_use]
    pub fn redact_header_value<'a>(&self, header_name: &str, value: &'a str) -> Cow<'a, str> {
        if self.is_sensitive_header(header_name) {
            Cow::Borrowed(REDACTED_PLACEHOLDER)
        } else {
            Cow::Borrowed(value)
        }
    }

    /// Redacts a sequence of `(name, value)` header pairs while preserving order.
    #[must_use]
    pub fn redact_headers<I, K, V>(&self, headers: I) -> Vec<(String, String)>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        headers
            .into_iter()
            .map(|(name, value)| {
                let name_str = name.as_ref();
                let redacted = self.redact_header_value(name_str, value.as_ref());
                (name_str.to_owned(), redacted.into_owned())
            })
            .collect()
    }

    /// Redacts a raw query string (without leading `?`), replacing non-allowlisted values with `[REDACTED]`.
    #[must_use]
    pub fn redact_query(&self, query: &str) -> String {
        if query.is_empty() {
            return String::new();
        }
        let mut out = String::with_capacity(query.len());
        for (idx, part) in query.split('&').enumerate() {
            if idx > 0 {
                out.push('&');
            }
            if part.is_empty() {
                continue;
            }
            if let Some((key, value)) = part.split_once('=') {
                out.push_str(key);
                out.push('=');
                if self.allowlisted_query_keys.contains(key) {
                    out.push_str(value);
                } else {
                    out.push_str(REDACTED_PLACEHOLDER);
                }
            } else if self.allowlisted_query_keys.contains(part) {
                out.push_str(part);
            } else {
                out.push_str(REDACTED_PLACEHOLDER);
            }
        }
        out
    }

    /// Redacts any query string (and strips any fragment) from a request target path/URI.
    #[must_use]
    pub fn redact_path_and_query(&self, path_and_query: &str) -> String {
        let without_fragment = path_and_query
            .split_once('#')
            .map_or(path_and_query, |(before, _)| before);
        match without_fragment.split_once('?') {
            None => without_fragment.to_owned(),
            Some((path, "")) => path.to_owned(),
            Some((path, query)) => {
                let redacted_query = self.redact_query(query);
                format!("{path}?{redacted_query}")
            }
        }
    }

    /// Strips the query string and fragment completely, returning only the path portion.
    #[must_use]
    pub fn strip_query_string(path_and_query: &str) -> &str {
        let without_fragment = path_and_query
            .split_once('#')
            .map_or(path_and_query, |(before, _)| before);
        without_fragment
            .split_once('?')
            .map_or(without_fragment, |(path, _)| path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_redacts_all_built_in_sensitive_headers_case_insensitively() {
        let rules = RedactionRules::default();
        let headers = [
            ("Authorization", "Bearer top-secret"),
            ("proxy-authorization", "Basic dXNlcjpwYXNz"),
            ("COOKIE", "session=xyz"),
            ("Set-Cookie", "session=xyz; HttpOnly"),
            ("X-Api-Key", "sk-live-123"),
            ("x-auth-token", "tok-999"),
            ("Host", "api.ossyra.test"),
            ("User-Agent", "ossyra-test/1.0"),
        ];

        let redacted = rules.redact_headers(headers);
        assert_eq!(
            redacted,
            vec![
                ("Authorization".to_owned(), REDACTED_PLACEHOLDER.to_owned()),
                (
                    "proxy-authorization".to_owned(),
                    REDACTED_PLACEHOLDER.to_owned()
                ),
                ("COOKIE".to_owned(), REDACTED_PLACEHOLDER.to_owned()),
                ("Set-Cookie".to_owned(), REDACTED_PLACEHOLDER.to_owned()),
                ("X-Api-Key".to_owned(), REDACTED_PLACEHOLDER.to_owned()),
                ("x-auth-token".to_owned(), REDACTED_PLACEHOLDER.to_owned()),
                ("Host".to_owned(), "api.ossyra.test".to_owned()),
                ("User-Agent".to_owned(), "ossyra-test/1.0".to_owned()),
            ]
        );
    }

    #[test]
    fn extra_configured_sensitive_headers_are_redacted() {
        let rules = RedactionRules::new()
            .with_extra_sensitive_headers(["X-Session-Secret", "X-Internal-Jwt"]);

        assert!(rules.is_sensitive_header("x-session-secret"));
        assert!(rules.is_sensitive_header("X-INTERNAL-JWT"));
        assert!(rules.is_sensitive_header("Authorization"));
        assert!(!rules.is_sensitive_header("X-Request-Id"));

        assert_eq!(
            rules.redact_header_value("X-Session-Secret", "s3cr3t"),
            REDACTED_PLACEHOLDER
        );
        assert_eq!(
            rules.redact_header_value("X-Request-Id", "req-42"),
            "req-42"
        );
    }

    #[test]
    fn multiple_headers_with_same_name_are_all_redacted() {
        let rules = RedactionRules::default();
        let redacted = rules.redact_headers([
            ("Set-Cookie", "a=1; Secure"),
            ("Set-Cookie", "b=2; HttpOnly"),
            ("X-Trace", "ok"),
        ]);
        assert_eq!(redacted[0].1, REDACTED_PLACEHOLDER);
        assert_eq!(redacted[1].1, REDACTED_PLACEHOLDER);
        assert_eq!(redacted[2].1, "ok");
    }

    #[test]
    fn query_string_values_redacted_by_default() {
        let rules = RedactionRules::default();
        assert_eq!(
            rules.redact_query("token=abc123&user=alice"),
            "token=[REDACTED]&user=[REDACTED]"
        );
        assert_eq!(
            rules.redact_path_and_query("/api/v1/login?api_key=secret&next=/home"),
            "/api/v1/login?api_key=[REDACTED]&next=[REDACTED]"
        );
    }

    #[test]
    fn bare_query_tokens_and_fragments_are_redacted() {
        let rules = RedactionRules::default();
        assert_eq!(
            rules.redact_path_and_query("/callback?raw_secret_token#access_token=xyz"),
            "/callback?[REDACTED]"
        );
        assert_eq!(
            rules.redact_path_and_query("/page#secret_fragment"),
            "/page"
        );
    }

    #[test]
    fn allowlisted_query_keys_preserve_values_while_others_redacted() {
        let rules = RedactionRules::new().with_allowlisted_query_keys(["page", "sort"]);
        assert_eq!(
            rules.redact_path_and_query("/items?token=secret&page=2&sort=asc&api_key=k123"),
            "/items?token=[REDACTED]&page=2&sort=asc&api_key=[REDACTED]"
        );
    }

    #[test]
    fn path_without_query_and_empty_query_handled_cleanly() {
        let rules = RedactionRules::default();
        assert_eq!(
            rules.redact_path_and_query("/api/v1/health"),
            "/api/v1/health"
        );
        assert_eq!(
            rules.redact_path_and_query("/api/v1/health?"),
            "/api/v1/health"
        );
        assert_eq!(
            RedactionRules::strip_query_string("/api/v1/users?token=secret#frag"),
            "/api/v1/users"
        );
    }

    #[test]
    fn deserialized_extra_headers_match_case_insensitively() {
        let json = r#"{"extra_sensitive_headers":["X-Custom-Secret"]}"#;
        let rules: RedactionRules = serde_json::from_str(json).expect("valid rules json");
        assert!(rules.is_sensitive_header("x-custom-secret"));
        assert!(rules.is_sensitive_header("X-CUSTOM-SECRET"));
        assert_eq!(
            rules.redact_header_value("x-custom-secret", "val"),
            REDACTED_PLACEHOLDER
        );
    }
}
