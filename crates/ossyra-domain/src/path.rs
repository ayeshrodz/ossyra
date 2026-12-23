//! Validating canonical URI path primitive (Decision D-04).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

/// Error returned when parsing or canonicalizing a [`NormalizedPath`] fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
#[error("invalid normalized path: {0}")]
pub struct PathError(&'static str);

/// Validated, canonicalized URI path (Decision D-04).
///
/// Intentionally does NOT derive `Deserialize`; uses custom validating deserialization so
/// malformed or traversal paths can never enter domain structs via serde.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct NormalizedPath(String);

impl NormalizedPath {
    /// Parses and canonicalizes `raw` under the default strict D-04 policy (rejecting encoded
    /// path separators `%2f`/`%2F`/`%5c`/`%5C`).
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        Self::parse_inner(raw, false)
    }

    /// Parses and canonicalizes `raw` with explicit per-route opt-in for encoded slashes
    /// (`%2f`/`%2F`), while still rejecting `..` traversal, `\`, `%5c`/`%5C`, `%00`, invalid `%`
    /// escapes, and control characters.
    pub fn parse_with_encoded_slash_opt_in(raw: &str) -> Result<Self, PathError> {
        Self::parse_inner(raw, true)
    }

    fn parse_inner(raw: &str, allow_encoded_slash: bool) -> Result<Self, PathError> {
        if raw.is_empty() || !raw.starts_with('/') {
            return Err(PathError("path must be non-empty and start with '/'"));
        }

        let bytes = raw.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b <= 0x20 || b == 0x7F {
                return Err(PathError("control character or space in path"));
            }
            if b == b'\\' {
                return Err(PathError("backslash forbidden in path"));
            }
            if b == b'?' || b == b'#' {
                return Err(PathError("query or fragment forbidden in NormalizedPath"));
            }
            if b == b'%' {
                if i + 2 >= bytes.len() {
                    return Err(PathError("truncated percent-encoding"));
                }
                let hi = hex_nibble(bytes[i + 1])?;
                let lo = hex_nibble(bytes[i + 2])?;
                let decoded = (hi << 4) | lo;
                if decoded == 0x00 || decoded <= 0x1F || decoded == 0x7F {
                    return Err(PathError("percent-encoded NUL or control byte forbidden"));
                }
                if decoded == b'\\' {
                    return Err(PathError("percent-encoded backslash (%5c) forbidden"));
                }
                if decoded == b'/' && !allow_encoded_slash {
                    return Err(PathError(
                        "percent-encoded slash (%2f) forbidden by default",
                    ));
                }
                i += 3;
                continue;
            }
            i += 1;
        }

        // RFC 3986 §6.2.2: an escaped unreserved character is the same path as the character, so
        // routing and inspection must see one spelling. Other escapes keep upper-case hex.
        let canonical_escapes = normalize_escapes(raw)?;
        let raw = canonical_escapes.as_str();

        let trailing_slash = raw.ends_with('/') || raw.ends_with("/.") || raw.ends_with("/..");
        let mut stack: Vec<&str> = Vec::new();
        for seg in raw[1..].split('/') {
            if seg.is_empty() || is_dot_segment(seg) {
                continue;
            }
            if is_dotdot_segment(seg) {
                if stack.pop().is_none() {
                    return Err(PathError("dot-segment escapes root"));
                }
                continue;
            }
            if allow_encoded_slash && contains_encoded_slash_dot_segment(seg) {
                return Err(PathError(
                    "dot-segment adjacent to percent-encoded slash (%2f) forbidden",
                ));
            }
            stack.push(seg);
        }

        if stack.is_empty() {
            return Ok(Self("/".to_owned()));
        }

        let mut canonical = String::with_capacity(raw.len());
        for seg in &stack {
            canonical.push('/');
            canonical.push_str(seg);
        }
        if trailing_slash {
            canonical.push('/');
        }
        Ok(Self(canonical))
    }

    /// Returns the canonical path string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn normalize_escapes(raw: &str) -> Result<String, PathError> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(at) = rest.find('%') {
        out.push_str(&rest[..at]);
        let bytes = rest.as_bytes();
        let decoded = (hex_nibble(bytes[at + 1])? << 4) | hex_nibble(bytes[at + 2])?;
        if decoded.is_ascii_alphanumeric() || matches!(decoded, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(decoded));
        } else {
            out.push_str(&format!("%{decoded:02X}"));
        }
        rest = &rest[at + 3..];
    }
    out.push_str(rest);
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PathError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PathError("invalid hex digit in percent-encoding")),
    }
}

fn is_dot_segment(seg: &str) -> bool {
    seg == "." || seg.eq_ignore_ascii_case("%2e")
}

fn is_dotdot_segment(seg: &str) -> bool {
    seg == ".."
        || seg.eq_ignore_ascii_case("%2e.")
        || seg.eq_ignore_ascii_case(".%2e")
        || seg.eq_ignore_ascii_case("%2e%2e")
}

fn contains_encoded_slash_dot_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    if !lower.contains("%2f") {
        return false;
    }
    lower
        .split("%2f")
        .any(|sub| is_dot_segment(sub) || is_dotdot_segment(sub))
}

impl fmt::Display for NormalizedPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for NormalizedPath {
    type Err = PathError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for NormalizedPath {
    type Error = PathError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl<'de> Deserialize<'de> for NormalizedPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_valid_paths_and_dot_segments() {
        assert_eq!(NormalizedPath::parse("/").unwrap().as_str(), "/");
        assert_eq!(
            NormalizedPath::parse("/api/v1/./users/../orders")
                .unwrap()
                .as_str(),
            "/api/v1/orders"
        );
        assert_eq!(
            NormalizedPath::parse("/a/b/c/.").unwrap().as_str(),
            "/a/b/c/"
        );
    }

    #[test]
    fn decodes_unreserved_escapes_so_equivalent_paths_are_one_path() {
        for (raw, canonical) in [
            ("/%61dmin", "/admin"),
            ("/ad%6Din/%7Eme", "/admin/~me"),
            ("/a/%2E%2E/b", "/b"),
            ("/x%3ay%2fz", "/x%3Ay%2Fz"),
        ] {
            let path = NormalizedPath::parse_with_encoded_slash_opt_in(raw).unwrap();
            assert_eq!(path.as_str(), canonical, "{raw}");
        }
        // Decoding happens once: `%2561` stays an escaped percent sign.
        assert_eq!(NormalizedPath::parse("/%2561").unwrap().as_str(), "/%2561");
    }

    #[test]
    fn rejects_traversal_backslashes_nul_ctls_invalid_percent_and_encoded_slashes() {
        for bad in [
            "",
            "relative/path",
            "/../etc/passwd",
            "/a/../../etc/passwd",
            "/a\\b",
            "/a b",
            "/a%00b",
            "/a\x00b",
            "/a\r\nb",
            "/a%2",
            "/a%ZZ",
            "/api%2fadmin",
            "/api%2Fadmin",
            "/api%5cadmin",
            "/api%5Cadmin",
        ] {
            assert!(
                NormalizedPath::parse(bad).is_err(),
                "path '{bad}' must be rejected by default"
            );
        }
    }

    #[test]
    fn encoded_slash_opt_in_allows_percent_2f_but_still_rejects_traversal_and_5c() {
        let p = NormalizedPath::parse_with_encoded_slash_opt_in("/items/foo%2Fbar")
            .expect("opt-in must allow %2F");
        assert_eq!(p.as_str(), "/items/foo%2Fbar");

        for bad in [
            "/../escape",
            "/public/%2e%2e%2fadmin",
            "/..%2fetc%2fpasswd",
            "/a b",
            "/items/foo%5cbar",
            "/items/foo%00bar",
            "/items/foo\\bar",
            "/items/%2",
        ] {
            assert!(
                NormalizedPath::parse_with_encoded_slash_opt_in(bad).is_err(),
                "opt-in must still reject '{bad}'"
            );
        }
    }

    #[test]
    fn serde_deserialize_validates_normalized_path() {
        let ok: NormalizedPath = serde_json::from_str("\"/v1/./items\"").expect("valid json");
        assert_eq!(ok.as_str(), "/v1/items");

        assert!(serde_json::from_str::<NormalizedPath>("\"/../etc/passwd\"").is_err());
        assert!(serde_json::from_str::<NormalizedPath>("\"/api%2fadmin\"").is_err());
    }
}
