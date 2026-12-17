//! Pure HTTP value primitives (`HttpMethod`, `ValidatedHttpToken`, `HostPattern`) with zero
//! HTTP framework dependencies.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Error returned when validating HTTP domain value primitives fails.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum HttpError {
    #[error("invalid HTTP token: {0}")]
    InvalidToken(&'static str),
    #[error("disallowed HTTP method: {0}")]
    DisallowedMethod(&'static str),
    #[error("invalid host pattern: {0}")]
    InvalidHostPattern(&'static str),
}

/// Validated RFC 9110 `tchar` token (no whitespace, CTLs, or delimiters).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct ValidatedHttpToken(String);

impl ValidatedHttpToken {
    /// Validates `raw` against RFC 9110 `tchar`.
    pub fn parse(raw: &str) -> Result<Self, HttpError> {
        if raw.is_empty() || !raw.bytes().all(is_tchar) {
            return Err(HttpError::InvalidToken(
                "HTTP token must be non-empty RFC 9110 tchar",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the token string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

impl fmt::Display for ValidatedHttpToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ValidatedHttpToken {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated HTTP request method (rejecting `CONNECT` and `TRACE` by default).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Custom(ValidatedHttpToken),
}

impl HttpMethod {
    /// Parses an HTTP method token, rejecting `CONNECT` and `TRACE` by default.
    pub fn parse(raw: &str) -> Result<Self, HttpError> {
        let token = ValidatedHttpToken::parse(raw)?;
        let upper = token.as_str().to_ascii_uppercase();
        match upper.as_str() {
            "CONNECT" => Err(HttpError::DisallowedMethod(
                "CONNECT is forbidden by default",
            )),
            "TRACE" => Err(HttpError::DisallowedMethod("TRACE is forbidden by default")),
            "GET" => Ok(Self::Get),
            "POST" => Ok(Self::Post),
            "PUT" => Ok(Self::Put),
            "PATCH" => Ok(Self::Patch),
            "DELETE" => Ok(Self::Delete),
            "HEAD" => Ok(Self::Head),
            "OPTIONS" => Ok(Self::Options),
            _ => Ok(Self::Custom(ValidatedHttpToken(upper))),
        }
    }

    /// Returns the canonical uppercase method string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Custom(tok) => tok.as_str(),
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HttpMethod {
    type Err = HttpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for HttpMethod {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HttpMethod {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated virtual-host pattern: exact lowercase hostname (`api.example.com`) or single
/// leading wildcard (`*.example.com`). Rejects bare `*`, ports, IP brackets, and invalid chars.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize)]
#[serde(transparent)]
pub struct HostPattern(String);

impl HostPattern {
    /// Validates and canonicalizes a host pattern to lowercase ASCII.
    pub fn parse(raw: &str) -> Result<Self, HttpError> {
        if raw.is_empty() || raw.len() > 253 {
            return Err(HttpError::InvalidHostPattern(
                "host pattern must be 1..=253 bytes",
            ));
        }
        if raw.bytes().any(|b| {
            b <= 0x20 || b == 0x7F || matches!(b, b':' | b'[' | b']' | b'/' | b'\\' | b'@')
        }) {
            return Err(HttpError::InvalidHostPattern(
                "host pattern contains forbidden characters or port",
            ));
        }

        let lower = raw.to_ascii_lowercase();
        let (is_wild, domain) = if let Some(rest) = lower.strip_prefix("*.") {
            (true, rest)
        } else {
            (false, lower.as_str())
        };

        if domain.is_empty()
            || domain.contains('*')
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err(HttpError::InvalidHostPattern(
                "host pattern has invalid wildcard or empty/trailing dot",
            ));
        }

        let mut label_count = 0usize;
        for label in domain.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(HttpError::InvalidHostPattern("invalid DNS label"));
            }
            label_count += 1;
        }

        if is_wild && label_count < 2 {
            return Err(HttpError::InvalidHostPattern(
                "wildcard host pattern requires at least two domain labels",
            ));
        }

        Ok(Self(lower))
    }

    /// Returns the canonical pattern string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns `true` if this is a wildcard pattern (`*.domain`).
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for HostPattern {
    type Err = HttpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'de> Deserialize<'de> for HostPattern {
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
    fn http_method_parses_standard_and_custom_and_rejects_connect_trace_and_bad_tchar() {
        assert_eq!(HttpMethod::parse("GET").unwrap(), HttpMethod::Get);
        assert_eq!(HttpMethod::parse("POST").unwrap(), HttpMethod::Post);
        assert_eq!(HttpMethod::parse("OPTIONS").unwrap(), HttpMethod::Options);
        assert!(matches!(
            HttpMethod::parse("PROPFIND").unwrap(),
            HttpMethod::Custom(_)
        ));

        for bad in [
            "",
            "CONNECT",
            "connect",
            "TRACE",
            "trace",
            "GET\r\n",
            "BAD METHOD",
            "BAD(METHOD)",
        ] {
            assert!(
                HttpMethod::parse(bad).is_err(),
                "method '{bad}' must be rejected"
            );
        }

        // Serde string round-trip for standard + Custom methods, and rejection for CONNECT/TRACE.
        let get_json = serde_json::to_string(&HttpMethod::Get).unwrap();
        assert_eq!(get_json, "\"GET\"");
        assert_eq!(
            serde_json::from_str::<HttpMethod>(&get_json).unwrap(),
            HttpMethod::Get
        );

        let custom = HttpMethod::parse("propfind").unwrap();
        let custom_json = serde_json::to_string(&custom).unwrap();
        assert_eq!(custom_json, "\"PROPFIND\"");
        assert_eq!(
            serde_json::from_str::<HttpMethod>(&custom_json).unwrap(),
            custom
        );

        assert!(serde_json::from_str::<HttpMethod>("\"CONNECT\"").is_err());
        assert!(serde_json::from_str::<HttpMethod>("\"TRACE\"").is_err());
    }

    #[test]
    fn host_pattern_validates_exact_and_single_wildcard_and_rejects_malformed() {
        assert_eq!(
            HostPattern::parse("API.Ossyra.Test").unwrap().as_str(),
            "api.ossyra.test"
        );
        let wild = HostPattern::parse("*.Ossyra.Test").unwrap();
        assert_eq!(wild.as_str(), "*.ossyra.test");
        assert!(wild.is_wildcard());

        for bad in [
            "",
            "*",
            "*.*.example.com",
            "sub.*.example.com",
            "api.example.com:443",
            "api..example.com",
            "-bad.example.com",
            "bad-.example.com",
            "bad host.com",
            "[::1]",
        ] {
            assert!(
                HostPattern::parse(bad).is_err(),
                "host pattern '{bad}' must be rejected"
            );
        }
    }
}
