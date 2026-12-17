//! Downstream TLS context, SNI-vs-Host validation, and lock-free `ArcSwap` certificate rotation.

use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use http::StatusCode;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ProtocolVersion, ServerConfig};

/// Per-connection metadata captured at accept/handshake time and propagated to request handlers.
#[derive(Clone, Debug)]
pub struct ConnectionContext {
    pub peer_addr: SocketAddr,
    pub tls_sni: Option<String>,
    pub tls_version: Option<ProtocolVersion>,
}

/// Canonicalizes a hostname or `Host`/`:authority` value by strictly validating bracketed
/// IPv6 literals or hostnames with an optional `u16` `:port`, lowercasing ASCII characters,
/// and stripping a single trailing FQDN `.` if present.
#[must_use]
pub fn canonicalize_hostname(host_or_authority: &str) -> Option<String> {
    if host_or_authority.is_empty()
        || host_or_authority
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }

    if let Some(rest) = host_or_authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if !is_valid_u16_port(port_str) {
                return None;
            }
        }
        let ipv6: std::net::Ipv6Addr = inside.parse().ok()?;
        return Some(ipv6.to_string());
    }

    if host_or_authority
        .bytes()
        .any(|b| matches!(b, b'[' | b']' | b'@' | b'/' | b'\\'))
    {
        return None;
    }

    let host = if let Some((h, port_str)) = host_or_authority.split_once(':') {
        if port_str.contains(':') || !is_valid_u16_port(port_str) {
            return None;
        }
        h
    } else {
        host_or_authority
    };

    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return None;
    }

    let lower = host.to_ascii_lowercase();
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);
    if stripped.is_empty() || stripped.ends_with('.') {
        return None;
    }
    Some(stripped.to_owned())
}

fn is_valid_u16_port(port: &str) -> bool {
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok()
}

/// Validates that the request's effective host matches the TLS handshake SNI.
///
/// Returns `421 Misdirected Request` on mismatch (or when SNI is absent and `require_sni` is set).
pub fn validate_sni_host_match(
    ctx: &ConnectionContext,
    effective_host: &str,
    require_sni: bool,
) -> Result<(), StatusCode> {
    if ctx.tls_version.is_none() && ctx.tls_sni.is_none() {
        return Ok(());
    }

    let canonical_host = canonicalize_hostname(effective_host).ok_or(StatusCode::BAD_REQUEST)?;
    match &ctx.tls_sni {
        Some(sni) if sni == &canonical_host => Ok(()),
        Some(_) => Err(StatusCode::MISDIRECTED_REQUEST),
        None if require_sni => Err(StatusCode::MISDIRECTED_REQUEST),
        None => Ok(()),
    }
}

/// Lock-free certificate store supporting atomic mid-flight rotation without interrupting
/// already-established TLS connections.
#[derive(Debug)]
pub struct TlsCertStore {
    current: ArcSwap<CertifiedKey>,
}

impl TlsCertStore {
    /// Creates a store initialized with `initial`.
    #[must_use]
    pub fn new(initial: Arc<CertifiedKey>) -> Self {
        Self {
            current: ArcSwap::from(initial),
        }
    }

    /// Loads a DER certificate chain and private key using `aws-lc-rs`.
    pub fn from_der(
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, rustls::Error> {
        let certified = certified_key_from_der(chain, key)?;
        Ok(Self::new(certified))
    }

    /// Atomically swaps the active leaf certificate for future TLS handshakes.
    pub fn rotate(&self, new_cert: Arc<CertifiedKey>) {
        self.current.store(new_cert);
    }

    /// Loads and atomically swaps the active leaf certificate from DER inputs.
    pub fn rotate_der(
        &self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), rustls::Error> {
        let certified = certified_key_from_der(chain, key)?;
        self.rotate(certified);
        Ok(())
    }

    /// Builds a `rustls::ServerConfig` enforcing TLS 1.2/1.3 and advertising `alpn`.
    pub fn server_config(
        self: &Arc<Self>,
        alpn: &[&[u8]],
    ) -> Result<Arc<ServerConfig>, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cloned = Arc::clone(self);
        let resolver: Arc<dyn ResolvesServerCert> = cloned;
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Ok(Arc::new(cfg))
    }
}

impl ResolvesServerCert for TlsCertStore {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // Wait-free `load_full()` ensures no guard is ever held across `.await`.
        Some(self.current.load_full())
    }
}

/// Converts and pre-validates a DER certificate chain and private key into a
/// `rustls::sign::CertifiedKey` using `aws-lc-rs`, rejecting empty chains, corrupt DER,
/// and mismatched cert/key pairs fail-closed.
pub fn certified_key_from_der(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<CertifiedKey>, rustls::Error> {
    if chain.is_empty() {
        return Err(rustls::Error::General(
            "certificate chain must not be empty".to_owned(),
        ));
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let certified = CertifiedKey::from_der(chain, key, &provider)?;
    certified.keys_match()?;
    Ok(Arc::new(certified))
}

/// Atomically rotates the certificate in `store` and swaps a fresh `ServerConfig` into
/// `listener_cfg` so pre-rotation TLS session tickets/caches cannot resume against the old cert.
pub fn rotate_server_config(
    listener_cfg: &ArcSwap<ServerConfig>,
    store: &Arc<TlsCertStore>,
    alpn: &[&[u8]],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(), rustls::Error> {
    let certified = certified_key_from_der(chain, key)?;
    store.rotate(certified);
    let fresh_cfg = store.server_config(alpn)?;
    listener_cfg.store(fresh_cfg);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalize_hostname_strips_port_lowercases_and_strips_single_dot() {
        assert_eq!(
            canonicalize_hostname("API.Ossyra.Test.:8443").as_deref(),
            Some("api.ossyra.test")
        );
        assert_eq!(
            canonicalize_hostname("localhost.").as_deref(),
            Some("localhost")
        );
        assert_eq!(canonicalize_hostname("[::1]:443").as_deref(), Some("::1"));
        assert_eq!(canonicalize_hostname("double.."), None);
        assert_eq!(canonicalize_hostname(""), None);
    }

    #[test]
    fn canonicalize_hostname_rejects_malformed_brackets_ports_and_chars() {
        for bad in [
            "[localhost].evil.com",
            "[localhost]:abc",
            "[localhost]",
            "[::1]trailing",
            "[::1]:99999",
            "[::1]:+443",
            "localhost:99999",
            "localhost:abc",
            "localhost:+443",
            "localhost:80:80",
            "user@localhost",
            "local/host",
            "local\\host",
            "local host",
            ".leading.dot",
            "a..b.test",
        ] {
            assert_eq!(
                canonicalize_hostname(bad),
                None,
                "malformed host '{bad}' must return None"
            );
        }
    }

    #[test]
    fn validate_sni_host_match_enforces_421_and_require_sni() {
        let tls_ctx = ConnectionContext {
            peer_addr: "127.0.0.1:12345".parse().expect("addr"),
            tls_sni: Some("api.ossyra.test".to_owned()),
            tls_version: Some(ProtocolVersion::TLSv1_3),
        };
        assert!(validate_sni_host_match(&tls_ctx, "API.OSSYRA.TEST.:443", true).is_ok());
        assert_eq!(
            validate_sni_host_match(&tls_ctx, "other.ossyra.test", true),
            Err(StatusCode::MISDIRECTED_REQUEST)
        );

        let no_sni_ctx = ConnectionContext {
            peer_addr: "127.0.0.1:12345".parse().expect("addr"),
            tls_sni: None,
            tls_version: Some(ProtocolVersion::TLSv1_3),
        };
        assert_eq!(
            validate_sni_host_match(&no_sni_ctx, "api.ossyra.test", true),
            Err(StatusCode::MISDIRECTED_REQUEST)
        );
        assert!(validate_sni_host_match(&no_sni_ctx, "api.ossyra.test", false).is_ok());
    }
}
