//! Downstream TLS termination, SNI-vs-Host validation, and two-phase RAII certificate rotation.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use http::StatusCode;
use ossyra_domain::config::TlsReloadError;
use ossyra_domain::{
    ListenerId, SecretReader, SecretRef, SecretScope, StagedTlsBundle, TlsReloader,
};
use rustls::pki_types::pem::PemObject;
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
/// Returns `400 Bad Request` on malformed Host, and `421 Misdirected Request` on SNI mismatch
/// (or when SNI is absent and `require_sni` is set).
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

    /// Builds a fresh `rustls::ServerConfig` enforcing TLS 1.2/1.3 (with fresh ticketer and
    /// session cache) advertising `alpn`.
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
/// `listener_cfg`, building `fresh_cfg` BEFORE mutating `store` so any builder failure leaves
/// live state completely untouched.
pub fn rotate_server_config(
    listener_cfg: &ArcSwap<ServerConfig>,
    store: &Arc<TlsCertStore>,
    alpn: &[&[u8]],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<(), rustls::Error> {
    let certified = certified_key_from_der(chain, key)?;
    let fresh_cfg = store.server_config(alpn)?;
    store.rotate(certified);
    listener_cfg.store(fresh_cfg);
    Ok(())
}

struct RegisteredListenerTls {
    store: Arc<TlsCertStore>,
    server_cfg: Arc<ArcSwap<ServerConfig>>,
    alpn: Vec<Vec<u8>>,
}

struct StagedListenerTls {
    listener_id: ListenerId,
    certified: Arc<CertifiedKey>,
    fresh_cfg: Arc<ServerConfig>,
}

/// Production two-phase RAII TLS reloader implementing [`ossyra_domain::TlsReloader`].
///
/// Builds and validates the fresh `CertifiedKey` AND fresh `ServerConfig` (with rotated session
/// ticketer and cache) during `stage_and_validate` BEFORE mutating any live store, making
/// `commit` strictly atomic and infallible.
pub struct DataPlaneTlsReloader {
    secrets: Arc<dyn SecretReader>,
    listeners: Mutex<BTreeMap<ListenerId, RegisteredListenerTls>>,
}

impl DataPlaneTlsReloader {
    /// Creates a reloader backed by a `SecretScope::TlsKey`-scoped [`SecretReader`].
    #[must_use]
    pub fn new(secrets: Arc<dyn SecretReader>) -> Self {
        Self {
            secrets,
            listeners: Mutex::new(BTreeMap::new()),
        }
    }

    /// Registers a TLS listener for hot certificate rotation.
    pub fn register_listener(
        &self,
        listener_id: ListenerId,
        store: Arc<TlsCertStore>,
        server_cfg: Arc<ArcSwap<ServerConfig>>,
        alpn: Vec<Vec<u8>>,
    ) {
        self.listeners
            .lock()
            .expect("tls reloader listeners mutex poisoned")
            .insert(
                listener_id,
                RegisteredListenerTls {
                    store,
                    server_cfg,
                    alpn,
                },
            );
    }
}

fn parse_cert_chain(bytes: &[u8]) -> Result<Vec<CertificateDer<'static>>, TlsReloadError> {
    if bytes.starts_with(b"-----BEGIN") {
        let mut chain = Vec::new();
        for item in CertificateDer::pem_slice_iter(bytes) {
            let cert = item.map_err(|e| TlsReloadError(format!("invalid PEM cert: {e}")))?;
            chain.push(cert);
        }
        if chain.is_empty() {
            return Err(TlsReloadError("PEM certificate chain is empty".to_owned()));
        }
        Ok(chain)
    } else if !bytes.is_empty() {
        Ok(vec![CertificateDer::from(bytes.to_vec())])
    } else {
        Err(TlsReloadError("empty certificate bytes".to_owned()))
    }
}

fn parse_private_key(bytes: &[u8]) -> Result<PrivateKeyDer<'static>, TlsReloadError> {
    if bytes.starts_with(b"-----BEGIN") {
        PrivateKeyDer::from_pem_slice(bytes)
            .map_err(|e| TlsReloadError(format!("invalid PEM private key: {e}")))
    } else if !bytes.is_empty() {
        PrivateKeyDer::try_from(bytes.to_vec())
            .map_err(|e| TlsReloadError(format!("invalid DER private key: {e}")))
    } else {
        Err(TlsReloadError("empty private key bytes".to_owned()))
    }
}

impl TlsReloader for DataPlaneTlsReloader {
    fn stage_and_validate(
        &self,
        listener_id: ListenerId,
        cert_ref: &SecretRef,
        key_ref: &SecretRef,
    ) -> Result<StagedTlsBundle, TlsReloadError> {
        if self.secrets.allowed_scope() != SecretScope::TlsKey {
            return Err(TlsReloadError(
                "SecretReader is not scoped to SecretScope::TlsKey".to_owned(),
            ));
        }

        let (store, alpn) = {
            let guard = self
                .listeners
                .lock()
                .expect("tls reloader listeners mutex poisoned");
            let entry = guard
                .get(&listener_id)
                .ok_or_else(|| TlsReloadError(format!("unknown listener {listener_id}")))?;
            (Arc::clone(&entry.store), entry.alpn.clone())
        };

        let cert_secret = self
            .secrets
            .read_secret(cert_ref)
            .map_err(|e| TlsReloadError(e.to_string()))?;
        let key_secret = self
            .secrets
            .read_secret(key_ref)
            .map_err(|e| TlsReloadError(e.to_string()))?;

        let chain = parse_cert_chain(cert_secret.expose_bytes())?;
        let key = parse_private_key(key_secret.expose_bytes())?;
        let certified =
            certified_key_from_der(chain, key).map_err(|e| TlsReloadError(e.to_string()))?;

        let alpn_refs: Vec<&[u8]> = alpn.iter().map(Vec::as_slice).collect();
        // Build fresh ServerConfig (fresh ticketer & session cache) BEFORE mutating live store.
        let fresh_cfg = store
            .server_config(&alpn_refs)
            .map_err(|e| TlsReloadError(e.to_string()))?;

        Ok(StagedTlsBundle::new(StagedListenerTls {
            listener_id,
            certified,
            fresh_cfg,
        }))
    }

    fn commit(&self, staged: StagedTlsBundle) {
        let Ok(bundle) = staged.downcast::<StagedListenerTls>() else {
            return;
        };
        let guard = self
            .listeners
            .lock()
            .expect("tls reloader listeners mutex poisoned");
        if let Some(entry) = guard.get(&bundle.listener_id) {
            entry.store.rotate(bundle.certified);
            entry.server_cfg.store(bundle.fresh_cfg);
        }
    }
}
